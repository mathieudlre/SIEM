//! siem-notify : NATS (alerts.*) -> regroupement -> Discord / email / journal.
//!
//! Service séparé du moteur de détection : une panne de Discord ou un serveur
//! SMTP lent ne ralentit jamais la détection. Les alertes restent de toute
//! façon dans OpenSearch ; les notifications sont un canal de plus.
//!
//! Garanties : une alerte est acquittée dès qu'elle est prise en compte par le
//! regroupement (état en mémoire). Un arrêt brutal peut donc perdre une
//! notification en attente, jamais l'alerte elle-même.
//!
//! Sous-commande : `siem-notify healthcheck` (sonde Docker).

mod channels;
mod grouping;
mod mask;
mod platform;
mod render;

use anyhow::{Context, Result};
use async_nats::jetstream::{self, consumer::PullConsumer, consumer::pull};
use channels::{Discord, Email};
use chrono::Utc;
use futures::StreamExt;
use grouping::{Grouper, GroupingConfig, Outcome};
use metrics::{counter, gauge};
use metrics_exporter_prometheus::PrometheusBuilder;
use siem_core::{Alert, Level};
use std::net::SocketAddr;
use std::time::Duration;
use tracing::{error, info, warn};

struct Config {
    nats_url: String,
    nats_user: String,
    nats_password: String,
    grouping: GroupingConfig,
    discord_url: Option<String>,
    smtp_url: Option<String>,
    email_from: String,
    email_to: Vec<String>,
    email_min_level: Level,
    dashboards_url: String,
    metrics_addr: SocketAddr,
    /// Alertes d'exploitation : API de Prometheus (vide = désactivé)
    prometheus_url: Option<String>,
    /// Adresse de l'interface de Prometheus, citée dans les notifications
    prometheus_ui: String,
    platform_poll: Duration,
    /// Masquage des champs sensibles dans les notifications (lot 9)
    masker: Option<mask::Masker>,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// Secret dans NAME_FILE ou NAME ; vide = absent.
fn secret(name: &str) -> Result<Option<String>> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        return match std::fs::read_to_string(&path) {
            Ok(v) => Ok(Some(v.trim().to_owned()).filter(|s| !s.is_empty())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("lecture de {path}")),
        };
    }
    Ok(std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

fn level(name: &str, default: Level) -> Result<Level> {
    match std::env::var(name) {
        Ok(v) => serde_json::from_value(serde_json::Value::String(v.to_lowercase()))
            .with_context(|| format!("{name} : informational, low, medium, high ou critical")),
        Err(_) => Ok(default),
    }
}

fn secs(name: &str, default: u64) -> Result<Duration> {
    Ok(Duration::from_secs(
        env_or(name, &default.to_string())
            .parse()
            .with_context(|| format!("{name} : nombre de secondes attendu"))?,
    ))
}

impl Config {
    fn from_env() -> Result<Self> {
        Ok(Config {
            nats_url: env_or("NATS_URL", "nats://nats:4222"),
            nats_user: env_or("NATS_USER", "notifier"),
            nats_password: secret("NATS_PASSWORD")?.context("NATS_PASSWORD(_FILE) manquant")?,
            grouping: GroupingConfig {
                min_level: level("NOTIFY_MIN_LEVEL", Level::Medium)?,
                group_wait: secs("NOTIFY_GROUP_WAIT_SECS", 15)?,
                group_interval: secs("NOTIFY_GROUP_INTERVAL_SECS", 600)?,
                group_ttl: secs("NOTIFY_GROUP_TTL_SECS", 3600)?,
            },
            discord_url: secret("DISCORD_WEBHOOK_URL")?,
            smtp_url: std::env::var("SMTP_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            email_from: env_or("ALERT_EMAIL_FROM", "siem-lab@lab.example"),
            email_to: env_or("ALERT_EMAIL_TO", "")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            email_min_level: level("EMAIL_MIN_LEVEL", Level::High)?,
            dashboards_url: env_or("DASHBOARDS_URL", "http://localhost:5601"),
            metrics_addr: env_or("METRICS_ADDR", "0.0.0.0:9101").parse()?,
            prometheus_url: Some(env_or("PROMETHEUS_URL", "http://prometheus:9090"))
                .filter(|s| !s.trim().is_empty()),
            prometheus_ui: env_or("PROMETHEUS_UI_URL", "http://localhost:9090"),
            platform_poll: secs("PLATFORM_POLL_SECS", 30)?,
            // clé du pseudonymat : secret NOTIFY_MASK_SALT(_FILE) ; à défaut, aléatoire
            // à chaque démarrage (pseudonymes stables jusqu'au redémarrage)
            masker: mask::Masker::parse(
                &env_or("NOTIFY_MASK_FIELDS", ""),
                &secret("NOTIFY_MASK_SALT")?.unwrap_or_else(|| {
                    format!(
                        "{}-{}",
                        std::process::id(),
                        Utc::now().timestamp_nanos_opt().unwrap_or_default()
                    )
                }),
            )?,
        })
    }
}

fn healthcheck(addr: SocketAddr) -> bool {
    use std::io::{Read, Write};
    let local = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&local, Duration::from_secs(2)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").is_err() {
        return false;
    }
    let mut head = [0u8; 12];
    s.read(&mut head)
        .is_ok_and(|n| head[..n].ends_with(b" 200") || head[..n].starts_with(b"HTTP/1.1 200"))
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let addr: SocketAddr = env_or("METRICS_ADDR", "0.0.0.0:9101").parse()?;
        std::process::exit(if healthcheck(addr) { 0 } else { 1 });
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    let cfg = Config::from_env()?;
    PrometheusBuilder::new()
        .with_http_listener(cfg.metrics_addr)
        .install()?;

    let discord = cfg.discord_url.clone().map(Discord::new).transpose()?;
    let email = match (&cfg.smtp_url, cfg.email_to.is_empty()) {
        (Some(url), false) => Some(Email::new(
            url,
            cfg.email_from.clone(),
            cfg.email_to.clone(),
        )?),
        _ => None,
    };
    info!(
        discord = discord.is_some(),
        email = email.is_some(),
        min_level = %cfg.grouping.min_level,
        group_wait_s = cfg.grouping.group_wait.as_secs(),
        group_interval_s = cfg.grouping.group_interval.as_secs(),
        "démarrage de siem-notify (journal toujours actif)"
    );

    let (nats_opts, nats_tls) = siem_auth::nats::connect_options(
        "siem-notify",
        cfg.nats_user.clone(),
        cfg.nats_password.clone(),
    )?;
    info!(tls = nats_tls, "connexion à NATS");
    let client = nats_opts
        .connect(&cfg.nats_url)
        .await
        .context("connexion à NATS")?;
    let js = jetstream::new(client);
    let stream = js
        .get_stream("ALERTS")
        .await
        .context("stream ALERTS introuvable")?;
    // Consommateur durable. DeliverPolicy::New à la CRÉATION : au premier démarrage,
    // on ne renotifie pas les 7 jours d'alertes déjà dans le stream.
    let consumer: PullConsumer = stream
        .get_or_create_consumer(
            "siem-notify",
            pull::Config {
                durable_name: Some("siem-notify".into()),
                deliver_policy: jetstream::consumer::DeliverPolicy::New,
                ack_policy: jetstream::consumer::AckPolicy::Explicit,
                filter_subject: "alerts.>".into(),
                ..Default::default()
            },
        )
        .await
        .context("création du consommateur")?;

    let mut grouper = Grouper::new(cfg.grouping.clone());
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    // Alertes d'exploitation (lot 2) : lecture périodique de Prometheus
    let http = reqwest::Client::builder()
        .user_agent("siem-notify")
        .build()?;
    let mut tracker = platform::Tracker::default();
    let mut platform_tick = tokio::time::interval(cfg.platform_poll);
    if let Some(url) = &cfg.prometheus_url {
        info!(prometheus = %url, every_s = cfg.platform_poll.as_secs(), "alertes d'exploitation actives");
    }
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { info!("arrêt demandé"); break; }
            _ = platform_tick.tick(), if cfg.prometheus_url.is_some() => {
                let url = cfg.prometheus_url.as_deref().unwrap_or_default();
                match platform::fetch(&http, url).await {
                    // Prometheus injoignable : on ne compare PAS (sinon toutes les
                    // alertes en cours paraîtraient résolues)
                    Err(e) => {
                        counter!("siem_notify_platform_fetch_errors_total").increment(1);
                        warn!("alertes d'exploitation : {e:#}");
                    }
                    Ok(alerts) => {
                        for change in tracker.update(alerts) {
                            notify_platform(&change, discord.as_ref(), email.as_ref(), &cfg).await;
                        }
                        gauge!("siem_notify_platform_firing").set(tracker.firing_count() as f64);
                    }
                }
            }
            _ = tick.tick() => {
                for n in grouper.flush(Utc::now().timestamp_millis()) {
                    notify(&n, discord.as_ref(), email.as_ref(), &cfg).await;
                }
                gauge!("siem_notify_groups").set(grouper.group_count() as f64);
            }
            batch = consumer.fetch().max_messages(100).expires(Duration::from_secs(1)).messages() => {
                let Ok(mut batch) = batch else { warn!("lecture NATS impossible"); tokio::time::sleep(Duration::from_secs(2)).await; continue };
                while let Some(Ok(msg)) = batch.next().await {
                    match serde_json::from_slice::<Alert>(&msg.payload) {
                        Ok(alert) => {
                            let outcome = grouper.add(alert, Utc::now().timestamp_millis());
                            let label = match outcome {
                                Outcome::BelowThreshold => "below_threshold",
                                Outcome::Duplicate => "duplicate",
                                Outcome::NewGroup => "new_group",
                                Outcome::Grouped => "grouped",
                            };
                            counter!("siem_notify_alerts_total", "outcome" => label).increment(1);
                        }
                        Err(e) => warn!("alerte illisible ignorée : {e}"),
                    }
                    let _ = msg.ack().await;
                }
            }
        }
    }
    Ok(())
}

async fn notify(
    n: &grouping::Notification,
    discord: Option<&Discord>,
    email: Option<&Email>,
    cfg: &Config,
) {
    let kind = if n.kind == grouping::NotificationKind::New {
        "nouvelle"
    } else {
        "mise_a_jour"
    };
    // Journal : toujours, même sans Discord ni email (lab sans webhook)
    info!(
        notification = kind,
        rule = %n.sample.rule.name,
        level = %n.level,
        entity = %n.entity,
        count = n.count,
        total = n.total,
        risk = n.max_risk,
        alert_id = %n.sample.event.id,
        "notification"
    );
    counter!("siem_notify_sent_total", "channel" => "log").increment(1);
    // masquage sur une copie : l'alerte d'origine reste intacte
    let masked;
    let n = match &cfg.masker {
        Some(m) => {
            let mut c = n.clone();
            m.apply(&mut c);
            masked = c;
            &masked
        }
        None => n,
    };
    let mail = (n.level >= cfg.email_min_level).then(|| render::email(n, &cfg.dashboards_url));
    send(
        discord.map(|d| (d, render::discord_payload(n, &cfg.dashboards_url))),
        email.zip(mail),
    )
    .await;
}

/// Alerte d'exploitation : mêmes canaux et mêmes seuils que les alertes de sécurité
/// (warning -> journal + Discord ; critical -> email en plus, avec les réglages par défaut).
async fn notify_platform(
    c: &platform::Change,
    discord: Option<&Discord>,
    email: Option<&Email>,
    cfg: &Config,
) {
    let a = c.alert();
    let state = match c {
        platform::Change::Firing(_) => "firing",
        platform::Change::Resolved(_) => "resolved",
    };
    info!(
        notification = "plateforme",
        state,
        alert = a.name(),
        level = %a.level(),
        labels = ?a.labels,
        "alerte d'exploitation"
    );
    counter!("siem_notify_platform_alerts_total", "state" => state).increment(1);
    counter!("siem_notify_sent_total", "channel" => "log").increment(1);
    if a.level() < cfg.grouping.min_level {
        return;
    }
    let mail = (a.level() >= cfg.email_min_level).then(|| platform::email(c, &cfg.prometheus_ui));
    send(
        discord.map(|d| (d, platform::discord_payload(c, &cfg.prometheus_ui))),
        email.zip(mail),
    )
    .await;
}

/// Envoi sur Discord et par email, avec les compteurs de succès et d'échec.
async fn send(
    discord: Option<(&Discord, serde_json::Value)>,
    email: Option<(&Email, (String, String))>,
) {
    if let Some((d, payload)) = discord {
        match d.send(&payload).await {
            Ok(()) => counter!("siem_notify_sent_total", "channel" => "discord").increment(1),
            Err(e) => {
                counter!("siem_notify_failed_total", "channel" => "discord").increment(1);
                error!("Discord : {e:#}");
            }
        }
    }
    if let Some((m, (subject, body))) = email {
        match m.send(&subject, body).await {
            Ok(()) => counter!("siem_notify_sent_total", "channel" => "email").increment(1),
            Err(e) => {
                counter!("siem_notify_failed_total", "channel" => "email").increment(1);
                error!("email : {e:#}");
            }
        }
    }
}
