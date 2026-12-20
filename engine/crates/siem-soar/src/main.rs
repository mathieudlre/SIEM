//! siem-soar : NATS (alerts.*) -> playbooks -> journal + agents.
//!
//! Modes (du plus prudent au plus permissif) : dry-run, approval, auto. Le mode
//! effectif d'une action est le PLUS PRUDENT entre celui du playbook et
//! SOAR_MAX_MODE (dry-run par défaut) : un seul réglage met tout le SOAR en veille.
//!
//! Sous-commande : `siem-soar healthcheck` (sonde Docker).

mod api;
mod audit;
mod backends;
mod playbook;
mod record;
mod soar;

use anyhow::{Context, Result};
use async_nats::jetstream::{self, consumer::PullConsumer, consumer::pull};
use futures::StreamExt;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn secret(name: &str) -> Result<String> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        return Ok(std::fs::read_to_string(&path)
            .with_context(|| format!("lecture de {path}"))?
            .trim()
            .to_owned());
    }
    std::env::var(name).with_context(|| format!("{name} ou {name}_FILE manquant"))
}

fn healthcheck() -> bool {
    // l'API est en mTLS : la sonde interroge le port des métriques (HTTP local)
    use std::io::{Read, Write};
    let port: u16 = env_or("METRICS_ADDR", "0.0.0.0:9103")
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9103);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").is_err() {
        return false;
    }
    let mut buf = [0u8; 12];
    s.read(&mut buf).is_ok_and(|n| buf[..n].ends_with(b" 200"))
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(if healthcheck() { 0 } else { 1 });
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();

    let max_mode = playbook::Mode::parse(&env_or("SOAR_MAX_MODE", "dry-run"))?;
    let rules_root = PathBuf::from(env_or("SIEM_RULES_ROOT", "/etc/siem/rules"));
    // SOAR_AGENTS : nom=url séparés par des virgules (victim-linux=https://victim-linux:7070)
    let agent_token = secret("LAB_AGENT_TOKEN")?;
    // Identité TLS du SOAR auprès des agents (ADR-0007)
    let tls_dir = env_or("SOAR_TLS_DIR", "/etc/siem/tls");
    let agent_tls = backends::AgentTls::from_files(
        &format!("{tls_dir}/ca.crt"),
        &format!("{tls_dir}/client.crt"),
        &format!("{tls_dir}/client.key"),
    )?;
    let mut agents = HashMap::new();
    for spec in env_or("SOAR_AGENTS", "victim-linux=https://victim-linux:7070")
        .split(',')
        .filter(|s| !s.trim().is_empty())
    {
        let (name, url) = spec
            .split_once('=')
            .context("SOAR_AGENTS : format nom=url")?;
        agents.insert(
            name.trim().to_owned(),
            backends::Agent::new(url.trim(), &agent_token, &agent_tls)?,
        );
    }
    let names = playbook::rule_names(&rules_root.join("sigma"))?;
    let agent_names: HashSet<String> = agents.keys().cloned().collect();
    let playbooks = playbook::load(
        &PathBuf::from(env_or("PLAYBOOKS_DIR", "/etc/siem/playbooks")),
        &names,
        &agent_names,
    )?;
    for p in &playbooks {
        info!(playbook = %p.id, mode = p.mode.as_str(), effective = p.mode.min(max_mode).as_str(), enabled = p.enabled, description = p.description.as_deref().unwrap_or_default(), "playbook chargé : {}", p.name);
    }

    let os_url = env_or("OPENSEARCH_URL", "https://opensearch:9200");
    let os_user = env_or("OPENSEARCH_USER", "siem-soar");
    let os_password = secret("OPENSEARCH_PASSWORD")?;
    let ca_file = std::env::var("OPENSEARCH_CA_FILE")
        .ok()
        .filter(|s| !s.is_empty());
    let store = backends::Store::new(
        &os_url,
        &os_user,
        &os_password,
        ca_file.as_deref(),
        env_or("OPENSEARCH_TLS_INSECURE", "false") == "true",
    )?;
    // Journal d'audit chaîné (ADR-0008) : en base, via l'écoute interne de siem-api
    let audit = Arc::new(audit::AuditSink::Remote {
        client: siem_auth::serve::mtls_client_from_dir(std::path::Path::new(&tls_dir))
            .context("client mTLS vers siem-api")?,
        url: env_or("SIEM_API_INTERNAL_URL", "https://siem-api:9106"),
    });
    let soar = Arc::new(soar::Soar {
        playbooks,
        max_mode,
        approval_ttl: chrono::Duration::seconds(env_or("SOAR_APPROVAL_TTL_SECS", "3600").parse()?),
        store,
        agents,
        lock: tokio::sync::Mutex::new(()),
        audit,
    });
    info!(max_mode = max_mode.as_str(), "démarrage de siem-soar");

    PrometheusBuilder::new()
        .with_http_listener(env_or("METRICS_ADDR", "0.0.0.0:9103").parse::<SocketAddr>()?)
        .install()?;
    // API interne : HTTPS à TLS mutuel, seule l'identité siem-api est admise (lot 6b)
    let api_tls = siem_auth::tls::server_config_from_files(
        std::path::Path::new(&format!("{tls_dir}/ca.crt")),
        std::path::Path::new(&format!("{tls_dir}/server.crt")),
        std::path::Path::new(&format!("{tls_dir}/server.key")),
    )
    .context("configuration TLS de l'API")?;
    let api_client = env_or("SOAR_API_CLIENT", "siem-api");
    let listener = tokio::net::TcpListener::bind(env_or("API_ADDR", "0.0.0.0:9102")).await?;
    info!(client = %api_client, "API interne à l'écoute (HTTPS, certificat client obligatoire)");
    tokio::spawn(siem_auth::serve::serve_mtls(
        listener,
        api::router(api::ApiState { soar: soar.clone() }),
        Arc::new(api_tls),
        api_client,
    ));

    let (nats_opts, nats_tls) = siem_auth::nats::connect_options(
        "siem-soar",
        env_or("NATS_USER", "soar"),
        secret("NATS_PASSWORD")?,
    )?;
    info!(tls = nats_tls, "connexion à NATS");
    let client = nats_opts
        .connect(env_or("NATS_URL", "nats://nats:4222"))
        .await?;
    let stream = jetstream::new(client)
        .get_stream("ALERTS")
        .await
        .context("stream ALERTS")?;
    let consumer: PullConsumer = stream
        .get_or_create_consumer(
            "siem-soar",
            pull::Config {
                durable_name: Some("siem-soar".into()),
                // pas de réponse à des alertes anciennes au premier démarrage
                deliver_policy: jetstream::consumer::DeliverPolicy::New,
                ack_policy: jetstream::consumer::AckPolicy::Explicit,
                filter_subject: "alerts.>".into(),
                ..Default::default()
            },
        )
        .await?;

    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = sweep.tick() => {
                if let Err(e) = soar.sweep().await { warn!("expiration des validations : {e:#}"); }
            }
            batch = consumer.fetch().max_messages(50).expires(Duration::from_secs(1)).messages() => {
                let Ok(mut batch) = batch else { tokio::time::sleep(Duration::from_secs(2)).await; continue };
                while let Some(Ok(msg)) = batch.next().await {
                    match serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                        Ok(alert) => match soar.handle_alert(&alert).await {
                            Ok(_) => { let _ = msg.ack().await; }
                            // journal indisponible : l'alerte sera retraitée (actions dédupliquées)
                            Err(e) => { error!("traitement de l'alerte : {e:#}"); let _ = msg.ack_with(jetstream::AckKind::Nak(Some(Duration::from_secs(10)))).await; }
                        },
                        Err(e) => { warn!("alerte illisible : {e}"); let _ = msg.ack().await; }
                    }
                }
            }
        }
    }
    Ok(())
}
