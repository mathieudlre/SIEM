//! siem-engine : NATS (events.*) -> détection Sigma -> OpenSearch + NATS (alerts.*)
//!
//! Garantie de livraison « au moins une fois » :
//!   1. on récupère un lot d'événements (consommateur JetStream durable) ;
//!   2. on évalue les règles et on construit les alertes ;
//!   3. on écrit les alertes (OpenSearch puis NATS) ;
//!   4. SEULEMENT ENSUITE on acquitte les messages.
//!
//! Si l'étape 3 échoue, les messages sont rendus (NAK) et seront retraités.
//! Les identifiants d'alerte déterministes rendent ce retraitement sans doublon.
//!
//! Sous-commande : `siem-engine healthcheck` (sonde Docker).

mod config;
mod health;
mod opensearch;
mod pipeline;
mod state;
mod telemetry;
mod validate;

use anyhow::{Context, Result};
use async_nats::jetstream::{self, AckKind, consumer::PullConsumer, consumer::pull};
use chrono::Utc;
use futures::StreamExt;
use metrics::{counter, gauge, histogram};
use serde_json::Value;
use siem_core::{Alert, EcsEvent};
use std::time::{Duration, Instant};
use telemetry::{ALERTS, EVENT_LAG, EVENTS_INVALID, EVENTS_RECEIVED, OUTPUT_ERRORS, RULES_LOADED};
use tracing::{error, info, warn};

use config::Config;
use opensearch::OpenSearch;
use pipeline::Pipeline;

/// Délai avant de reproposer un lot dont les alertes n'ont pas pu être écrites.
const RETRY_DELAY: Duration = Duration::from_secs(10);
/// Période d'écriture des documents de santé (siem-health-*).
const HEALTH_INTERVAL: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let addr = std::env::var("METRICS_ADDR").unwrap_or_else(|_| "0.0.0.0:9100".into());
        std::process::exit(if telemetry::healthcheck(addr.parse()?) {
            0
        } else {
            1
        });
    }

    let cfg = Config::from_env()?;
    telemetry::init_logging(cfg.log_json);
    telemetry::init_metrics(cfg.metrics_addr)?;
    info!(version = env!("CARGO_PKG_VERSION"), metrics = %cfg.metrics_addr, "démarrage de siem-engine");

    let mut pipeline = Pipeline::load(&cfg)?;
    gauge!(RULES_LOADED).set(
        (pipeline.detector.rule_count()
            + pipeline.correlation_count()
            + pipeline.statistical_count()) as f64,
    );
    for (id, title) in pipeline.detector.rules() {
        info!(rule_id = id, "règle chargée : {title}");
    }

    let opensearch = OpenSearch::new(
        &cfg.opensearch_url,
        &cfg.opensearch_user,
        &cfg.opensearch_password,
        cfg.opensearch_ca_file.as_deref(),
        cfg.opensearch_tls_insecure,
    )?;

    let (nats_opts, nats_tls) = siem_auth::nats::connect_options(
        "siem-engine",
        cfg.nats_user.clone(),
        cfg.nats_password.clone(),
    )?;
    info!(tls = nats_tls, "connexion à NATS");
    let client = nats_opts
        .connect(&cfg.nats_url)
        .await
        .context("connexion à NATS")?;
    let js = jetstream::new(client);
    let stream = js.get_stream(&cfg.events_stream).await.with_context(|| {
        format!(
            "stream {} introuvable (siem-init a-t-il tourné ?)",
            cfg.events_stream
        )
    })?;

    // Consommateur DURABLE : sa position est mémorisée par NATS. Après un
    // redémarrage du moteur, la lecture reprend là où elle s'était arrêtée.
    let consumer: PullConsumer = stream
        .get_or_create_consumer(
            &cfg.consumer_name,
            pull::Config {
                durable_name: Some(cfg.consumer_name.clone()),
                ack_policy: jetstream::consumer::AckPolicy::Explicit,
                ack_wait: Duration::from_secs(60),
                max_ack_pending: 10_000,
                filter_subject: "events.>".into(),
                ..Default::default()
            },
        )
        .await
        .context("création du consommateur JetStream")?;
    info!(stream = %cfg.events_stream, consumer = %cfg.consumer_name, "en attente d'événements");

    // État persistant (lot 8, ADR-0012) : reprise des fenêtres de corrélation et du
    // risque cumulé. Bucket absent ou illisible : démarrage à vide, sans échec.
    let store = match state::StateStore::open(&js, &cfg.state_bucket).await {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("état persistant indisponible ({e:#}) : corrélation en mémoire seulement");
            None
        }
    };
    if let Some(s) = &store
        && let Some(snap) = s.load().await
    {
        let saved_at = snap.saved_at;
        let (kept, dropped, entities) = pipeline.restore(snap);
        info!(
            groups = kept,
            dropped,
            entities,
            last_seq = pipeline.last_seq(),
            ?saved_at,
            "état de corrélation repris"
        );
    }
    let mut last_save = Instant::now();
    let mut saved_seq = pipeline.last_seq();
    let mut rules_print = pipeline::rules_fingerprint(&cfg.rules_dir)
        + &pipeline::rules_fingerprint(&cfg.statistical_dir);
    let mut last_rules_check = Instant::now();

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    // Santé de la pipeline : un document siem-health toutes les 30 s, écrit ENTRE
    // deux lots. Surtout pas dans le select! : une branche qui gagne ANNULE les
    // autres, et un lot interrompu serait redistribué puis compté deux fois par
    // la corrélation.
    let mut window = health::Window::default();
    let mut last_health = Instant::now();
    loop {
        tokio::select! {
            () = &mut shutdown => {
                // Un lot interrompu n'est pas acquitté : il sera redistribué.
                info!("arrêt demandé");
                if let Some(s) = &store {
                    match s.save(&pipeline.snapshot()).await {
                        Ok(n) => info!(bytes = n, last_seq = pipeline.last_seq(), "état de corrélation sauvegardé à l'arrêt"),
                        Err(e) => warn!("sauvegarde de l'état à l'arrêt : {e:#}"),
                    }
                }
                break;
            }
            result = process_batch(&consumer, &js, &mut pipeline, &opensearch, &cfg) => {
                match result {
                    Ok((events, alerts)) => {
                        window.add(events, alerts);
                        // Instantané APRÈS acquittement, au plus toutes les N secondes
                        if let Some(s) = &store
                            && pipeline.last_seq() != saved_seq
                            && last_save.elapsed() >= cfg.state_save_interval
                        {
                            last_save = Instant::now();
                            match s.save(&pipeline.snapshot()).await {
                                Ok(n) => {
                                    saved_seq = pipeline.last_seq();
                                    gauge!("siem_state_snapshot_bytes").set(n as f64);
                                }
                                Err(e) => {
                                    counter!("siem_state_save_errors_total").increment(1);
                                    warn!("sauvegarde de l'état : {e:#}");
                                }
                            }
                        }
                        // Rechargement à chaud des règles (fichiers modifiés)
                        if last_rules_check.elapsed() >= cfg.rules_reload_interval {
                            last_rules_check = Instant::now();
                            let print = pipeline::rules_fingerprint(&cfg.rules_dir) + &pipeline::rules_fingerprint(&cfg.statistical_dir);
                            if print != rules_print {
                                match pipeline.reload_rules(&cfg) {
                                    Ok((kept, dropped)) => {
                                        rules_print = print;
                                        counter!("siem_rules_reloads_total").increment(1);
                                        gauge!(RULES_LOADED).set((pipeline.detector.rule_count() + pipeline.correlation_count() + pipeline.statistical_count()) as f64);
                                        info!(rules = pipeline.detector.rule_count(), correlations = pipeline.correlation_count(), groups_kept = kept, groups_dropped = dropped, "règles rechargées");
                                    }
                                    Err(e) => {
                                        counter!("siem_rules_reload_errors_total").increment(1);
                                        error!("rechargement des règles refusé, règles précédentes conservées : {e:#}");
                                        rules_print = print;
                                    }
                                }
                            }
                        }
                        if last_health.elapsed() >= HEALTH_INTERVAL {
                            last_health = Instant::now();
                            let doc = window.report(&consumer, &stream, &pipeline).await;
                            if let Err(e) = opensearch.index_document(&health::index_name(), &doc).await {
                                warn!("écriture du document de santé impossible : {e:#}");
                            }
                        }
                    }
                    Err(e) => {
                        error!("erreur de consommation : {e:#}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn process_batch(
    consumer: &PullConsumer,
    js: &jetstream::Context,
    pipeline: &mut Pipeline,
    opensearch: &OpenSearch,
    cfg: &Config,
) -> Result<(u64, u64)> {
    let mut batch = consumer
        .fetch()
        .max_messages(cfg.batch_size)
        .expires(cfg.batch_wait)
        .messages()
        .await
        .context("demande d'un lot")?;

    // (event.created des alertes : heure de détection de CHAQUE événement, plus loin)
    // point de reprise : si les alertes du lot ne peuvent pas être livrées
    let checkpoint = pipeline.checkpoint();
    let mut processed = Vec::new();
    let mut alerts = Vec::new();
    while let Some(message) = batch.next().await {
        let message = message.map_err(|e| anyhow::anyhow!("lecture du lot : {e}"))?;
        let seq = message
            .info()
            .map(|i| i.stream_sequence)
            .unwrap_or_default();

        // Validation stricte (lot 5), puis vue typée (pour l'alerte)
        let mut raw: Value = match validate::validate(&message.payload) {
            Ok(v) => v,
            Err(reason) => {
                counter!(EVENTS_INVALID, "reason" => reason.as_str()).increment(1);
                match to_dlq(js, &message, seq, reason).await {
                    Ok(()) => {
                        warn!(
                            seq,
                            reason = reason.as_str(),
                            "événement invalide envoyé dans la DLQ"
                        );
                        // Term : inutile de le redistribuer, il est conservé dans la DLQ
                        let _ = message.ack_with(AckKind::Term).await;
                    }
                    Err(e) => {
                        // DLQ indisponible : on ne perd rien, le message reviendra
                        error!(seq, "DLQ indisponible : {e:#}");
                        let _ = message.ack_with(AckKind::Nak(Some(RETRY_DELAY))).await;
                    }
                }
                continue;
            }
        };
        let event = EcsEvent::from_value(&raw).unwrap_or_default();
        let module = event
            .event
            .module
            .clone()
            .unwrap_or_else(|| "unknown".into());
        counter!(EVENTS_RECEIVED, "module" => module).increment(1);
        if let Some(ts) = event.timestamp {
            let lag = (Utc::now() - ts).num_milliseconds() as f64 / 1000.0;
            if lag >= 0.0 {
                histogram!(EVENT_LAG).record(lag);
            }
        }

        // Threat intel, détection, corrélation (voir pipeline.rs)
        // heure de détection réelle : sert à mesurer la latence (event.created - @timestamp)
        alerts.extend(pipeline.analyze(&mut raw, seq, Utc::now()));
        processed.push(message);
    }
    pipeline.housekeeping();
    if processed.is_empty() {
        return Ok((0, 0));
    }
    // ATT&CK, threat intel externe, score de risque
    pipeline.enrich(&mut alerts).await;

    match deliver(&alerts, js, opensearch).await {
        Ok(()) => {
            for a in &alerts {
                counter!(ALERTS, "rule_id" => a.rule.id.clone(), "rule" => a.rule.name.clone(), "level" => a.siem.level.as_str(), "ruleset" => a.rule.ruleset.clone())
                    .increment(1);
                info!(alert_id = %a.event.id, rule = %a.rule.name, level = %a.siem.level, risk = a.event.risk_score, "{}", a.message);
            }
            for m in &processed {
                m.ack()
                    .await
                    .map_err(|e| anyhow::anyhow!("acquittement : {e}"))?;
            }
        }
        Err(e) => {
            error!(
                "écriture des alertes impossible : {e:#} ; {} événement(s) renvoyé(s) en file",
                processed.len()
            );
            pipeline.rollback(checkpoint);
            for m in &processed {
                let _ = m.ack_with(AckKind::Nak(Some(RETRY_DELAY))).await;
            }
            return Ok((0, 0));
        }
    }
    Ok((processed.len() as u64, alerts.len() as u64))
}

/// Copie un événement invalide dans le stream DLQ (sujet `dlq.events`), avec la
/// raison et la position d'origine. `Nats-Msg-Id` dérivé de la position : une
/// redistribution du même message n'ajoute pas de doublon dans la DLQ.
async fn to_dlq(
    js: &jetstream::Context,
    message: &jetstream::Message,
    seq: u64,
    reason: validate::Invalid,
) -> Result<()> {
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("Nats-Msg-Id", format!("dlq-events-{seq}").as_str());
    headers.insert("Siem-Dlq-Reason", reason.as_str());
    headers.insert("Siem-Dlq-Stream-Seq", seq.to_string().as_str());
    headers.insert("Siem-Dlq-Subject", message.subject.as_str());
    js.publish_with_headers("dlq.events", headers, message.payload.clone())
        .await
        .map_err(|e| anyhow::anyhow!("publication : {e}"))?
        .await
        .map_err(|e| anyhow::anyhow!("accusé de réception : {e}"))?;
    Ok(())
}

/// OpenSearch (stockage, recherche) puis NATS (alerting temps réel, phase 5).
async fn deliver(alerts: &[Alert], js: &jetstream::Context, opensearch: &OpenSearch) -> Result<()> {
    if alerts.is_empty() {
        return Ok(());
    }
    opensearch.index_alerts(alerts).await.inspect_err(|_| {
        counter!(OUTPUT_ERRORS, "output" => "opensearch").increment(1);
    })?;

    let mut acks = Vec::with_capacity(alerts.len());
    for a in alerts {
        // Nats-Msg-Id : JetStream ignore un second message portant le même id
        // (fenêtre de déduplication) -> pas de doublon côté NATS non plus.
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", a.event.id.as_str());
        let ack = js
            .publish_with_headers(
                format!("alerts.{}", a.siem.level),
                headers,
                serde_json::to_vec(a)?.into(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("publication NATS : {e}"))?;
        acks.push(ack);
    }
    for ack in acks {
        ack.await.map_err(|e| {
            counter!(OUTPUT_ERRORS, "output" => "nats").increment(1);
            anyhow::anyhow!("accusé de réception NATS : {e}")
        })?;
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("installation du gestionnaire SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
