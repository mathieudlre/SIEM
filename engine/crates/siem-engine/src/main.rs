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
mod opensearch;
mod telemetry;

use anyhow::{Context, Result};
use async_nats::jetstream::{self, AckKind, consumer::PullConsumer, consumer::pull};
use chrono::Utc;
use futures::StreamExt;
use metrics::{counter, gauge, histogram};
use serde_json::Value;
use siem_core::{Alert, EcsEvent};
use siem_sigma::{Detector, DetectorConfig};
use std::time::{Duration, Instant};
use telemetry::{
    ALERTS, DETECTION_DURATION, EVENT_LAG, EVENTS_INVALID, EVENTS_RECEIVED, OUTPUT_ERRORS,
    RULES_LOADED,
};
use tracing::{error, info, warn};

use config::Config;
use opensearch::OpenSearch;

/// Délai avant de reproposer un lot dont les alertes n'ont pas pu être écrites.
const RETRY_DELAY: Duration = Duration::from_secs(10);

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

    let detector = Detector::load(&DetectorConfig {
        rules_dir: cfg.rules_dir.clone(),
        pipeline_file: cfg.pipeline_file.clone(),
        logsources_file: cfg.logsources_file.clone(),
    })?;
    gauge!(RULES_LOADED).set(detector.rule_count() as f64);
    for (id, title) in detector.rules() {
        info!(rule_id = id, "règle chargée : {title}");
    }

    let opensearch = OpenSearch::new(
        &cfg.opensearch_url,
        &cfg.opensearch_user,
        &cfg.opensearch_password,
        cfg.opensearch_tls_insecure,
    )?;

    let client = async_nats::ConnectOptions::new()
        .name("siem-engine")
        .user_and_password(cfg.nats_user.clone(), cfg.nats_password.clone())
        .retry_on_initial_connect()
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

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                // Un lot interrompu n'est pas acquitté : il sera redistribué.
                info!("arrêt demandé");
                break;
            }
            result = process_batch(&consumer, &js, &detector, &opensearch, &cfg) => {
                if let Err(e) = result {
                    error!("erreur de consommation : {e:#}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }
    Ok(())
}

async fn process_batch(
    consumer: &PullConsumer,
    js: &jetstream::Context,
    detector: &Detector,
    opensearch: &OpenSearch,
    cfg: &Config,
) -> Result<()> {
    let mut batch = consumer
        .fetch()
        .max_messages(cfg.batch_size)
        .expires(cfg.batch_wait)
        .messages()
        .await
        .context("demande d'un lot")?;

    let now = Utc::now();
    let mut processed = Vec::new();
    let mut alerts = Vec::new();
    while let Some(message) = batch.next().await {
        let message = message.map_err(|e| anyhow::anyhow!("lecture du lot : {e}"))?;
        let seq = message
            .info()
            .map(|i| i.stream_sequence)
            .unwrap_or_default();

        // Désérialisation : JSON générique (pour Sigma) puis vue typée (pour l'alerte)
        let raw: Value = match serde_json::from_slice(&message.payload) {
            Ok(v) => v,
            Err(e) => {
                counter!(EVENTS_INVALID).increment(1);
                warn!(seq, "message illisible écarté : {e}");
                // Term : message empoisonné, inutile de le redistribuer
                let _ = message.ack_with(AckKind::Term).await;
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

        let started = Instant::now();
        let matches = detector.detect(&raw);
        histogram!(DETECTION_DURATION).record(started.elapsed().as_secs_f64());

        for m in &matches {
            alerts.push(Alert::from_match(m, &event, &raw, &seq.to_string(), now));
        }
        processed.push(message);
    }
    if processed.is_empty() {
        return Ok(());
    }

    match deliver(&alerts, js, opensearch).await {
        Ok(()) => {
            for a in &alerts {
                counter!(ALERTS, "rule_id" => a.rule.id.clone(), "rule" => a.rule.name.clone(), "level" => a.siem.level.as_str())
                    .increment(1);
                info!(alert_id = %a.event.id, rule = %a.rule.name, level = %a.siem.level, "{}", a.message);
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
            for m in &processed {
                let _ = m.ack_with(AckKind::Nak(Some(RETRY_DELAY))).await;
            }
        }
    }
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
