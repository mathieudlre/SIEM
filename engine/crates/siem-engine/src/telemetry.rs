//! Journaux (tracing) et métriques Prometheus.
//!
//! Métriques exposées sur http://<METRICS_ADDR>/metrics :
//!   siem_events_received_total{module}       événements consommés (EPS = rate(...))
//!   siem_events_invalid_total{reason}         événements invalides, envoyés dans la DLQ
//!   siem_alerts_total{rule_id,rule,level}     alertes par règle
//!   siem_detection_duration_seconds           temps d'évaluation Sigma par événement
//!   siem_event_lag_seconds                    délai @timestamp -> détection (latence de bout en bout)
//!   siem_output_errors_total{output}          échecs d'écriture (opensearch, nats)
//!   siem_rules_loaded                         nombre de règles chargées
//!   siem_consumer_pending                     messages du stream EVENTS pas encore livrés au moteur
//!   siem_consumer_ack_pending                 messages livrés, pas encore acquittés
//!   siem_events_stream_bytes / _messages      occupation du stream EVENTS
//!   siem_events_stream_max_bytes              plafond du stream (au-delà : les plus anciens sont SUPPRIMÉS)

use anyhow::Result;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use std::net::SocketAddr;

pub const EVENTS_RECEIVED: &str = "siem_events_received_total";
pub const EVENTS_INVALID: &str = "siem_events_invalid_total";
pub const ALERTS: &str = "siem_alerts_total";
pub const DETECTION_DURATION: &str = "siem_detection_duration_seconds";
pub const EVENT_LAG: &str = "siem_event_lag_seconds";
pub const OUTPUT_ERRORS: &str = "siem_output_errors_total";
pub const RULES_LOADED: &str = "siem_rules_loaded";
pub const CONSUMER_PENDING: &str = "siem_consumer_pending";
pub const CONSUMER_ACK_PENDING: &str = "siem_consumer_ack_pending";
pub const STREAM_BYTES: &str = "siem_events_stream_bytes";
pub const STREAM_MESSAGES: &str = "siem_events_stream_messages";
pub const STREAM_MAX_BYTES: &str = "siem_events_stream_max_bytes";

pub fn init_logging(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// Démarre l'exporteur Prometheus (serveur HTTP intégré, dans le runtime tokio).
pub fn init_metrics(addr: SocketAddr) -> Result<()> {
    PrometheusBuilder::new()
        .with_http_listener(addr)
        // Évaluation Sigma : de la microseconde à la dizaine de millisecondes
        .set_buckets_for_metric(
            Matcher::Full(DETECTION_DURATION.into()),
            &[
                0.000_01, 0.000_05, 0.000_1, 0.000_5, 0.001, 0.005, 0.01, 0.05,
            ],
        )?
        // Latence de bout en bout : de 100 ms à 5 minutes
        .set_buckets_for_metric(
            Matcher::Full(EVENT_LAG.into()),
            &[0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 300.0],
        )?
        .install()?;
    metrics::describe_counter!(EVENTS_RECEIVED, "Événements consommés depuis NATS");
    metrics::describe_counter!(
        EVENTS_INVALID,
        "Événements invalides envoyés dans la DLQ, par raison (json, not_object, depth, timestamp, module)"
    );
    metrics::describe_counter!(ALERTS, "Alertes produites, par règle");
    metrics::describe_histogram!(
        DETECTION_DURATION,
        metrics::Unit::Seconds,
        "Durée d'évaluation Sigma par événement"
    );
    metrics::describe_histogram!(
        EVENT_LAG,
        metrics::Unit::Seconds,
        "Délai entre @timestamp et la détection"
    );
    metrics::describe_counter!(OUTPUT_ERRORS, "Échecs d'écriture des alertes");
    metrics::describe_gauge!(RULES_LOADED, "Règles Sigma chargées");
    metrics::describe_gauge!(
        CONSUMER_PENDING,
        "Messages du stream EVENTS pas encore livrés au moteur"
    );
    metrics::describe_gauge!(
        CONSUMER_ACK_PENDING,
        "Messages livrés au moteur, pas encore acquittés"
    );
    metrics::describe_gauge!(
        STREAM_BYTES,
        metrics::Unit::Bytes,
        "Octets occupés par le stream EVENTS"
    );
    metrics::describe_gauge!(STREAM_MESSAGES, "Messages présents dans le stream EVENTS");
    metrics::describe_gauge!(
        STREAM_MAX_BYTES,
        metrics::Unit::Bytes,
        "Plafond du stream EVENTS (discard old : au-delà, les plus anciens sont supprimés)"
    );
    Ok(())
}

/// Sonde de santé pour Docker : GET /metrics sur l'adresse locale, code 200 attendu.
/// (Pas de curl dans l'image : le binaire sert lui-même de sonde.)
pub fn healthcheck(addr: SocketAddr) -> bool {
    use std::io::{Read, Write};
    let local = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&local, std::time::Duration::from_secs(2))
    else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    if s.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut head = [0u8; 16];
    s.read(&mut head).is_ok_and(|n| {
        head[..n].starts_with(b"HTTP/1.1 200") || head[..n].starts_with(b"HTTP/1.0 200")
    })
}
