//! Documents de santé de la pipeline (index siem-health-*), un toutes les 30 s.
//!
//! Prometheus (http://localhost:9090) garde les métriques fines ; ces documents
//! rendent la santé visible DANS OpenSearch Dashboards, à côté des alertes :
//! - débit (événements par seconde) : tombe à 0 si une source se tait ;
//! - retard de consommation (messages en attente dans NATS) : grimpe si le
//!   moteur ne suit plus.

use crate::pipeline::Pipeline;
use crate::telemetry::{
    CONSUMER_ACK_PENDING, CONSUMER_PENDING, STREAM_BYTES, STREAM_MAX_BYTES, STREAM_MESSAGES,
};
use async_nats::jetstream::consumer::PullConsumer;
use async_nats::jetstream::stream::Stream;
use chrono::Utc;
use metrics::gauge;
use serde_json::{Value, json};
use std::time::Instant;

pub fn index_name() -> String {
    format!("siem-health-{}", Utc::now().format("%Y.%m.%d"))
}

/// Compteurs accumulés depuis le dernier document de santé.
pub struct Window {
    events: u64,
    alerts: u64,
    since: Instant,
}

impl Default for Window {
    fn default() -> Self {
        Window {
            events: 0,
            alerts: 0,
            since: Instant::now(),
        }
    }
}

impl Window {
    pub fn add(&mut self, events: u64, alerts: u64) {
        self.events += events;
        self.alerts += alerts;
    }

    /// Construit le document et remet les compteurs à zéro.
    pub async fn report(
        &mut self,
        consumer: &PullConsumer,
        stream: &Stream,
        pipeline: &Pipeline,
    ) -> Value {
        let elapsed = self.since.elapsed().as_secs_f64().max(0.001);
        // Le consommateur durable connaît son retard : messages pas encore livrés
        // (num_pending) et livrés mais pas encore acquittés (num_ack_pending).
        let mut consumer = consumer.clone();
        let (pending, ack_pending) = match consumer.info().await {
            Ok(i) => (i.num_pending, i.num_ack_pending as u64),
            Err(_) => (0, 0),
        };
        gauge!(CONSUMER_PENDING).set(pending as f64);
        gauge!(CONSUMER_ACK_PENDING).set(ack_pending as f64);
        // Occupation du stream : avec « discard old », un stream plein SUPPRIME les
        // événements les plus anciens, analysés ou non (alerte Prometheus au lot 2).
        let mut stream = stream.clone();
        let usage = match stream.info().await {
            Ok(i) => {
                gauge!(STREAM_BYTES).set(i.state.bytes as f64);
                gauge!(STREAM_MESSAGES).set(i.state.messages as f64);
                if i.config.max_bytes > 0 {
                    gauge!(STREAM_MAX_BYTES).set(i.config.max_bytes as f64);
                }
                usage_ratio(i.state.bytes, i.config.max_bytes)
            }
            Err(_) => None,
        };
        let doc = json!({
            "@timestamp": Utc::now(),
            "event": {"kind": "metric", "module": "siem", "dataset": "siem.health"},
            "service": {"name": "siem-engine", "version": env!("CARGO_PKG_VERSION")},
            "siem": {"health": {
                "interval_s": elapsed.round(),
                "events": self.events,
                "alerts": self.alerts,
                "events_per_s": (self.events as f64 / elapsed * 100.0).round() / 100.0,
                "consumer_pending": pending,
                "consumer_ack_pending": ack_pending,
                "stream_usage": usage,
                "correlation_groups": pipeline.correlation_groups(),
                "rules": pipeline.detector.rule_count() + pipeline.correlation_count(),
            }}
        });
        *self = Window::default();
        doc
    }
}

/// Part du plafond d'octets occupée (0.0 à 1.0) ; `None` si le stream n'a pas de
/// plafond (`max_bytes` négatif ou nul pour NATS).
pub fn usage_ratio(bytes: u64, max_bytes: i64) -> Option<f64> {
    (max_bytes > 0).then(|| (bytes as f64 / max_bytes as f64).min(1.0))
}

#[cfg(test)]
mod tests {
    use super::usage_ratio;

    #[test]
    fn stream_usage_ratio() {
        assert_eq!(usage_ratio(0, 1000), Some(0.0));
        assert_eq!(usage_ratio(800, 1000), Some(0.8));
        assert_eq!(usage_ratio(1500, 1000), Some(1.0)); // borné
        assert_eq!(usage_ratio(10, -1), None); // pas de plafond
        assert_eq!(usage_ratio(10, 0), None);
    }
}
