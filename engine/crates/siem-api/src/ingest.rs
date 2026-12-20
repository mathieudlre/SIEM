//! Alimentation de alert_state depuis le stream NATS ALERTS (lot 6).
//! Consommateur durable « siem-api » : au premier démarrage, il reprend les
//! alertes encore présentes dans le stream (7 jours) ; ensuite, il reprend là où
//! il s'était arrêté. L'insertion est idempotente : une redistribution est sans effet.

use anyhow::{Context, Result};
use async_nats::jetstream::{self, AckKind, consumer::PullConsumer, consumer::pull};
use futures::StreamExt;
use metrics::counter;
use siem_core::Alert;
use sqlx::PgPool;
use std::time::Duration;
use tracing::{error, info, warn};

use crate::db;

pub async fn consumer(js: &jetstream::Context) -> Result<PullConsumer> {
    let stream = js.get_stream("ALERTS").await.context("stream ALERTS")?;
    stream
        .get_or_create_consumer(
            "siem-api",
            pull::Config {
                durable_name: Some("siem-api".into()),
                deliver_policy: jetstream::consumer::DeliverPolicy::All,
                ack_policy: jetstream::consumer::AckPolicy::Explicit,
                filter_subject: "alerts.>".into(),
                ..Default::default()
            },
        )
        .await
        .context("consommateur siem-api")
}

pub async fn run(consumer: PullConsumer, pool: PgPool) {
    loop {
        let batch = consumer
            .fetch()
            .max_messages(100)
            .expires(Duration::from_secs(2))
            .messages()
            .await;
        let Ok(mut batch) = batch else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };
        while let Some(Ok(msg)) = batch.next().await {
            let alert: Alert = match serde_json::from_slice(&msg.payload) {
                Ok(a) => a,
                Err(e) => {
                    warn!("alerte illisible ignorée : {e}");
                    let _ = msg.ack_with(AckKind::Term).await;
                    continue;
                }
            };
            match db::insert_alert(&pool, &alert).await {
                Ok(new) => {
                    if new {
                        counter!("siem_api_alerts_ingested_total").increment(1);
                        info!(alert = %alert.event.id, rule = %alert.rule.name, "alerte enregistrée");
                    }
                    let _ = msg.ack().await;
                }
                Err(e) => {
                    // base indisponible : l'alerte reviendra
                    error!("enregistrement de l'alerte : {e:#}");
                    let _ = msg
                        .ack_with(AckKind::Nak(Some(Duration::from_secs(10))))
                        .await;
                }
            }
        }
    }
}
