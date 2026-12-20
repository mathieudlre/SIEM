//! Écriture dans le journal d'audit chaîné (ADR-0008).
//!
//! Depuis le lot 6b, le journal fait foi dans PostgreSQL : le SOAR n'écrit plus
//! dans OpenSearch, il transmet ses faits de service à `siem-api` (écoute
//! interne en TLS mutuel, identité `siem-soar` exigée), qui les chaîne en base.
//! `siem-api` impose l'acteur `siem-soar` et le type « service » : le SOAR ne
//! peut pas écrire au nom d'un humain.

use anyhow::{Context, Result, bail};
use metrics::counter;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use tracing::error;

pub enum AuditSink {
    /// `siem-api` (URL de base de l'écoute interne) avec un client mTLS
    Remote {
        client: reqwest::Client,
        url: String,
    },
    /// Tests : enregistrements gardés en mémoire
    #[allow(dead_code)]
    Memory(std::sync::Mutex<Vec<Entry>>),
}

impl AuditSink {
    pub async fn write(&self, entry: Entry) -> Result<()> {
        let res = match self {
            AuditSink::Remote { client, url } => post(client, url, &entry).await,
            AuditSink::Memory(m) => {
                m.lock().unwrap_or_else(|e| e.into_inner()).push(entry);
                Ok(())
            }
        };
        if let Err(e) = &res {
            counter!("siem_audit_write_errors_total").increment(1);
            error!("journal d'audit : {e:#}");
        }
        res
    }

    /// Fait d'un service (proposition, exécution automatique, expiration) : un
    /// échec d'écriture est compté et journalisé, sans bloquer la réponse.
    pub async fn service(&self, action: &str, outcome: Outcome, object_id: &str, details: Value) {
        let _ = self
            .write(
                Entry::new(
                    "siem-soar",
                    ActorType::Service,
                    action,
                    outcome,
                    ("soar_action", object_id),
                )
                .details(details),
            )
            .await;
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        AuditSink::Memory(std::sync::Mutex::new(vec![]))
    }
}

/// Corps envoyé à `POST /internal/audit` (l'acteur est fixé par siem-api)
pub fn payload(entry: &Entry) -> Value {
    json!({
        "action": entry.action,
        "outcome": entry.outcome,
        "object_type": entry.object_type,
        "object_id": entry.object_id,
        "details": entry.details,
    })
}

async fn post(client: &reqwest::Client, url: &str, entry: &Entry) -> Result<()> {
    let resp = client
        .post(format!("{}/internal/audit", url.trim_end_matches('/')))
        .json(&payload(entry))
        .send()
        .await
        .context("siem-api injoignable")?;
    let status = resp.status();
    if !status.is_success() {
        bail!(
            "siem-api a refusé l'enregistrement ({status}) : {}",
            resp.text().await.unwrap_or_default()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn remote_sink_posts_the_fact_without_any_actor() {
        let api = MockServer::start().await;
        let entry = Entry::new(
            "alice",
            ActorType::Human,
            "soar.proposed",
            Outcome::Success,
            ("soar_action", "a1"),
        )
        .details(json!({"mode": "approval"}));
        Mock::given(method("POST"))
            .and(path("/internal/audit"))
            .and(body_json(json!({"action": "soar.proposed", "outcome": "success", "object_type": "soar_action", "object_id": "a1", "details": {"mode": "approval"}})))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&api)
            .await;
        let sink = AuditSink::Remote {
            client: reqwest::Client::new(),
            url: api.uri(),
        };
        sink.write(entry.clone()).await.unwrap();
        // refus de siem-api : erreur remontée (l'alerte sera retraitée)
        let down = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let sink = AuditSink::Remote {
            client: reqwest::Client::new(),
            url: down.uri(),
        };
        assert!(sink.write(entry).await.is_err());
    }
}
