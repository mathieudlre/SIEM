//! Canaux d'envoi : Discord (webhook), email (SMTP), et journal (toujours actif).

use anyhow::{Context, Result, bail};
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::Value;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;

/// Webhook Discord. Limite de l'API : environ 30 messages par minute et par
/// webhook ; au-delà, HTTP 429 avec le délai d'attente à respecter. On s'impose
/// donc un espacement minimal (25 messages/minute) pour ne pas l'atteindre.
pub struct Discord {
    http: reqwest::Client,
    url: String,
    max_retries: u32,
    min_spacing: Duration,
    next_slot: Mutex<Option<Instant>>,
}

impl Discord {
    pub fn new(url: String) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Discord {
            http,
            url,
            max_retries: 3,
            min_spacing: Duration::from_millis(2400),
            next_slot: Mutex::new(None),
        })
    }

    /// Attend le prochain créneau libre (sans garder le verrou pendant l'attente).
    async fn pace(&self) {
        let wait = {
            let mut slot = self.next_slot.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let at = slot.map_or(now, |s| s.max(now));
            *slot = Some(at + self.min_spacing);
            at - now
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    pub async fn send(&self, payload: &Value) -> Result<()> {
        self.pace().await;
        for attempt in 0..=self.max_retries {
            let resp = self
                .http
                .post(&self.url)
                .json(payload)
                .send()
                .await
                .context("envoi Discord")?;
            let status = resp.status();
            if status.is_success() {
                return Ok(());
            }
            if attempt == self.max_retries {
                bail!("Discord : HTTP {status} après {} tentatives", attempt + 1);
            }
            let wait = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                // Discord indique le délai à respecter (secondes, fractionnaires)
                let body: Value = resp.json().await.unwrap_or_default();
                Duration::from_secs_f64(
                    body["retry_after"].as_f64().unwrap_or(1.0).clamp(0.1, 60.0),
                )
            } else if status.is_server_error() {
                Duration::from_secs(2u64.pow(attempt))
            } else {
                // 4xx autre que 429 : webhook invalide ou supprimé, réessayer ne sert à rien
                bail!("Discord : HTTP {status} (webhook invalide ou supprimé ?)");
            };
            warn!(%status, attempt, wait_ms = wait.as_millis() as u64, "Discord : nouvel essai");
            tokio::time::sleep(wait).await;
        }
        unreachable!()
    }
}

pub struct Email {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: String,
    to: Vec<String>,
}

impl Email {
    /// smtp_url : smtp://hote:port (clair, ex. Mailpit du lab), smtps://... (TLS),
    /// avec identifiants éventuels : smtp://utilisateur:motdepasse@hote:587?tls=required
    pub fn new(smtp_url: &str, from: String, to: Vec<String>) -> Result<Self> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .context("SMTP_URL invalide")?
            .timeout(Some(Duration::from_secs(10)))
            .build();
        Ok(Email {
            transport,
            from,
            to,
        })
    }

    pub async fn send(&self, subject: &str, body: String) -> Result<()> {
        let mut builder = Message::builder()
            .from(self.from.parse().context("adresse d'expéditeur")?)
            .subject(subject);
        for to in &self.to {
            builder = builder.to(to
                .parse()
                .with_context(|| format!("adresse invalide : {to}"))?);
        }
        let msg = builder.header(ContentType::TEXT_PLAIN).body(body)?;
        self.transport.send(msg).await.context("envoi SMTP")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn retries_after_discord_rate_limit() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(429)
                    .set_body_json(json!({"retry_after": 0.2, "global": false})),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(
                json!({"allowed_mentions": {"parse": []}}),
            ))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let d = Discord::new(server.uri()).unwrap();
        d.send(&json!({"allowed_mentions": {"parse": []}, "embeds": []}))
            .await
            .unwrap();
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "un 429 puis un succès"
        );
    }

    #[tokio::test]
    async fn messages_are_spaced_to_stay_under_discord_limit() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let mut d = Discord::new(server.uri()).unwrap();
        d.min_spacing = Duration::from_millis(200);
        let start = Instant::now();
        for _ in 0..3 {
            d.send(&json!({})).await.unwrap();
        }
        assert!(
            start.elapsed() >= Duration::from_millis(400),
            "3 envois = au moins 2 espacements"
        );
    }

    #[tokio::test]
    async fn invalid_webhook_is_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let d = Discord::new(server.uri()).unwrap();
        assert!(d.send(&json!({})).await.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
