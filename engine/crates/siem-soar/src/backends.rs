//! Accès extérieurs du SOAR : journal (OpenSearch) et agents (lab-agent).

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::time::Duration;

use crate::playbook::ActionKind;
use crate::record::ActionRecord;

pub const INDEX: &str = "siem-soar-actions";

pub struct Store {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
}

impl Store {
    /// `ca_file` : autorité du lab ; le certificat d'OpenSearch est alors vérifié
    pub fn new(
        url: &str,
        user: &str,
        password: &str,
        ca_file: Option<&str>,
        tls_insecure: bool,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(tls_insecure)
            .timeout(Duration::from_secs(15));
        if let Some(path) = ca_file {
            let pem = std::fs::read(path).with_context(|| format!("lecture de la CA {path}"))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let http = builder.build()?;
        Ok(Store {
            http,
            url: url.trim_end_matches('/').into(),
            user: user.into(),
            password: password.into(),
        })
    }

    /// Écrit (ou remplace) l'action ; visible immédiatement (refresh=wait_for)
    pub async fn put(&self, r: &ActionRecord) -> Result<()> {
        let resp = self
            .http
            .put(format!(
                "{}/{INDEX}/_doc/{}?refresh=wait_for",
                self.url, r.id
            ))
            .basic_auth(&self.user, Some(&self.password))
            .json(r)
            .send()
            .await
            .context("écriture du journal SOAR")?;
        if !resp.status().is_success() {
            bail!(
                "journal SOAR : HTTP {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        Ok(())
    }

    pub async fn get(&self, id: &str) -> Result<Option<ActionRecord>> {
        let resp = self
            .http
            .get(format!("{}/{INDEX}/_doc/{id}", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .send()
            .await
            .context("lecture du journal SOAR")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body: Value = resp.json().await?;
        if body["found"] != true {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(body["_source"].clone())?))
    }

    pub async fn list(&self, status: Option<&str>, size: usize) -> Result<Vec<ActionRecord>> {
        let query = match status {
            Some(s) => json!({"term": {"status": s}}),
            None => json!({"match_all": {}}),
        };
        let resp = self
            .http
            .post(format!("{}/{INDEX}/_search", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .json(&json!({"size": size, "sort": [{"updated": "desc"}], "query": query}))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        let body: Value = resp.json().await?;
        Ok(body["hits"]["hits"]
            .as_array()
            .map(|h| {
                h.iter()
                    .filter_map(|x| serde_json::from_value(x["_source"].clone()).ok())
                    .collect()
            })
            .unwrap_or_default())
    }
}

/// Identité TLS du SOAR auprès des agents (ADR-0007) : CA du lab et certificat
/// client `siem-soar`, en PEM.
pub struct AgentTls {
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl AgentTls {
    pub fn from_files(ca: &str, cert: &str, key: &str) -> Result<Self> {
        let read = |p: &str| std::fs::read(p).with_context(|| format!("lecture de {p}"));
        Ok(AgentTls {
            ca_pem: read(ca)?,
            cert_pem: read(cert)?,
            key_pem: read(key)?,
        })
    }
}

/// Client d'un lab-agent (https://<hôte>:7070) : TLS mutuel ET jeton.
pub struct Agent {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Agent {
    /// HTTPS obligatoire ; seule la CA du lab est reconnue (pas les autorités
    /// publiques) ; le SOAR présente son certificat client.
    pub fn new(base: &str, token: &str, tls: &AgentTls) -> Result<Self> {
        if !base.starts_with("https://") {
            bail!("agent {base} : HTTPS obligatoire (ADR-0007)");
        }
        let mut identity = tls.cert_pem.clone();
        identity.push(b'\n');
        identity.extend_from_slice(&tls.key_pem);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .https_only(true)
            .tls_certs_only([
                reqwest::Certificate::from_pem(&tls.ca_pem).context("CA du lab illisible")?
            ])
            .identity(
                reqwest::Identity::from_pem(&identity)
                    .context("certificat client du SOAR illisible")?,
            )
            .build()?;
        Ok(Self::with_client(base, token, http))
    }

    /// Client HTTP fourni (tests contre un faux agent en HTTP)
    pub fn with_client(base: &str, token: &str, http: reqwest::Client) -> Self {
        Agent {
            http,
            base: base.trim_end_matches('/').into(),
            token: token.into(),
        }
    }

    async fn post(&self, endpoint: &str, body: &Value) -> Result<Value> {
        let resp = self
            .http
            .post(format!("{}{endpoint}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .with_context(|| format!("agent injoignable ({})", self.base))?;
        let status = resp.status();
        let json: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "agent : HTTP {status} : {}",
                json["error"].as_str().unwrap_or("erreur")
            );
        }
        Ok(json)
    }

    /// Exécute l'action ; renvoie (détail, données de retour arrière)
    pub async fn execute(
        &self,
        kind: ActionKind,
        target: &str,
        duration_secs: Option<u64>,
    ) -> Result<(String, Value)> {
        let (endpoint, body) = match kind {
            ActionKind::BlockIp => (
                "/v1/block-ip",
                json!({"ip": target, "duration_secs": duration_secs.unwrap_or(3600)}),
            ),
            ActionKind::DisableAccount => ("/v1/disable-account", json!({"user": target})),
            ActionKind::IsolateHost => ("/v1/isolate", json!({})),
        };
        let r = self.post(endpoint, &body).await?;
        Ok((
            r["detail"].as_str().unwrap_or_default().to_owned(),
            r["rollback"].clone(),
        ))
    }

    /// Défait une action à partir des données fournies par l'agent à l'exécution
    pub async fn rollback(&self, rollback: &Value) -> Result<String> {
        let endpoint = rollback["endpoint"]
            .as_str()
            .context("données de retour arrière incomplètes")?;
        // l'agent ne peut demander que ses propres points d'entrée
        if !endpoint.starts_with("/v1/") {
            bail!("point d'entrée de retour arrière refusé : {endpoint}");
        }
        let r = self.post(endpoint, &rollback["body"]).await?;
        Ok(r["detail"].as_str().unwrap_or_default().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn executes_then_rolls_back_through_the_agent() {
        let agent = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/block-ip"))
            .and(header("authorization", "Bearer jeton-de-test-0123456789"))
            .and(body_json(json!({"ip": "203.0.113.77", "duration_secs": 600})))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"ok": true, "detail": "bloquée", "rollback": {"endpoint": "/v1/unblock-ip", "body": {"ip": "203.0.113.77"}}}),
            ))
            .mount(&agent)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/unblock-ip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"ok": true, "detail": "débloquée"})),
            )
            .mount(&agent)
            .await;
        let a = Agent::with_client(
            &agent.uri(),
            "jeton-de-test-0123456789",
            reqwest::Client::new(),
        );
        let (detail, rollback) = a
            .execute(ActionKind::BlockIp, "203.0.113.77", Some(600))
            .await
            .unwrap();
        assert_eq!(detail, "bloquée");
        assert_eq!(a.rollback(&rollback).await.unwrap(), "débloquée");
    }

    #[test]
    fn agents_are_reached_over_https_only() {
        let tls = AgentTls {
            ca_pem: vec![],
            cert_pem: vec![],
            key_pem: vec![],
        };
        let err = Agent::new("http://victim-linux:7070", "t", &tls)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("HTTPS obligatoire"), "{err}");
    }

    #[tokio::test]
    async fn agent_errors_and_foreign_rollback_endpoints_are_refused() {
        let agent = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": "infrastructure du SIEM"})),
            )
            .mount(&agent)
            .await;
        let a = Agent::with_client(&agent.uri(), "t", reqwest::Client::new());
        let err = a
            .execute(ActionKind::BlockIp, "172.19.0.4", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("403") && err.contains("infrastructure du SIEM"),
            "{err}"
        );
        // des données de retour arrière ne peuvent pas viser une autre URL que l'agent
        assert!(
            a.rollback(&json!({"endpoint": "//evil.example/x", "body": {}}))
                .await
                .is_err()
        );
    }
}
