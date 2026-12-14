//! Écriture des alertes dans OpenSearch via l'API `_bulk`.
//!
//! On parle directement HTTP (reqwest) plutôt que d'utiliser un client
//! OpenSearch : l'API bulk tient en quelques lignes et reste visible.
//! Format NDJSON : une ligne d'action, puis une ligne de document.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use siem_core::Alert;

pub struct OpenSearch {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
}

impl OpenSearch {
    /// `ca_file` : certificat de l'autorité du lab (certs-init) ; le certificat
    /// d'OpenSearch est alors VÉRIFIÉ. `tls_insecure` ne sert qu'au dépannage.
    pub fn new(
        url: &str,
        user: &str,
        password: &str,
        ca_file: Option<&std::path::Path>,
        tls_insecure: bool,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(tls_insecure)
            .timeout(std::time::Duration::from_secs(30));
        if let Some(path) = ca_file {
            let pem = std::fs::read(path)
                .with_context(|| format!("lecture de la CA {}", path.display()))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let http = builder.build()?;
        Ok(OpenSearch {
            http,
            url: url.trim_end_matches('/').to_owned(),
            user: user.to_owned(),
            password: password.to_owned(),
        })
    }

    /// Indexe les alertes. `_id` = identifiant déterministe de l'alerte :
    /// une réécriture après redistribution remplace le document, sans doublon.
    pub async fn index_alerts(&self, alerts: &[Alert]) -> Result<()> {
        if alerts.is_empty() {
            return Ok(());
        }
        let body = bulk_body(alerts)?;
        let resp = self
            .http
            .post(format!("{}/_bulk", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await
            .context("requête _bulk")?;
        let status = resp.status();
        let json: Value = resp.json().await.context("réponse _bulk illisible")?;
        if !status.is_success() {
            bail!("_bulk HTTP {status} : {json}");
        }
        if json["errors"].as_bool() == Some(true) {
            let first = json["items"]
                .as_array()
                .and_then(|items| items.iter().find(|i| i["index"]["error"].is_object()))
                .map(|i| i["index"]["error"].to_string())
                .unwrap_or_default();
            bail!("_bulk : au moins un document refusé : {first}");
        }
        Ok(())
    }
}

impl OpenSearch {
    /// Indexe un document isolé (identifiant attribué par OpenSearch).
    pub async fn index_document(&self, index: &str, doc: &Value) -> Result<()> {
        let resp = self
            .http
            .post(format!("{}/{index}/_doc", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .json(doc)
            .send()
            .await
            .context("indexation d'un document")?;
        if !resp.status().is_success() {
            bail!(
                "HTTP {} : {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        Ok(())
    }
}

fn bulk_body(alerts: &[Alert]) -> Result<String> {
    let mut body = String::new();
    for a in alerts {
        body.push_str(&json!({"index": {"_index": a.index_name(), "_id": a.event.id}}).to_string());
        body.push('\n');
        body.push_str(&serde_json::to_string(a)?);
        body.push('\n');
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use siem_core::{EcsEvent, Level, RuleMatch};

    #[test]
    fn bulk_body_is_ndjson_with_deterministic_ids() {
        let m = RuleMatch {
            rule_id: "r1".into(),
            title: "t".into(),
            description: None,
            level: Level::Low,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let raw = json!({});
        let ev = EcsEvent::from_value(&raw).unwrap();
        let a = Alert::from_match(&m, &ev, &raw, "1", chrono::Utc::now());
        let body = bulk_body(std::slice::from_ref(&a)).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        let action: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(action["index"]["_id"], a.event.id);
        assert!(
            body.ends_with('\n'),
            "le bulk NDJSON doit finir par un saut de ligne"
        );
    }
}
