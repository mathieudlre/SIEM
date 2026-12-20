//! `siemctl soar` : validation des actions de réponse en ligne de commande.
//! Authentification par le jeton d'API PERSONNEL (SIEM_API_TOKEN, créé par
//! « siemctl user add ») : chaque décision est signée par ce compte et inscrite au
//! journal d'audit en base par siem-api, qui transmet au SOAR (ADR-0005, ADR-0008).

use anyhow::{Context, Result, bail};
use serde_json::Value;

pub struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Client {
    pub fn new(url: String, token: String) -> Result<Self> {
        Ok(Client {
            http: reqwest::Client::builder().build()?,
            url: url.trim_end_matches('/').into(),
            token,
        })
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Value> {
        let resp = req
            .bearer_auth(&self.token)
            .send()
            .await
            .context("siem-api injoignable (port 9104)")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or(body);
            bail!("HTTP {status} : {msg}");
        }
        Ok(serde_json::from_str(&body)?)
    }

    pub async fn list(&self, status: Option<&str>) -> Result<()> {
        let mut req = self.http.get(format!("{}/api/actions", self.url));
        if let Some(s) = status {
            req = req.query(&[("status", s)]);
        }
        let actions = self.send(req).await?;
        let list = actions.as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            println!("aucune action");
        }
        for a in list {
            println!(
                "{}  {:<17} {:<9} {:<16} {:<18} {}",
                a["id"].as_str().unwrap_or_default(),
                a["status"].as_str().unwrap_or_default(),
                a["mode"].as_str().unwrap_or_default(),
                a["action"]["type"].as_str().unwrap_or_default(),
                a["action"]["target"].as_str().unwrap_or_default(),
                a["playbook"]["name"].as_str().unwrap_or_default()
            );
        }
        Ok(())
    }

    pub async fn show(&self, id: &str) -> Result<()> {
        let a = self
            .send(self.http.get(format!("{}/api/actions/{id}", self.url)))
            .await?;
        println!("{}", serde_json::to_string_pretty(&a)?);
        Ok(())
    }

    pub async fn decide(&self, id: &str, verb: &str) -> Result<()> {
        // En-tête anti-CSRF exigé par l'API pour toute requête POST
        let req = self
            .http
            .post(format!("{}/api/actions/{id}/{verb}", self.url))
            .header("X-SIEM-Request", "siemctl");
        let a = self.send(req).await?;
        let last = a["history"]
            .as_array()
            .and_then(|h| h.last())
            .cloned()
            .unwrap_or_default();
        println!(
            "{} -> {} : {}",
            id,
            a["status"].as_str().unwrap_or_default(),
            last["detail"].as_str().unwrap_or_default()
        );
        Ok(())
    }
}
