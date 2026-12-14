//! Fournisseurs de threat intel externes. Chacun répond à une seule question :
//! « cette IP est-elle malveillante ? » (Some(verdict)) ou non (None).

use crate::{IntelError, Verdict};
use serde_json::{Value, json};
use std::net::IpAddr;

pub enum Provider {
    AbuseIpDb(AbuseIpDb),
    Otx(Otx),
    Misp(Misp),
}

impl Provider {
    pub fn name(&self) -> &'static str {
        match self {
            Provider::AbuseIpDb(_) => "abuseipdb",
            Provider::Otx(_) => "otx",
            Provider::Misp(_) => "misp",
        }
    }

    pub async fn lookup(&self, ip: IpAddr) -> Result<Option<Verdict>, IntelError> {
        match self {
            Provider::AbuseIpDb(p) => p.lookup(ip).await,
            Provider::Otx(p) => p.lookup(ip).await,
            Provider::Misp(p) => p.lookup(ip).await,
        }
    }
}

fn http_err(provider: &'static str, e: impl std::fmt::Display) -> IntelError {
    IntelError::Provider {
        provider,
        message: e.to_string(),
    }
}

async fn json_or_error(
    provider: &'static str,
    resp: reqwest::Response,
) -> Result<Value, IntelError> {
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err(IntelError::RateLimited(provider));
    }
    let status = resp.status();
    if !status.is_success() {
        return Err(http_err(provider, format!("HTTP {status}")));
    }
    resp.json().await.map_err(|e| http_err(provider, e))
}

// ---------------------------------------------------------------- AbuseIPDB
/// https://docs.abuseipdb.com/#check-endpoint — offre gratuite : 1 000 requêtes/jour.
pub struct AbuseIpDb {
    pub http: reqwest::Client,
    pub base_url: String,
    pub api_key: String,
    /// Score de confiance (0-100) à partir duquel l'IP est jugée malveillante
    pub min_score: u64,
}

impl AbuseIpDb {
    async fn lookup(&self, ip: IpAddr) -> Result<Option<Verdict>, IntelError> {
        let resp = self
            .http
            .get(format!("{}/api/v2/check", self.base_url))
            .query(&[("ipAddress", ip.to_string()), ("maxAgeInDays", "90".into())])
            .header("Key", &self.api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| http_err("abuseipdb", e))?;
        let body = json_or_error("abuseipdb", resp).await?;
        let score = body["data"]["abuseConfidenceScore"].as_u64().unwrap_or(0);
        if score < self.min_score {
            return Ok(None);
        }
        let reports = body["data"]["totalReports"].as_u64().unwrap_or(0);
        let country = body["data"]["countryCode"].as_str().unwrap_or("?");
        Ok(Some(Verdict {
            provider: "abuseipdb".into(),
            confidence: if score >= 90 { "High" } else { "Medium" }.into(),
            description: Some(format!(
                "score {score}/100, {reports} signalement(s), pays {country}"
            )),
            reference: Some(format!("https://www.abuseipdb.com/check/{ip}")),
        }))
    }
}

// --------------------------------------------------------------- AlienVault OTX
/// https://otx.alienvault.com/api — un "pulse" est un rapport de menace partagé.
pub struct Otx {
    pub http: reqwest::Client,
    pub base_url: String,
    pub api_key: String,
    /// Nombre de pulses à partir duquel l'IP est jugée malveillante
    pub min_pulses: u64,
}

impl Otx {
    async fn lookup(&self, ip: IpAddr) -> Result<Option<Verdict>, IntelError> {
        let kind = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        let resp = self
            .http
            .get(format!(
                "{}/api/v1/indicators/{kind}/{ip}/general",
                self.base_url
            ))
            .header("X-OTX-API-KEY", &self.api_key)
            .send()
            .await
            .map_err(|e| http_err("otx", e))?;
        let body = json_or_error("otx", resp).await?;
        let pulses = body["pulse_info"]["count"].as_u64().unwrap_or(0);
        if pulses < self.min_pulses {
            return Ok(None);
        }
        Ok(Some(Verdict {
            provider: "otx".into(),
            confidence: if pulses >= 5 { "High" } else { "Medium" }.into(),
            description: Some(format!("{pulses} pulse(s) OTX")),
            reference: Some(format!("https://otx.alienvault.com/indicator/ip/{ip}")),
        }))
    }
}

// ------------------------------------------------------------------------ MISP
/// https://www.misp-project.org/openapi/ — attributs ip-src / ip-dst marqués to_ids.
pub struct Misp {
    pub http: reqwest::Client,
    pub base_url: String,
    pub api_key: String,
}

impl Misp {
    async fn lookup(&self, ip: IpAddr) -> Result<Option<Verdict>, IntelError> {
        let resp = self
            .http
            .post(format!("{}/attributes/restSearch", self.base_url))
            .header("Authorization", &self.api_key)
            .header("Accept", "application/json")
            .json(&json!({"returnFormat": "json", "value": ip.to_string(), "type": ["ip-src", "ip-dst"], "to_ids": true, "limit": 1}))
            .send()
            .await
            .map_err(|e| http_err("misp", e))?;
        let body = json_or_error("misp", resp).await?;
        let Some(attr) = body["response"]["Attribute"]
            .as_array()
            .and_then(|a| a.first())
        else {
            return Ok(None);
        };
        let event_id = attr["event_id"].as_str().unwrap_or_default();
        Ok(Some(Verdict {
            provider: "misp".into(),
            confidence: "High".into(),
            description: attr["Event"]["info"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| Some(format!("événement MISP {event_id}"))),
            reference: (!event_id.is_empty())
                .then(|| format!("{}/events/view/{event_id}", self.base_url)),
        }))
    }
}
