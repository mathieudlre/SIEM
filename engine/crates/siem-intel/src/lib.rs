//! Threat intel : « cette adresse IP est-elle connue comme malveillante ? »
//!
//! Deux usages, deux coûts :
//! - sur CHAQUE ÉVÉNEMENT ([`ThreatIntel::check_offline`]) : IOC locaux + cache
//!   seulement, sans réseau (des milliers d'événements par seconde). Le
//!   résultat est ajouté à l'événement AVANT les règles Sigma, qui peuvent
//!   alors tester `siem.intel.matched_fields` ;
//! - sur chaque ALERTE ([`ThreatIntel::enrich_alert`]) : interrogation des
//!   fournisseurs externes (AbuseIPDB, OTX, MISP), sous quotas, avec cache. Le
//!   résultat remplit `threat.enrichments` et alimente le cache, donc la
//!   détection des événements suivants.
//!
//! Confidentialité : une adresse privée, de documentation, de bouclage... n'est
//! JAMAIS envoyée à un service tiers (voir [`is_public`]).

mod local;
mod privacy;
mod providers;

pub use local::LocalIocs;
pub use privacy::is_public;
pub use providers::{AbuseIpDb, Misp, Otx, Provider};

use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use metrics::counter;
use moka::sync::Cache;
use serde_json::{Value, json};
use siem_core::{Alert, Enrichment, Indicator, Matched};
use std::net::IpAddr;
use std::time::Duration;
use tracing::{debug, warn};

/// Verdict d'un fournisseur sur une adresse IP malveillante.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub provider: String,
    /// "High", "Medium", "Low" (vocabulaire ECS threat.indicator.confidence)
    pub confidence: String,
    pub description: Option<String>,
    pub reference: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum IntelError {
    #[error("lecture de {path} : {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Config(String),
    #[error("{provider} : {message}")]
    Provider {
        provider: &'static str,
        message: String,
    },
    #[error("{0} : quota du fournisseur atteint (HTTP 429)")]
    RateLimited(&'static str),
}

pub struct ProviderSlot {
    provider: Provider,
    limiter: DefaultDirectRateLimiter,
}

impl ProviderSlot {
    /// `per_period` requêtes au plus par `period` (gouvernées en continu).
    pub fn new(provider: Provider, per_period: u32, period: Duration) -> Result<Self, IntelError> {
        let n = std::num::NonZeroU32::new(per_period)
            .ok_or_else(|| IntelError::Config("quota nul".into()))?;
        let quota = Quota::with_period(period / per_period)
            .ok_or_else(|| IntelError::Config("période de quota nulle".into()))?
            .allow_burst(n);
        Ok(ProviderSlot {
            provider,
            limiter: RateLimiter::direct(quota),
        })
    }
}

pub struct ThreatIntel {
    local: LocalIocs,
    providers: Vec<ProviderSlot>,
    /// Adresses jugées malveillantes (par un fournisseur externe)
    positive: Cache<IpAddr, Verdict>,
    /// Adresses jugées propres : évite de redemander trop souvent
    negative: Cache<IpAddr, ()>,
    timeout: Duration,
}

impl ThreatIntel {
    pub fn new(
        local: LocalIocs,
        providers: Vec<ProviderSlot>,
        positive_ttl: Duration,
        negative_ttl: Duration,
    ) -> Self {
        ThreatIntel {
            local,
            providers,
            positive: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(positive_ttl)
                .build(),
            negative: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(negative_ttl)
                .build(),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn provider_names(&self) -> Vec<&'static str> {
        self.providers.iter().map(|p| p.provider.name()).collect()
    }

    pub fn local_ioc_count(&self) -> usize {
        self.local.len()
    }

    /// Vérification SANS réseau : IOC locaux, puis cache des verdicts externes.
    pub fn check_offline(&self, ip: IpAddr) -> Option<Verdict> {
        self.local.lookup(ip).or_else(|| self.positive.get(&ip))
    }

    /// Ajoute à l'événement brut le résultat hors ligne (avant les règles Sigma) :
    ///   siem.intel.status = "match", siem.intel.matched_fields = ["source.ip"...],
    ///   siem.intel.indicators = [{ip, provider, confidence, description}...]
    /// Renvoie true si au moins une adresse correspond.
    pub fn annotate_event(&self, event: &mut Value) -> bool {
        let mut fields = vec![];
        let mut indicators = vec![];
        for field in ["source.ip", "destination.ip"] {
            let (parent, child) = field.split_once('.').unwrap_or((field, ""));
            let Some(ip) = event
                .get(parent)
                .and_then(|p| p.get(child))
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
            else {
                continue;
            };
            if let Some(v) = self.check_offline(ip) {
                fields.push(field);
                indicators.push(json!({"ip": ip.to_string(), "provider": v.provider, "confidence": v.confidence, "description": v.description}));
            }
        }
        // Domaines et empreintes : IOC locaux seulement (lot 8)
        let now = chrono::Utc::now();
        for field in ["dns.question.name", "url.domain", "destination.domain"] {
            if let Some(name) = dotted_str(event, field)
                && let Some(v) = self.local.lookup_domain(name, now)
            {
                fields.push(field);
                indicators.push(json!({"domain": name, "provider": v.provider, "confidence": v.confidence, "description": v.description}));
            }
        }
        for field in ["file.hash.sha256", "process.hash.sha256"] {
            if let Some(h) = dotted_str(event, field)
                && let Some(v) = self.local.lookup_sha256(h, now)
            {
                fields.push(field);
                indicators.push(json!({"sha256": h, "provider": v.provider, "confidence": v.confidence, "description": v.description}));
            }
        }
        if fields.is_empty() {
            return false;
        }
        counter!("siem_intel_event_matches_total").increment(1);
        if let Some(obj) = event.as_object_mut() {
            let siem = obj.entry("siem").or_insert_with(|| json!({}));
            if let Some(siem) = siem.as_object_mut() {
                siem.insert(
                    "intel".into(),
                    json!({"status": "match", "matched_fields": fields, "indicators": indicators}),
                );
            }
        }
        true
    }

    /// Enrichissement d'une alerte : IOC locaux, cache, puis fournisseurs externes
    /// (adresses publiques seulement, sous quotas). Remplit threat.enrichments.
    pub async fn enrich_alert(&self, alert: &mut Alert) {
        for (field, ip) in alert.ips() {
            if alert
                .threat
                .enrichments
                .iter()
                .any(|e| e.matched.field == field)
            {
                continue;
            }
            if let Some(v) = self.lookup(ip).await {
                alert.threat.enrichments.push(Enrichment {
                    indicator: Indicator {
                        ip: ip.to_string(),
                        indicator_type: if ip.is_ipv4() {
                            "ipv4-addr".into()
                        } else {
                            "ipv6-addr".into()
                        },
                        provider: v.provider,
                        confidence: v.confidence,
                        description: v.description,
                        reference: v.reference,
                    },
                    matched: Matched {
                        field: field.into(),
                        atomic: ip.to_string(),
                    },
                });
            }
        }
    }

    /// Verdict pour une adresse, réseau compris (avec cache et quotas).
    pub async fn lookup(&self, ip: IpAddr) -> Option<Verdict> {
        if let Some(v) = self.check_offline(ip) {
            counter!("siem_intel_lookups_total", "result" => "cache_or_local").increment(1);
            return Some(v);
        }
        if !is_public(ip) || self.negative.contains_key(&ip) {
            return None;
        }
        for slot in &self.providers {
            let name = slot.provider.name();
            if slot.limiter.check().is_err() {
                counter!("siem_intel_quota_skipped_total", "provider" => name).increment(1);
                debug!(provider = name, %ip, "quota local atteint : fournisseur ignoré");
                continue;
            }
            match tokio::time::timeout(self.timeout, slot.provider.lookup(ip)).await {
                Ok(Ok(Some(v))) => {
                    counter!("siem_intel_lookups_total", "result" => "malicious", "provider" => name).increment(1);
                    self.positive.insert(ip, v.clone());
                    return Some(v);
                }
                Ok(Ok(None)) => {
                    counter!("siem_intel_lookups_total", "result" => "clean", "provider" => name)
                        .increment(1);
                }
                Ok(Err(e)) => {
                    counter!("siem_intel_errors_total", "provider" => name).increment(1);
                    warn!(provider = name, %ip, "threat intel : {e}");
                    // erreur : on ne met PAS en cache négatif (réessai plus tard)
                    return None;
                }
                Err(_) => {
                    counter!("siem_intel_errors_total", "provider" => name).increment(1);
                    warn!(provider = name, %ip, "threat intel : délai dépassé");
                    return None;
                }
            }
        }
        if !self.providers.is_empty() {
            self.negative.insert(ip, ());
        }
        None
    }
}

/// Valeur texte d'un champ en notation pointée (« dns.question.name »)
fn dotted_str<'a>(event: &'a Value, dotted: &str) -> Option<&'a str> {
    event
        .get(dotted)
        .or_else(|| dotted.split('.').try_fold(event, |cur, p| cur.get(p)))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}
