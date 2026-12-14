//! Chaîne d'analyse d'un événement, de la threat intel au score de risque.
//!
//!   1. threat intel hors ligne : annote l'événement (IP malveillante connue)
//!   2. détection Sigma (logsource principal + logsources supplémentaires)
//!   3. corrélation avec état (fenêtres par entité)
//!   4. alertes : détections non réduites au silence + corrélations déclenchées
//!   5. ATT&CK : identifiants, noms et tactiques officiels
//!   6. threat intel externe (AbuseIPDB, OTX, MISP) sur les IP des alertes
//!   7. score de risque (après la TI, dont il dépend)

use crate::config::{Config, IntelConfig};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use metrics::{counter, gauge, histogram};
use serde_json::Value;
use siem_attack::{AttackCatalog, RiskModel};
use siem_core::{Alert, EcsEvent};
use siem_correlate::{Correlator, load_correlations};
use siem_intel::{AbuseIpDb, LocalIocs, Misp, Otx, Provider, ProviderSlot, ThreatIntel};
use siem_sigma::{Detector, DetectorConfig};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::telemetry::DETECTION_DURATION;

pub struct Pipeline {
    pub detector: Detector,
    correlator: Correlator,
    attack: AttackCatalog,
    risk: RiskModel,
    intel: ThreatIntel,
    /// Plus récent horodatage d'événement vu (horloge de la corrélation)
    watermark: Option<DateTime<Utc>>,
    /// Avertissements ATT&CK déjà journalisés (un seul message par tag périmé)
    warned: HashSet<String>,
}

impl Pipeline {
    pub fn load(cfg: &Config) -> Result<Self> {
        let detector = Detector::load(&DetectorConfig {
            rules_dir: cfg.rules_dir.clone(),
            pipeline_file: cfg.pipeline_file.clone(),
            logsources_file: cfg.logsources_file.clone(),
        })?;
        let defs = load_correlations(&cfg.rules_dir).context("règles de corrélation")?;
        for d in &defs {
            info!(rule_id = %d.id, kind = d.kind.as_str(), timespan = %d.timespan, "corrélation chargée : {}", d.title);
        }
        let correlator = Correlator::new(defs, cfg.correlation_max_groups);
        let attack = AttackCatalog::from_file(&cfg.attack_catalog).context("catalogue ATT&CK")?;
        let risk = RiskModel::from_file(&cfg.risk_model).context("modèle de risque")?;
        let intel = build_intel(cfg)?;
        info!(
            attack_version = %attack.version,
            techniques = attack.technique_count(),
            local_iocs = intel.local_ioc_count(),
            intel_providers = ?intel.provider_names(),
            "enrichissements chargés"
        );
        Ok(Pipeline {
            detector,
            correlator,
            attack,
            risk,
            intel,
            watermark: None,
            warned: HashSet::new(),
        })
    }

    pub fn correlation_groups(&self) -> usize {
        self.correlator.state_size()
    }

    pub fn correlation_count(&self) -> usize {
        self.correlator.definitions().len()
    }

    /// Étapes 1 à 4 (synchrones) : renvoie les alertes brutes de l'événement.
    pub fn analyze(&mut self, raw: &mut Value, seq: u64, now: DateTime<Utc>) -> Vec<Alert> {
        // 1. Threat intel hors ligne, AVANT Sigma (les règles TI en dépendent)
        self.intel.annotate_event(raw);
        let event = EcsEvent::from_value(raw).unwrap_or_default();
        let ts = event.timestamp.unwrap_or(now);
        self.watermark = Some(self.watermark.map_or(ts, |w| w.max(ts)));

        // 2. Détection
        let started = Instant::now();
        let matches = self.detector.detect(raw);
        histogram!(DETECTION_DURATION).record(started.elapsed().as_secs_f64());

        // 3. Corrélation
        let ids: Vec<String> = matches.iter().map(|m| m.rule_id.clone()).collect();
        let correlations = self.correlator.process(ts, raw, &ids);

        // 4. Alertes
        let source_id = seq.to_string();
        let mut alerts: Vec<Alert> = matches
            .iter()
            .filter(|m| !self.correlator.is_silent(&m.rule_id))
            .map(|m| Alert::from_match(m, &event, raw, &source_id, now))
            .collect();
        alerts.extend(
            correlations
                .iter()
                .map(|c| Alert::from_correlation(c, &event, raw, &source_id, now)),
        );
        alerts
    }

    /// Étapes 5 à 7 : enrichissement des alertes d'un lot.
    pub async fn enrich(&mut self, alerts: &mut [Alert]) {
        for alert in alerts.iter_mut() {
            for w in self.attack.enrich(&mut alert.threat) {
                if self.warned.insert(w.clone()) {
                    warn!(rule = %alert.rule.name, "ATT&CK : {w}");
                }
            }
            self.intel.enrich_alert(alert).await;
            self.risk.score(alert);
        }
    }

    /// Purge des fenêtres expirées, selon l'horloge des ÉVÉNEMENTS (un retard de
    /// traitement ne doit pas effacer des fenêtres encore actives).
    pub fn housekeeping(&mut self) {
        if let Some(w) = self.watermark {
            let evicted = self.correlator.evict_expired(w);
            if evicted > 0 {
                counter!("siem_correlation_groups_evicted_total").increment(evicted as u64);
            }
        }
        gauge!("siem_correlation_groups").set(self.correlator.state_size() as f64);
        gauge!("siem_correlation_groups_dropped").set(self.correlator.dropped_groups() as f64);
    }
}

fn build_intel(cfg: &Config) -> Result<ThreatIntel> {
    let IntelConfig {
        abuseipdb_key,
        otx_key,
        misp_url,
        misp_key,
        ..
    } = &cfg.intel;
    let local = LocalIocs::from_file(&cfg.local_iocs).context("IOC locaux")?;
    // User-Agent générique : on n'identifie pas le lab auprès des fournisseurs
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("siem-lab-engine")
        .build()?;
    let mut slots = vec![];
    if let Some(key) = abuseipdb_key {
        // quota quotidien réparti sur les heures, pour ne pas tout consommer d'un coup
        let per_hour = (cfg.intel.abuseipdb_daily_quota / 24).max(1);
        slots.push(ProviderSlot::new(
            Provider::AbuseIpDb(AbuseIpDb {
                http: http.clone(),
                base_url: "https://api.abuseipdb.com".into(),
                api_key: key.clone(),
                min_score: cfg.intel.abuseipdb_min_score,
            }),
            per_hour,
            Duration::from_secs(3600),
        )?);
    }
    if let Some(key) = otx_key {
        slots.push(ProviderSlot::new(
            Provider::Otx(Otx {
                http: http.clone(),
                base_url: "https://otx.alienvault.com".into(),
                api_key: key.clone(),
                min_pulses: cfg.intel.otx_min_pulses,
            }),
            60,
            Duration::from_secs(60),
        )?);
    }
    if let (Some(url), Some(key)) = (misp_url, misp_key) {
        let misp_http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("siem-lab-engine")
            .danger_accept_invalid_certs(cfg.intel.misp_tls_insecure)
            .build()?;
        slots.push(ProviderSlot::new(
            Provider::Misp(Misp {
                http: misp_http,
                base_url: url.trim_end_matches('/').into(),
                api_key: key.clone(),
            }),
            600,
            Duration::from_secs(60),
        )?);
    }
    Ok(ThreatIntel::new(
        local,
        slots,
        cfg.intel.positive_ttl,
        cfg.intel.negative_ttl,
    ))
}
