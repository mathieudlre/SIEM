//! Chaîne d'analyse d'un événement, de la threat intel au score de risque.
//!
//!   1. threat intel hors ligne : annote l'événement (IP, domaine, empreinte connus)
//!   2. détection Sigma (logsource principal + logsources supplémentaires)
//!   3. corrélation avec état (fenêtres par entité, persistées : lot 8)
//!   4. alertes : détections non réduites au silence + corrélations déclenchées
//!   5. ATT&CK : identifiants, noms et tactiques officiels
//!   6. threat intel externe (AbuseIPDB, OTX, MISP) sur les IP des alertes, dans
//!      un budget de temps par lot (lot 8)
//!   7. score de risque (après la TI, dont il dépend)
//!   8. risque cumulé par entité : alerte RBA au-delà du seuil (lot 8)

use crate::config::{Config, IntelConfig};
use crate::state::{EngineSnapshot, SCHEMA_VERSION};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use metrics::{counter, gauge, histogram};
use serde::Deserialize;
use serde_json::Value;
use siem_attack::{AttackCatalog, RiskModel};
use siem_core::{Alert, EcsEvent};
use siem_correlate::risk::{RbaConfig, RiskAccumulator, RiskSnapshot};
use siem_correlate::stats::{StatEngine, load_statistical};
use siem_correlate::{Checkpoint, Correlator, load_correlations};
use siem_intel::{AbuseIpDb, LocalIocs, Misp, Otx, Provider, ProviderSlot, ThreatIntel};
use siem_sigma::{Detector, DetectorConfig};
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::telemetry::DETECTION_DURATION;

pub struct Pipeline {
    pub detector: Detector,
    correlator: Correlator,
    attack: AttackCatalog,
    risk: RiskModel,
    intel: ThreatIntel,
    /// Risque cumulé par entité (section `rba` de risk.yml ; absente : désactivé)
    rba: Option<RiskAccumulator>,
    /// Détections statistiques : nouveau terme, pic (lot 10)
    stats: StatEngine,
    /// Budget de la TI externe par lot d'alertes
    intel_budget: Duration,
    /// Plus récent horodatage d'événement vu (horloge de la corrélation)
    watermark: Option<DateTime<Utc>>,
    /// Séquence du dernier événement pris en compte
    last_seq: u64,
    /// Événements déjà comptés avant le redémarrage (instantané rechargé)
    restored_seq: u64,
    /// Avertissements ATT&CK déjà journalisés (un seul message par tag périmé)
    warned: HashSet<String>,
}

/// Point de reprise avant un lot (voir [`Pipeline::rollback`])
pub struct PipelineCheckpoint {
    correlation: Checkpoint,
    risk: Option<RiskSnapshot>,
    stats: StatEngine,
    last_seq: u64,
    watermark: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RiskFile {
    #[serde(default)]
    rba: Option<RbaConfig>,
}

fn load_rba(path: &Path) -> Result<Option<RbaConfig>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
    let f: RiskFile = serde_saphyr::from_str(&text).context("section rba de risk.yml")?;
    Ok(f.rba.filter(|r| r.enabled))
}

/// Règles statistiques (rules/statistical) ; une règle d'entrée inconnue du
/// détecteur est refusée : une règle qui n'écouterait rien serait un angle mort.
fn load_stats(cfg: &Config, detector: &Detector) -> Result<StatEngine> {
    let defs = load_statistical(&cfg.statistical_dir)
        .map_err(|e| anyhow::anyhow!("règles statistiques : {e}"))?;
    let engine = StatEngine::new(defs, cfg.correlation_max_groups);
    let known: HashSet<String> = detector.rules().map(|(id, _)| id.to_owned()).collect();
    let unknown = engine.unknown_inputs(&known);
    if !unknown.is_empty() {
        anyhow::bail!("règles statistiques : règle(s) d'entrée inconnue(s) {unknown:?}");
    }
    for d in engine.definitions() {
        info!(rule_id = %d.id, kind = ?d.kind, input = %d.input, "détection statistique chargée : {}", d.title);
    }
    Ok(engine)
}

/// Empreinte des fichiers de règles (chemin, taille, date de modification) :
/// change dès qu'un fichier est ajouté, retiré ou modifié.
pub fn rules_fingerprint(dir: &Path) -> String {
    fn walk(dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if let Ok(m) = e.metadata() {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                out.push(format!("{}|{}|{mtime}", p.display(), m.len()));
            }
        }
    }
    let mut files = vec![];
    walk(dir, &mut files);
    files.sort();
    files.join("\n")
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
        let stats = load_stats(cfg, &detector)?;
        let attack = AttackCatalog::from_file(&cfg.attack_catalog).context("catalogue ATT&CK")?;
        let risk = RiskModel::from_file(&cfg.risk_model).context("modèle de risque")?;
        let rba = load_rba(&cfg.risk_model)?;
        if let Some(r) = &rba {
            info!(threshold = r.threshold, half_life_minutes = r.half_life_minutes, entities = ?r.entities, "risque cumulé par entité (RBA) activé");
        }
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
            rba: rba.map(RiskAccumulator::new),
            stats,
            intel_budget: cfg.intel_budget,
            watermark: None,
            last_seq: 0,
            restored_seq: 0,
            warned: HashSet::new(),
        })
    }

    /// Rechargement à chaud des règles Sigma et de corrélation. Les groupes des
    /// corrélations inchangées sont conservés. En cas d'erreur, les règles en
    /// service restent actives.
    pub fn reload_rules(&mut self, cfg: &Config) -> Result<(usize, usize)> {
        let detector = Detector::load(&DetectorConfig {
            rules_dir: cfg.rules_dir.clone(),
            pipeline_file: cfg.pipeline_file.clone(),
            logsources_file: cfg.logsources_file.clone(),
        })?;
        let defs = load_correlations(&cfg.rules_dir).context("règles de corrélation")?;
        let mut stats = load_stats(cfg, &detector)?;
        stats.restore(self.stats.snapshot());
        self.detector = detector;
        self.stats = stats;
        Ok(self.correlator.replace_definitions(defs))
    }

    pub fn statistical_count(&self) -> usize {
        self.stats.definitions().len()
    }

    pub fn correlation_groups(&self) -> usize {
        self.correlator.state_size()
    }

    pub fn correlation_count(&self) -> usize {
        self.correlator.definitions().len()
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Instantané persistant (corrélation, risque, position)
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            schema_version: SCHEMA_VERSION,
            last_seq: self.last_seq,
            saved_at: Some(Utc::now()),
            correlation: self.correlator.snapshot(),
            risk: self.rba.as_ref().map(|r| r.snapshot()).unwrap_or_default(),
            statistics: self.stats.snapshot(),
        }
    }

    /// Reprise d'un instantané au démarrage. Renvoie (groupes repris, abandonnés,
    /// entités reprises).
    pub fn restore(&mut self, snap: EngineSnapshot) -> (usize, usize, usize) {
        self.restored_seq = snap.last_seq;
        self.last_seq = snap.last_seq;
        let (kept, dropped) = self.correlator.restore(snap.correlation);
        let entities = self.rba.as_mut().map_or(0, |r| r.restore(snap.risk));
        let (stat_kept, stat_dropped) = self.stats.restore(snap.statistics);
        if stat_kept + stat_dropped > 0 {
            info!(
                kept = stat_kept,
                dropped = stat_dropped,
                "état des détections statistiques repris"
            );
        }
        (kept, dropped, entities)
    }

    pub fn checkpoint(&self) -> PipelineCheckpoint {
        PipelineCheckpoint {
            correlation: self.correlator.checkpoint(),
            risk: self.rba.as_ref().map(|r| r.snapshot()),
            stats: self.stats.clone(),
            last_seq: self.last_seq,
            watermark: self.watermark,
        }
    }

    /// Lot renvoyé en file (alertes non livrées) : l'état revient au point de
    /// reprise, pour que ses événements ne soient pas comptés deux fois.
    pub fn rollback(&mut self, cp: PipelineCheckpoint) {
        self.correlator.rollback(cp.correlation);
        self.stats = cp.stats;
        if let (Some(r), Some(snap)) = (self.rba.as_mut(), cp.risk) {
            let cfg = r.config().clone();
            let mut fresh = RiskAccumulator::new(cfg);
            fresh.restore(snap);
            *r = fresh;
        }
        self.last_seq = cp.last_seq;
        self.watermark = cp.watermark;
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

        // 3. Corrélation ; un événement déjà compté avant le redémarrage (séquence
        // couverte par l'instantané) ne l'est pas une seconde fois
        let ids: Vec<String> = matches.iter().map(|m| m.rule_id.clone()).collect();
        let (correlations, statistical) = if seq > 0 && seq <= self.restored_seq {
            counter!("siem_correlation_replayed_skipped_total").increment(1);
            (vec![], vec![])
        } else {
            (
                self.correlator.process(ts, raw, &ids),
                // 3 bis. Détections statistiques : nouveau terme, pic (lot 10)
                self.stats.process(ts, raw, &ids),
            )
        };
        self.last_seq = self.last_seq.max(seq);

        // 4. Alertes
        let source_id = seq.to_string();
        let mut alerts: Vec<Alert> = matches
            .iter()
            .filter(|m| !self.correlator.is_silent(&m.rule_id) && !self.stats.is_silent(&m.rule_id))
            .map(|m| Alert::from_match(m, &event, raw, &source_id, now))
            .collect();
        alerts.extend(
            correlations
                .iter()
                .map(|c| Alert::from_correlation(c, &event, raw, &source_id, now)),
        );
        alerts.extend(statistical.iter().map(|c| {
            let mut a = Alert::from_correlation(c, &event, raw, &source_id, now);
            a.rule.ruleset = "statistical".into();
            a
        }));
        alerts
    }

    /// Étapes 5 à 8 : enrichissement des alertes d'un lot ; ajoute les alertes RBA.
    pub async fn enrich(&mut self, alerts: &mut Vec<Alert>) {
        let deadline = tokio::time::Instant::now() + self.intel_budget;
        let mut budget_exceeded = false;
        for alert in alerts.iter_mut() {
            for w in self.attack.enrich(&mut alert.threat) {
                if self.warned.insert(w.clone()) {
                    warn!(rule = %alert.rule.name, "ATT&CK : {w}");
                }
            }
            // Fournisseurs externes : au plus `intel_budget` pour tout le lot. Un
            // fournisseur lent ne bloque pas la détection ; l'alerte part sans TI
            // externe, et le facteur de risque le dit.
            if !budget_exceeded
                && tokio::time::timeout_at(deadline, self.intel.enrich_alert(alert))
                    .await
                    .is_err()
            {
                budget_exceeded = true;
                counter!("siem_intel_budget_exceeded_total").increment(1);
                warn!(
                    budget_ms = self.intel_budget.as_millis() as u64,
                    "threat intel externe : budget du lot dépassé, alertes suivantes envoyées sans elle"
                );
            }
            self.risk.score(alert);
            if budget_exceeded && alert.threat.enrichments.is_empty() {
                alert.siem.risk_factors.push(format!(
                    "threat intel externe non consultée (budget de {} ms du lot dépassé)",
                    self.intel_budget.as_millis()
                ));
            }
        }
        // 8. Risque cumulé par entité
        if let Some(rba) = self.rba.as_mut() {
            let now = Utc::now();
            let mut extra = vec![];
            for a in alerts.iter() {
                for m in rba.observe(a) {
                    let event = EcsEvent::from_value(&a.siem.source_event).unwrap_or_default();
                    let mut ra = Alert::from_correlation(
                        &m,
                        &event,
                        &a.siem.source_event,
                        &a.siem.source_event_id,
                        now,
                    );
                    ra.rule.ruleset = "rba".into();
                    self.risk.score(&mut ra);
                    counter!("siem_rba_alerts_total").increment(1);
                    extra.push(ra);
                }
            }
            alerts.extend(extra);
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
            self.stats.evict(w);
            gauge!("siem_statistical_groups").set(self.stats.group_count() as f64);
            if let Some(r) = self.rba.as_mut() {
                r.evict(w);
                gauge!("siem_rba_entities").set(r.len() as f64);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IntelConfig;
    use serde_json::json;
    use siem_core::{CorrelationMatch, Level};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn config(misp_url: Option<String>, budget_ms: u64) -> Config {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        Config {
            nats_url: String::new(),
            nats_user: String::new(),
            nats_password: String::new(),
            events_stream: "EVENTS".into(),
            consumer_name: "test".into(),
            batch_size: 10,
            batch_wait: Duration::from_millis(10),
            opensearch_url: String::new(),
            opensearch_user: String::new(),
            opensearch_password: String::new(),
            opensearch_tls_insecure: false,
            opensearch_ca_file: None,
            rules_dir: root.join("sigma"),
            pipeline_file: root.join("mappings/ecs.yml"),
            logsources_file: root.join("mappings/logsources.yml"),
            attack_catalog: root.join("attack/enterprise-attack.json"),
            risk_model: root.join("attack/risk.yml"),
            local_iocs: root.join("intel/local_iocs.yml"),
            statistical_dir: root.join("statistical"),
            correlation_max_groups: 1000,
            state_bucket: "CORRELATION".into(),
            state_save_interval: Duration::from_secs(30),
            intel_budget: Duration::from_millis(budget_ms),
            rules_reload_interval: Duration::from_secs(30),
            intel: IntelConfig {
                abuseipdb_key: None,
                abuseipdb_min_score: 50,
                abuseipdb_daily_quota: 1000,
                otx_key: None,
                otx_min_pulses: 1,
                misp_url: misp_url.clone(),
                misp_key: misp_url.map(|_| "k".into()),
                misp_tls_insecure: false,
                positive_ttl: Duration::from_secs(60),
                negative_ttl: Duration::from_secs(60),
            },
            metrics_addr: "127.0.0.1:0".parse().unwrap(),
            log_json: false,
        }
    }

    fn alert_from(ip: &str) -> Alert {
        let raw = json!({"@timestamp": "2026-12-20T10:00:00Z", "host": {"name": "wks"}, "source": {"ip": ip}});
        let event = EcsEvent::from_value(&raw).unwrap();
        let c = CorrelationMatch {
            rule_id: "r".into(),
            title: "t".into(),
            description: None,
            level: Level::High,
            tags: vec![],
            author: None,
            references: vec![],
            kind: "event_count".into(),
            group: BTreeMap::new(),
            value: 1,
            timespan: "1m".into(),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            input_rules: vec![],
        };
        Alert::from_correlation(&c, &event, &raw, "1", Utc::now())
    }

    /// Fournisseur de TI lent (5 s) : le lot part dans le budget (300 ms), sans TI
    /// externe, et le facteur de risque l'explique.
    #[tokio::test]
    async fn a_slow_intel_provider_does_not_delay_detection() {
        let slow = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&slow)
            .await;
        let mut p = Pipeline::load(&config(Some(slow.uri()), 300)).unwrap();
        let mut alerts = vec![alert_from("8.8.8.8"), alert_from("8.8.4.4")];
        let started = Instant::now();
        p.enrich(&mut alerts).await;
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(alerts.iter().all(|a| {
            a.siem
                .risk_factors
                .iter()
                .any(|f| f.contains("non consultée"))
        }));
    }

    /// Lot renvoyé en file : la corrélation revient au point de reprise
    #[tokio::test]
    async fn rollback_restores_correlation_and_position() {
        let mut p = Pipeline::load(&config(None, 300)).unwrap();
        let cp = p.checkpoint();
        let mut ev = json!({"@timestamp": "2026-12-20T10:00:00Z", "event": {"category": ["authentication"], "outcome": "failure", "module": "system"}, "source": {"ip": "10.9.9.9"}, "host": {"name": "srv"}});
        p.analyze(&mut ev, 7, Utc::now());
        assert_eq!(p.last_seq(), 7);
        assert!(
            p.correlation_groups() > 0,
            "l'échec doit ouvrir un groupe de bruteforce"
        );
        p.rollback(cp);
        assert_eq!(p.last_seq(), 0);
        assert_eq!(p.correlation_groups(), 0);
        // instantané : séquence et groupes repris, événements déjà comptés ignorés
        let mut snap = p.snapshot();
        snap.last_seq = 10;
        p.restore(snap);
        let mut again = ev.clone();
        p.analyze(&mut again, 9, Utc::now());
        assert_eq!(
            p.correlation_groups(),
            0,
            "événement déjà compté avant le redémarrage"
        );
    }
}
