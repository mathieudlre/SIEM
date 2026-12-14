//! Alerte au format ECS (`event.kind: alert`).
//!
//! Deux origines :
//! - [`RuleMatch`] : une règle Sigma déclenchée par UN événement ;
//! - [`CorrelationMatch`] : une règle de corrélation déclenchée par PLUSIEURS
//!   événements (seuil, valeurs distinctes, séquence).
//!
//! Identifiant déterministe (UUID v5) : si NATS redistribue un événement
//! (garantie « au moins une fois »), la même alerte est recalculée avec le même
//! identifiant ; OpenSearch écrase le document au lieu de créer un doublon.

use crate::event::{Endpoint, Host, Process, User};
use crate::{EcsEvent, Level};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Espace de noms des UUID v5 d'alertes (constante arbitraire propre au projet).
const ALERT_NAMESPACE: Uuid = Uuid::from_u128(0x5e1e_a1e7_0000_4000_8000_5e1e_a1e7_0001);

/// Une règle Sigma déclenchée sur un événement (produit par siem-sigma).
#[derive(Debug, Clone, PartialEq)]
pub struct RuleMatch {
    pub rule_id: String,
    pub title: String,
    pub description: Option<String>,
    pub level: Level,
    pub tags: Vec<String>,
    pub author: Option<String>,
    pub references: Vec<String>,
    pub matched_selections: Vec<String>,
}

/// Une règle de corrélation déclenchée (produit par siem-correlate).
#[derive(Debug, Clone, PartialEq)]
pub struct CorrelationMatch {
    pub rule_id: String,
    pub title: String,
    pub description: Option<String>,
    pub level: Level,
    pub tags: Vec<String>,
    pub author: Option<String>,
    pub references: Vec<String>,
    /// event_count, value_count, temporal, temporal_ordered
    pub kind: String,
    /// Valeurs des champs group-by (ex. source.ip = 203.0.113.77)
    pub group: BTreeMap<String, String>,
    /// Nombre d'événements, de valeurs distinctes ou d'étapes vues
    pub value: u64,
    pub timespan: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Règles (ou corrélations) dont les déclenchements ont été agrégés
    pub input_rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Moment de la détection.
    #[serde(rename = "@timestamp")]
    pub timestamp: DateTime<Utc>,
    pub message: String,
    pub event: AlertEvent,
    pub rule: RuleInfo,
    #[serde(default, skip_serializing_if = "Threat::is_empty")]
    pub threat: Threat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tags: Vec<String>,
    pub siem: SiemInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: String,
    pub kind: String,
    pub module: String,
    pub dataset: String,
    /// 1 (informational) à 5 (critical).
    pub severity: u8,
    /// Score de risque 0-100 (ECS event.risk_score), calculé par siem-attack.
    #[serde(default)]
    pub risk_score: f64,
    /// Horodatage de l'événement source (et non de la détection).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// "sigma" (un événement) ou "sigma-correlation" (plusieurs événements)
    pub ruleset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reference: Vec<String>,
}

/// Champs ECS `threat.*` : MITRE ATT&CK et enrichissements de threat intel.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Threat {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(default, skip_serializing_if = "AttackRefs::is_empty")]
    pub tactic: AttackRefs,
    #[serde(default, skip_serializing_if = "TechniqueRefs::is_empty")]
    pub technique: TechniqueRefs,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrichments: Vec<Enrichment>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AttackRefs {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub id: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub name: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reference: Vec<String>,
}

/// ECS : technique parente (T1059) et sous-technique (T1059.004) séparées.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TechniqueRefs {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub id: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub name: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reference: Vec<String>,
    #[serde(default, skip_serializing_if = "AttackRefs::is_empty")]
    pub subtechnique: AttackRefs,
}

/// ECS `threat.enrichments[]` : un indicateur de threat intel qui correspond.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enrichment {
    pub indicator: Indicator,
    pub matched: Matched,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Indicator {
    pub ip: String,
    #[serde(rename = "type")]
    pub indicator_type: String,
    pub provider: String,
    /// "High", "Medium", "Low" (vocabulaire ECS)
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Matched {
    /// Champ de l'alerte qui contenait l'indicateur (ex. source.ip)
    pub field: String,
    pub atomic: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiemInfo {
    pub level: Level,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_selections: Vec<String>,
    /// Pourquoi ce score de risque : un facteur par ligne ("niveau high : +75"...)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_factors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<CorrelationInfo>,
    /// Identifiant de l'événement source (séquence du stream JetStream).
    pub source_event_id: String,
    /// Événement source complet (stocké, non indexé : voir l'index template).
    pub source_event: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelationInfo {
    #[serde(rename = "type")]
    pub kind: String,
    pub group: BTreeMap<String, String>,
    pub value: u64,
    pub timespan: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub rules: Vec<String>,
}

impl Threat {
    pub fn is_empty(&self) -> bool {
        self.framework.is_none()
            && self.tactic.is_empty()
            && self.technique.is_empty()
            && self.enrichments.is_empty()
    }

    /// Convention Sigma : `attack.t1059.004` (technique) et `attack.execution` (tactique).
    /// Les tactiques gardent ici leur nom court ("credential-access") ; siem-attack
    /// les remplace par l'identifiant et le nom officiels (TA0006 "Credential Access").
    pub fn from_tags(tags: &[String]) -> Threat {
        let mut t = Threat::default();
        for tag in tags {
            let Some(rest) = tag.strip_prefix("attack.") else {
                continue;
            };
            let is_technique = rest.len() > 1
                && rest.starts_with('t')
                && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit());
            if is_technique {
                let id = rest.to_uppercase();
                let parent = id.split('.').next().unwrap_or(&id).to_owned();
                push_unique(&mut t.technique.id, parent);
                if id.contains('.') {
                    push_unique(&mut t.technique.subtechnique.id, id);
                }
            } else if rest.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                // groupes "g0016" et logiciels "s0001" : contiennent des chiffres, exclus
                push_unique(&mut t.tactic.name, rest.to_owned());
            }
        }
        if !t.technique.is_empty() || !t.tactic.is_empty() {
            t.framework = Some("MITRE ATT&CK".into());
        }
        t
    }
}

impl AttackRefs {
    pub fn is_empty(&self) -> bool {
        self.id.is_empty() && self.name.is_empty()
    }
}

impl TechniqueRefs {
    pub fn is_empty(&self) -> bool {
        self.id.is_empty() && self.name.is_empty() && self.subtechnique.is_empty()
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

impl Alert {
    pub fn from_match(
        m: &RuleMatch,
        event: &EcsEvent,
        raw: &serde_json::Value,
        source_event_id: &str,
        now: DateTime<Utc>,
    ) -> Self {
        let id = Uuid::new_v5(
            &ALERT_NAMESPACE,
            format!("{}:{}", m.rule_id, source_event_id).as_bytes(),
        );
        let mut alert = Alert::base(&m.title, event, raw, source_event_id, now, id, m.level);
        alert.rule = RuleInfo {
            id: m.rule_id.clone(),
            name: m.title.clone(),
            description: m.description.clone(),
            ruleset: "sigma".into(),
            author: m.author.clone(),
            reference: m.references.clone(),
        };
        alert.threat = Threat::from_tags(&m.tags);
        alert.tags = m.tags.clone();
        alert.siem.matched_selections = m.matched_selections.clone();
        alert
    }

    /// Alerte de corrélation. Les entités (host, user, source...) sont celles de
    /// l'événement qui a fait franchir le seuil ; le groupe est dans siem.correlation.
    pub fn from_correlation(
        c: &CorrelationMatch,
        event: &EcsEvent,
        raw: &serde_json::Value,
        source_event_id: &str,
        now: DateTime<Utc>,
    ) -> Self {
        let group = c
            .group
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",");
        let id = Uuid::new_v5(
            &ALERT_NAMESPACE,
            format!("{}:{}:{}", c.rule_id, group, source_event_id).as_bytes(),
        );
        let mut alert = Alert::base(&c.title, event, raw, source_event_id, now, id, c.level);
        alert.message = format!("{} ({group}, {} en {})", c.title, c.value, c.timespan);
        alert.rule = RuleInfo {
            id: c.rule_id.clone(),
            name: c.title.clone(),
            description: c.description.clone(),
            ruleset: "sigma-correlation".into(),
            author: c.author.clone(),
            reference: c.references.clone(),
        };
        alert.threat = Threat::from_tags(&c.tags);
        alert.tags = c.tags.clone();
        alert.siem.correlation = Some(CorrelationInfo {
            kind: c.kind.clone(),
            group: c.group.clone(),
            value: c.value,
            timespan: c.timespan.clone(),
            first_seen: c.first_seen,
            last_seen: c.last_seen,
            rules: c.input_rules.clone(),
        });
        alert
    }

    fn base(
        title: &str,
        event: &EcsEvent,
        raw: &serde_json::Value,
        source_event_id: &str,
        now: DateTime<Utc>,
        id: Uuid,
        level: Level,
    ) -> Self {
        Alert {
            timestamp: now,
            message: alert_message(title, event),
            event: AlertEvent {
                id: id.to_string(),
                kind: "alert".into(),
                module: "siem".into(),
                dataset: "siem.alert".into(),
                severity: level.severity(),
                risk_score: 0.0,
                created: event.timestamp,
            },
            rule: RuleInfo {
                id: String::new(),
                name: String::new(),
                description: None,
                ruleset: String::new(),
                author: None,
                reference: vec![],
            },
            threat: Threat::default(),
            host: event.host.clone(),
            user: event.user.clone(),
            source: event.source.clone(),
            destination: event.destination.clone(),
            process: event.process.clone(),
            tags: vec![],
            siem: SiemInfo {
                level,
                matched_selections: vec![],
                risk_factors: vec![],
                correlation: None,
                source_event_id: source_event_id.to_owned(),
                source_event: raw.clone(),
            },
        }
    }

    /// Nom de l'index quotidien des alertes.
    pub fn index_name(&self) -> String {
        format!("siem-alerts-{}", self.timestamp.format("%Y.%m.%d"))
    }

    /// Adresses IP présentes dans l'alerte, avec le champ qui les porte.
    pub fn ips(&self) -> Vec<(&'static str, std::net::IpAddr)> {
        let mut out = vec![];
        if let Some(ip) = self.source.as_ref().and_then(|s| s.ip) {
            out.push(("source.ip", ip));
        }
        if let Some(ip) = self.destination.as_ref().and_then(|d| d.ip) {
            out.push(("destination.ip", ip));
        }
        out
    }
}

/// Message lisible : "Titre (host=…, user=…, src=…)".
fn alert_message(title: &str, e: &EcsEvent) -> String {
    let mut parts = vec![];
    if let Some(h) = e.host_name() {
        parts.push(format!("host={h}"));
    }
    if let Some(u) = e.user_name() {
        parts.push(format!("user={u}"));
    }
    if let Some(ip) = e.source_ip() {
        parts.push(format!("src={ip}"));
    }
    if parts.is_empty() {
        title.to_owned()
    } else {
        format!("{title} ({})", parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule_match() -> RuleMatch {
        RuleMatch {
            rule_id: "5c9385ea-b88d-4260-afdd-2afdec343b00".into(),
            title: "Téléchargement exécuté directement par un shell".into(),
            description: None,
            level: Level::High,
            tags: vec![
                "attack.execution".into(),
                "attack.t1059.004".into(),
                "attack.t1105".into(),
                "attack.g0016".into(),
            ],
            author: None,
            references: vec![],
            matched_selections: vec!["selection_download".into(), "selection_pipe".into()],
        }
    }

    #[test]
    fn alert_id_is_deterministic() {
        let raw = json!({"host": {"name": "victim-linux"}});
        let ev = EcsEvent::from_value(&raw).unwrap();
        let now = Utc::now();
        let a = Alert::from_match(&rule_match(), &ev, &raw, "42", now);
        let b = Alert::from_match(&rule_match(), &ev, &raw, "42", now);
        let c = Alert::from_match(&rule_match(), &ev, &raw, "43", now);
        assert_eq!(
            a.event.id, b.event.id,
            "même règle + même événement = même id"
        );
        assert_ne!(a.event.id, c.event.id, "autre événement = autre id");
    }

    #[test]
    fn threat_from_tags_splits_subtechniques() {
        let t = Threat::from_tags(&rule_match().tags);
        assert_eq!(t.framework.as_deref(), Some("MITRE ATT&CK"));
        assert_eq!(t.technique.id, vec!["T1059", "T1105"]);
        assert_eq!(t.technique.subtechnique.id, vec!["T1059.004"]);
        assert_eq!(t.tactic.name, vec!["execution"]);
        assert!(Threat::from_tags(&["cve.2021-44228".into()]).is_empty());
    }

    #[test]
    fn alert_serializes_as_ecs() {
        let raw = json!({"@timestamp": "2026-12-14T10:00:00Z", "host": {"name": "victim-linux"}, "user": {"name": "alice"}});
        let ev = EcsEvent::from_value(&raw).unwrap();
        let a = Alert::from_match(&rule_match(), &ev, &raw, "7", Utc::now());
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["event"]["kind"], "alert");
        assert_eq!(v["event"]["severity"], 4);
        assert_eq!(v["rule"]["ruleset"], "sigma");
        assert_eq!(
            v["threat"]["technique"]["subtechnique"]["id"][0],
            "T1059.004"
        );
        assert!(
            v["siem"].get("correlation").is_none(),
            "pas de bloc corrélation vide"
        );
        assert!(a.message.contains("host=victim-linux") && a.message.contains("user=alice"));
        assert!(a.index_name().starts_with("siem-alerts-"));
    }

    #[test]
    fn correlation_alert_carries_group_and_window() {
        let raw = json!({"source": {"ip": "203.0.113.77"}});
        let ev = EcsEvent::from_value(&raw).unwrap();
        let now = Utc::now();
        let c = CorrelationMatch {
            rule_id: "corr-1".into(),
            title: "Bruteforce".into(),
            description: None,
            level: Level::Medium,
            tags: vec!["attack.t1110".into()],
            author: None,
            references: vec![],
            kind: "event_count".into(),
            group: BTreeMap::from([("source.ip".into(), "203.0.113.77".into())]),
            value: 6,
            timespan: "5m".into(),
            first_seen: now,
            last_seen: now,
            input_rules: vec!["base".into()],
        };
        let a = Alert::from_correlation(&c, &ev, &raw, "99", now);
        assert_eq!(a.rule.ruleset, "sigma-correlation");
        assert_eq!(a.message, "Bruteforce (source.ip=203.0.113.77, 6 en 5m)");
        assert_eq!(a.siem.correlation.as_ref().unwrap().value, 6);
        let b = Alert::from_correlation(&c, &ev, &raw, "99", now);
        assert_eq!(a.event.id, b.event.id);
    }
}
