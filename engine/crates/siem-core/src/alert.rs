//! Alerte au format ECS (`event.kind: alert`).
//!
//! Identifiant déterministe : UUID v5 de `<id de règle>:<id de l'événement source>`.
//! Si NATS redistribue un événement (garantie « au moins une fois »), la même
//! alerte est recalculée avec le même identifiant : OpenSearch écrase le
//! document au lieu de créer un doublon (écriture idempotente).

use crate::event::{Endpoint, Host, Process, User};
use crate::{EcsEvent, Level};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Espace de noms des UUID v5 d'alertes (constante arbitraire propre au projet).
const ALERT_NAMESPACE: Uuid = Uuid::from_u128(0x5e1e_a1e7_0000_4000_8000_5e1e_a1e7_0001);

/// Une règle déclenchée sur un événement (produit par siem-sigma).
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Moment de la détection.
    #[serde(rename = "@timestamp")]
    pub timestamp: DateTime<Utc>,
    pub message: String,
    pub event: AlertEvent,
    pub rule: RuleInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat: Option<Threat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Endpoint>,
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
    pub ruleset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reference: Vec<String>,
}

/// Champs ECS `threat.*` (MITRE ATT&CK). En phase 2, extraits des tags Sigma ;
/// la phase 4 y ajoutera les noms officiels via la base ATT&CK.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Threat {
    pub framework: String,
    pub technique: AttackRefs,
    pub tactic: AttackRefs,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AttackRefs {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub id: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub name: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiemInfo {
    pub level: Level,
    pub matched_selections: Vec<String>,
    /// Identifiant de l'événement source (séquence du stream JetStream).
    pub source_event_id: String,
    /// Événement source complet (stocké, non indexé : voir l'index template).
    pub source_event: serde_json::Value,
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
        Alert {
            timestamp: now,
            message: alert_message(m, event),
            event: AlertEvent {
                id: id.to_string(),
                kind: "alert".into(),
                module: "siem".into(),
                dataset: "siem.alert".into(),
                severity: m.level.severity(),
                created: event.timestamp,
            },
            rule: RuleInfo {
                id: m.rule_id.clone(),
                name: m.title.clone(),
                description: m.description.clone(),
                ruleset: "sigma".into(),
                author: m.author.clone(),
                reference: m.references.clone(),
            },
            threat: attack_from_tags(&m.tags),
            host: event.host.clone(),
            user: event.user.clone(),
            source: event.source.clone(),
            process: event.process.clone(),
            tags: m.tags.clone(),
            siem: SiemInfo {
                level: m.level,
                matched_selections: m.matched_selections.clone(),
                source_event_id: source_event_id.to_owned(),
                source_event: raw.clone(),
            },
        }
    }

    /// Nom de l'index quotidien des alertes.
    pub fn index_name(&self) -> String {
        format!("siem-alerts-{}", self.timestamp.format("%Y.%m.%d"))
    }
}

/// Message lisible : "Titre (host=…, user=…, src=…)".
fn alert_message(m: &RuleMatch, e: &EcsEvent) -> String {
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
        m.title.clone()
    } else {
        format!("{} ({})", m.title, parts.join(", "))
    }
}

/// Convention Sigma : `attack.t1059.004` (technique) et `attack.execution` (tactique).
pub fn attack_from_tags(tags: &[String]) -> Option<Threat> {
    let mut technique = AttackRefs::default();
    let mut tactic = AttackRefs::default();
    for tag in tags {
        let Some(rest) = tag.strip_prefix("attack.") else {
            continue;
        };
        let is_technique = rest.len() > 1
            && rest.starts_with('t')
            && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit());
        if is_technique {
            technique.id.push(rest.to_uppercase());
        } else if rest.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
            // tactique : "execution", "credential-access"...
            // (les groupes "g0016" et logiciels "s0001" contiennent des chiffres : exclus)
            tactic.name.push(rest.to_owned());
        }
    }
    (!technique.id.is_empty() || !tactic.name.is_empty()).then(|| Threat {
        framework: "MITRE ATT&CK".into(),
        technique,
        tactic,
    })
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
    fn attack_refs_from_sigma_tags() {
        let t = attack_from_tags(&rule_match().tags).unwrap();
        assert_eq!(t.technique.id, vec!["T1059.004"]);
        assert_eq!(t.tactic.name, vec!["execution"]);
        assert!(attack_from_tags(&["cve.2021-44228".into()]).is_none());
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
        assert_eq!(v["threat"]["technique"]["id"][0], "T1059.004");
        assert!(a.message.contains("host=victim-linux") && a.message.contains("user=alice"));
        assert!(a.index_name().starts_with("siem-alerts-"));
    }
}
