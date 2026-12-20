//! Risque cumulé par entité (Risk-Based Alerting, lot 8).
//!
//! Chaque alerte ajoute son score de risque (`event.risk_score`, 0-100) au risque
//! des entités qu'elle concerne (hôte, utilisateur, IP source). Le risque décroît
//! de moitié toutes les `half_life_minutes` (temps des ÉVÉNEMENTS, comme la
//! corrélation). Quand il franchit `threshold`, une alerte RBA est produite, avec
//! la liste des alertes qui y ont contribué, puis l'entité est réduite au silence
//! pendant `silence_minutes`. Ainsi, plusieurs alertes faibles sur la même machine
//! finissent par en produire une forte, sans qu'aucune règle ne soit à elle seule
//! assez grave.

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use siem_core::{Alert, CorrelationMatch, Level};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Identifiant fixe de la « règle » RBA (alertes produites par l'accumulateur)
pub const RBA_RULE_ID: &str = "5b1d0f4e-7c2a-4e8b-9a61-52b3a0e1c0de";
/// Contributions gardées par entité (les plus récentes)
const MAX_CONTRIBUTIONS: usize = 20;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RbaConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Seuil de risque cumulé qui déclenche une alerte RBA
    pub threshold: f64,
    pub half_life_minutes: u32,
    pub silence_minutes: u32,
    /// Champs ECS des entités suivies (ex. host.name, user.name, source.ip)
    pub entities: Vec<String>,
    /// Nombre minimal de règles DIFFÉRENTES parmi les contributions récentes : la
    /// répétition d'un même signal faible (5 échecs de connexion) ne suffit pas.
    #[serde(default = "default_min_distinct_rules")]
    pub min_distinct_rules: usize,
    #[serde(default = "default_max_entities")]
    pub max_entities: usize,
}

fn yes() -> bool {
    true
}

fn default_min_distinct_rules() -> usize {
    2
}

fn default_max_entities() -> usize {
    50_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Contribution {
    pub rule_id: String,
    pub rule_name: String,
    pub risk: f64,
    pub at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EntityRisk {
    pub score: f64,
    pub updated_ms: i64,
    pub silenced_until_ms: i64,
    pub contributions: VecDeque<Contribution>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SavedEntity {
    pub field: String,
    pub value: String,
    pub risk: EntityRisk,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RiskSnapshot {
    pub entities: Vec<SavedEntity>,
}

pub struct RiskAccumulator {
    cfg: RbaConfig,
    entities: HashMap<(String, String), EntityRisk>,
}

impl EntityRisk {
    /// Risque à l'instant `ts` (décroissance exponentielle)
    fn decayed(&self, ts: i64, half_life_ms: f64) -> f64 {
        let dt = (ts - self.updated_ms).max(0) as f64;
        self.score * 0.5f64.powf(dt / half_life_ms)
    }
}

impl RiskAccumulator {
    pub fn new(cfg: RbaConfig) -> Self {
        RiskAccumulator {
            cfg,
            entities: HashMap::new(),
        }
    }

    pub fn config(&self) -> &RbaConfig {
        &self.cfg
    }

    pub fn len(&self) -> usize {
        self.entities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    fn half_life_ms(&self) -> f64 {
        f64::from(self.cfg.half_life_minutes.max(1)) * 60_000.0
    }

    /// Prend en compte une alerte ; renvoie les déclenchements RBA (un par entité
    /// qui franchit le seuil).
    pub fn observe(&mut self, alert: &Alert) -> Vec<CorrelationMatch> {
        if !self.cfg.enabled || alert.rule.id == RBA_RULE_ID || alert.event.risk_score <= 0.0 {
            return vec![];
        }
        // temps de l'ÉVÉNEMENT déclencheur (event.created), à défaut celui de la détection
        let ts = alert
            .event
            .created
            .unwrap_or(alert.timestamp)
            .timestamp_millis();
        let half_life = self.half_life_ms();
        let mut out = vec![];
        for field in self.cfg.entities.clone() {
            let Some(value) = entity_value(alert, &field) else {
                continue;
            };
            let key = (field.clone(), value.clone());
            if !self.entities.contains_key(&key) && self.entities.len() >= self.cfg.max_entities {
                continue;
            }
            let e = self.entities.entry(key).or_default();
            e.score = e.decayed(ts, half_life) + alert.event.risk_score;
            e.updated_ms = e.updated_ms.max(ts);
            e.contributions.push_back(Contribution {
                rule_id: alert.rule.id.clone(),
                rule_name: alert.rule.name.clone(),
                risk: alert.event.risk_score,
                at_ms: ts,
            });
            while e.contributions.len() > MAX_CONTRIBUTIONS {
                e.contributions.pop_front();
            }
            // règles distinctes parmi les contributions encore significatives
            let horizon = ts - 2 * half_life as i64;
            let mut rules: Vec<String> = vec![];
            for c in e.contributions.iter().filter(|c| c.at_ms >= horizon) {
                if !rules.contains(&c.rule_id) {
                    rules.push(c.rule_id.clone());
                }
            }
            if e.score >= self.cfg.threshold
                && rules.len() >= self.cfg.min_distinct_rules
                && ts >= e.silenced_until_ms
            {
                e.silenced_until_ms = ts + i64::from(self.cfg.silence_minutes) * 60_000;
                let names: Vec<String> = e
                    .contributions
                    .iter()
                    .map(|c| format!("{} ({:+.0})", c.rule_name, c.risk))
                    .collect();
                out.push(CorrelationMatch {
                    rule_id: RBA_RULE_ID.into(),
                    title: format!("Risque cumulé élevé pour {field} {value}"),
                    description: Some(format!(
                        "Risque cumulé {:.0} (seuil {:.0}, demi-vie {} min). Contributions : {}",
                        e.score,
                        self.cfg.threshold,
                        self.cfg.half_life_minutes,
                        names.join(" ; ")
                    )),
                    level: Level::High,
                    tags: vec![],
                    author: Some("SIEM lab (RBA)".into()),
                    references: vec![],
                    kind: "risk".into(),
                    group: BTreeMap::from([(field.clone(), value.clone())]),
                    value: e.score.round() as u64,
                    timespan: format!("demi-vie {} min", self.cfg.half_life_minutes),
                    first_seen: to_utc(e.contributions.front().map_or(ts, |c| c.at_ms)),
                    last_seen: to_utc(ts),
                    input_rules: rules,
                });
            }
        }
        out
    }

    /// Oublie les entités dont le risque est retombé presque à zéro et qui ne
    /// sont plus en silence. Renvoie le nombre d'entités oubliées.
    pub fn evict(&mut self, now: DateTime<Utc>) -> usize {
        let now_ms = now.timestamp_millis();
        let half_life = self.half_life_ms();
        let before = self.entities.len();
        self.entities
            .retain(|_, e| e.decayed(now_ms, half_life) >= 1.0 || now_ms < e.silenced_until_ms);
        before - self.entities.len()
    }

    /// Risque actuel d'une entité (tests, explications)
    pub fn score(&self, field: &str, value: &str, now: DateTime<Utc>) -> f64 {
        self.entities
            .get(&(field.to_owned(), value.to_owned()))
            .map_or(0.0, |e| {
                e.decayed(now.timestamp_millis(), self.half_life_ms())
            })
    }

    pub fn snapshot(&self) -> RiskSnapshot {
        RiskSnapshot {
            entities: self
                .entities
                .iter()
                .map(|((field, value), risk)| SavedEntity {
                    field: field.clone(),
                    value: value.clone(),
                    risk: risk.clone(),
                })
                .collect(),
        }
    }

    pub fn restore(&mut self, snap: RiskSnapshot) -> usize {
        let mut n = 0;
        for e in snap.entities {
            if self.entities.len() >= self.cfg.max_entities {
                break;
            }
            if self.cfg.entities.contains(&e.field) {
                self.entities.insert((e.field, e.value), e.risk);
                n += 1;
            }
        }
        n
    }
}

/// Valeur d'une entité dans l'alerte (champs ECS courants)
fn entity_value(a: &Alert, field: &str) -> Option<String> {
    let v = match field {
        "host.name" => a.host.as_ref().and_then(|h| h.name.clone()),
        "user.name" => a.user.as_ref().and_then(|u| u.name.clone()),
        "source.ip" => a
            .source
            .as_ref()
            .and_then(|s| s.ip)
            .map(|ip| ip.to_string()),
        "destination.ip" => a
            .destination
            .as_ref()
            .and_then(|d| d.ip)
            .map(|ip| ip.to_string()),
        _ => None,
    }?;
    (!v.is_empty()).then_some(v)
}

fn to_utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;
    use siem_core::EcsEvent;

    fn cfg() -> RbaConfig {
        RbaConfig {
            enabled: true,
            threshold: 100.0,
            half_life_minutes: 60,
            silence_minutes: 30,
            entities: vec!["host.name".into(), "source.ip".into()],
            min_distinct_rules: 2,
            max_entities: 100,
        }
    }

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 10, 0, 0).unwrap()
    }

    /// Alerte de la règle `rule`, risque `risk`, à t0 + `minutes`
    fn alert(rule: &str, risk: f64, minutes: i64, host: &str) -> Alert {
        let ts = t0() + Duration::minutes(minutes);
        let raw = json!({"@timestamp": ts.to_rfc3339(), "host": {"name": host}, "source": {"ip": "10.0.0.5"}});
        let event = EcsEvent::from_value(&raw).unwrap();
        let c = CorrelationMatch {
            rule_id: rule.into(),
            title: rule.into(),
            description: None,
            level: Level::Low,
            tags: vec![],
            author: None,
            references: vec![],
            kind: "event_count".into(),
            group: BTreeMap::new(),
            value: 1,
            timespan: "1m".into(),
            first_seen: ts,
            last_seen: ts,
            input_rules: vec![],
        };
        let mut a = Alert::from_correlation(&c, &event, &raw, &format!("{minutes}"), ts);
        a.event.risk_score = risk;
        a
    }

    #[test]
    fn weak_alerts_on_one_host_add_up_to_an_rba_alert() {
        let mut r = RiskAccumulator::new(cfg());
        assert!(r.observe(&alert("r1", 25.0, 0, "wks1")).is_empty());
        assert!(r.observe(&alert("r2", 25.0, 1, "wks1")).is_empty());
        assert!(r.observe(&alert("r3", 25.0, 2, "wks1")).is_empty());
        let fired = r.observe(&alert("r4", 30.0, 3, "wks1"));
        // l'hôte ET l'IP source franchissent le seuil
        assert_eq!(fired.len(), 2);
        let host = fired
            .iter()
            .find(|f| f.group.contains_key("host.name"))
            .unwrap();
        assert_eq!(host.rule_id, RBA_RULE_ID);
        assert_eq!(host.input_rules, ["r1", "r2", "r3", "r4"]);
        assert!(host.value >= 100);
        assert!(host.description.as_ref().unwrap().contains("r4 (+30)"));
        // silence : une alerte de plus ne redéclenche pas tout de suite
        assert!(r.observe(&alert("r5", 50.0, 10, "wks1")).is_empty());
        // une alerte RBA ne nourrit pas le risque
        let mut rba = alert("x", 90.0, 11, "wks1");
        rba.rule.id = RBA_RULE_ID.into();
        let before = r.score("host.name", "wks1", t0() + Duration::minutes(11));
        r.observe(&rba);
        assert!((r.score("host.name", "wks1", t0() + Duration::minutes(11)) - before).abs() < 1e-6);
    }

    #[test]
    fn risk_decays_with_the_half_life() {
        let mut r = RiskAccumulator::new(cfg());
        r.observe(&alert("r1", 80.0, 0, "wks2"));
        let s = r.score("host.name", "wks2", t0() + Duration::minutes(60));
        assert!((s - 40.0).abs() < 0.01, "{s}");
        // 80 puis 30 deux heures plus tard : 20 + 30 = 50, sous le seuil
        assert!(r.observe(&alert("r2", 30.0, 120, "wks2")).is_empty());
        // entité retombée sous 1 : oubliée
        assert_eq!(r.evict(t0() + Duration::hours(24)), 2);
        assert!(r.is_empty());
    }

    #[test]
    fn snapshot_roundtrip_keeps_scores() {
        let mut r = RiskAccumulator::new(cfg());
        r.observe(&alert("r1", 60.0, 0, "wks3"));
        let json = serde_json::to_string(&r.snapshot()).unwrap();
        let mut r2 = RiskAccumulator::new(cfg());
        assert_eq!(r2.restore(serde_json::from_str(&json).unwrap()), 2);
        assert_eq!(r2.observe(&alert("r2", 45.0, 1, "wks3")).len(), 2);
    }

    #[test]
    fn a_repeated_weak_signal_alone_does_not_fire() {
        let mut r = RiskAccumulator::new(cfg());
        // cinq fois la même règle faible : 125 > 100, mais une seule règle
        for i in 0..5 {
            assert!(r.observe(&alert("ssh_failure", 25.0, i, "srv1")).is_empty());
        }
        // une seconde règle (corrélation de bruteforce) : déclenchement
        assert_eq!(r.observe(&alert("bruteforce", 60.0, 5, "srv1")).len(), 2);
    }
}
