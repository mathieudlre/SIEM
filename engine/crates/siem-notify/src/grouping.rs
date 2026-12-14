//! Lutte contre la fatigue d'alerte : filtrage par niveau, déduplication et
//! regroupement (inspiré d'Alertmanager, l'outil de notification de Prometheus).
//!
//! - **Groupe** = (règle, entité). L'entité est le groupe de corrélation s'il y en
//!   a un, sinon l'IP source, l'utilisateur ou l'hôte.
//! - `group_wait`     : délai avant la PREMIÈRE notification d'un groupe, pour y
//!   rassembler les alertes qui arrivent en rafale.
//! - `group_interval` : délai minimal entre deux notifications d'un même groupe ;
//!   entre-temps, les nouvelles occurrences sont seulement comptées.
//! - `group_ttl`      : un groupe inactif depuis ce délai est oublié ; une alerte
//!   suivante ouvrira un nouveau groupe (nouvelle notification).
//!
//! Le temps est passé en paramètre (millisecondes) : la logique est testable sans
//! horloge réelle.

use chrono::{DateTime, TimeZone, Utc};
use siem_core::{Alert, Level};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct GroupingConfig {
    pub min_level: Level,
    pub group_wait: Duration,
    pub group_interval: Duration,
    pub group_ttl: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Niveau inférieur au seuil de notification
    BelowThreshold,
    /// Alerte déjà reçue (redistribution NATS)
    Duplicate,
    /// Première alerte d'un nouveau groupe
    NewGroup,
    /// Rattachée à un groupe existant
    Grouped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationKind {
    New,
    Update,
}

#[derive(Debug, Clone)]
pub struct Notification {
    pub kind: NotificationKind,
    pub entity: String,
    /// Occurrences nouvelles depuis la notification précédente
    pub count: u64,
    /// Occurrences depuis la création du groupe
    pub total: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub level: Level,
    pub max_risk: f64,
    /// Alerte représentative : celle de plus haut risque du groupe
    pub sample: Alert,
}

struct Group {
    entity: String,
    pending: u64,
    total: u64,
    created_ms: i64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    last_sent_ms: Option<i64>,
    level: Level,
    max_risk: f64,
    sample: Alert,
}

pub struct Grouper {
    cfg: GroupingConfig,
    groups: HashMap<String, Group>,
    /// Identifiants d'alertes déjà vus -> instant de réception
    seen: HashMap<String, i64>,
}

/// Entité d'une alerte : ce qui distingue deux attaques de même règle.
pub fn entity_of(a: &Alert) -> String {
    if let Some(c) = &a.siem.correlation {
        return c
            .group
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
    }
    if let Some(ip) = a.source.as_ref().and_then(|s| s.ip) {
        return format!("source.ip={ip}");
    }
    if let Some(u) = a.user.as_ref().and_then(|u| u.name.as_deref()) {
        return format!("user.name={u}");
    }
    if let Some(h) = a.host.as_ref().and_then(|h| h.name.as_deref()) {
        return format!("host.name={h}");
    }
    "-".into()
}

impl Grouper {
    pub fn new(cfg: GroupingConfig) -> Self {
        Grouper {
            cfg,
            groups: HashMap::new(),
            seen: HashMap::new(),
        }
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn add(&mut self, alert: Alert, now_ms: i64) -> Outcome {
        if alert.siem.level < self.cfg.min_level {
            return Outcome::BelowThreshold;
        }
        if self.seen.insert(alert.event.id.clone(), now_ms).is_some() {
            return Outcome::Duplicate;
        }
        let entity = entity_of(&alert);
        let key = format!("{}|{entity}", alert.rule.id);
        let ts = alert
            .event
            .created
            .unwrap_or(alert.timestamp)
            .timestamp_millis();
        match self.groups.get_mut(&key) {
            Some(g) => {
                g.pending += 1;
                g.total += 1;
                g.first_seen_ms = g.first_seen_ms.min(ts);
                g.last_seen_ms = g.last_seen_ms.max(ts);
                g.level = g.level.max(alert.siem.level);
                if alert.event.risk_score > g.max_risk {
                    g.max_risk = alert.event.risk_score;
                    g.sample = alert;
                }
                Outcome::Grouped
            }
            None => {
                self.groups.insert(
                    key,
                    Group {
                        entity,
                        pending: 1,
                        total: 1,
                        created_ms: now_ms,
                        first_seen_ms: ts,
                        last_seen_ms: ts,
                        last_sent_ms: None,
                        level: alert.siem.level,
                        max_risk: alert.event.risk_score,
                        sample: alert,
                    },
                );
                Outcome::NewGroup
            }
        }
    }

    /// Notifications dues à l'instant `now_ms` ; oublie les groupes expirés.
    pub fn flush(&mut self, now_ms: i64) -> Vec<Notification> {
        let wait = self.cfg.group_wait.as_millis() as i64;
        let interval = self.cfg.group_interval.as_millis() as i64;
        let ttl = self.cfg.group_ttl.as_millis() as i64;
        let mut out = vec![];
        for g in self.groups.values_mut() {
            let due = match g.last_sent_ms {
                None => now_ms - g.created_ms >= wait,
                Some(sent) => g.pending > 0 && now_ms - sent >= interval,
            };
            if !due {
                continue;
            }
            out.push(Notification {
                kind: if g.last_sent_ms.is_none() {
                    NotificationKind::New
                } else {
                    NotificationKind::Update
                },
                entity: g.entity.clone(),
                count: g.pending,
                total: g.total,
                first_seen: to_utc(g.first_seen_ms),
                last_seen: to_utc(g.last_seen_ms),
                level: g.level,
                max_risk: g.max_risk,
                sample: g.sample.clone(),
            });
            g.pending = 0;
            g.last_sent_ms = Some(now_ms);
        }
        self.groups
            .retain(|_, g| g.pending > 0 || now_ms - g.last_sent_ms.unwrap_or(g.created_ms) < ttl);
        self.seen.retain(|_, t| now_ms - *t < ttl);
        // les plus graves d'abord
        out.sort_by(|a, b| {
            b.level
                .cmp(&a.level)
                .then(b.max_risk.total_cmp(&a.max_risk))
        });
        out
    }
}

fn to_utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use siem_core::{EcsEvent, RuleMatch};

    fn cfg() -> GroupingConfig {
        GroupingConfig {
            min_level: Level::Medium,
            group_wait: Duration::from_secs(15),
            group_interval: Duration::from_secs(600),
            group_ttl: Duration::from_secs(3600),
        }
    }

    fn alert(rule: &str, level: Level, ip: &str, seq: u32, risk: f64) -> Alert {
        let raw = json!({"source": {"ip": ip}});
        let m = RuleMatch {
            rule_id: rule.into(),
            title: format!("règle {rule}"),
            description: None,
            level,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let mut a = Alert::from_match(
            &m,
            &EcsEvent::from_value(&raw).unwrap(),
            &raw,
            &seq.to_string(),
            Utc::now(),
        );
        a.event.risk_score = risk;
        a
    }

    const S: i64 = 1000;

    #[test]
    fn burst_of_same_rule_and_entity_gives_one_notification() {
        let mut g = Grouper::new(cfg());
        assert_eq!(
            g.add(alert("r", Level::High, "1.1.1.1", 1, 75.0), 0),
            Outcome::NewGroup
        );
        for i in 2..=50 {
            assert_eq!(
                g.add(
                    alert("r", Level::High, "1.1.1.1", i, 75.0),
                    i64::from(i) * 100
                ),
                Outcome::Grouped
            );
        }
        assert!(g.flush(10 * S).is_empty(), "group_wait pas écoulé");
        let n = g.flush(15 * S);
        assert_eq!(n.len(), 1);
        assert_eq!(
            (n[0].kind, n[0].count, n[0].total),
            (NotificationKind::New, 50, 50)
        );
    }

    #[test]
    fn updates_are_rate_limited_by_group_interval() {
        let mut g = Grouper::new(cfg());
        g.add(alert("r", Level::High, "1.1.1.1", 1, 75.0), 0);
        assert_eq!(g.flush(15 * S).len(), 1);
        g.add(alert("r", Level::High, "1.1.1.1", 2, 75.0), 20 * S);
        g.add(alert("r", Level::High, "1.1.1.1", 3, 75.0), 30 * S);
        assert!(
            g.flush(60 * S).is_empty(),
            "moins de group_interval depuis l'envoi"
        );
        let n = g.flush(615 * S);
        assert_eq!(n.len(), 1);
        assert_eq!(
            (n[0].kind, n[0].count, n[0].total),
            (NotificationKind::Update, 2, 3)
        );
        assert!(
            g.flush(2000 * S).is_empty(),
            "rien de nouveau : pas de mise à jour vide"
        );
    }

    #[test]
    fn different_entities_or_rules_are_different_groups() {
        let mut g = Grouper::new(cfg());
        g.add(alert("r", Level::High, "1.1.1.1", 1, 75.0), 0);
        g.add(alert("r", Level::High, "2.2.2.2", 2, 75.0), 0);
        g.add(alert("other", Level::High, "1.1.1.1", 3, 75.0), 0);
        assert_eq!(g.flush(15 * S).len(), 3);
    }

    #[test]
    fn low_levels_and_duplicates_are_not_notified() {
        let mut g = Grouper::new(cfg());
        assert_eq!(
            g.add(alert("r", Level::Low, "1.1.1.1", 1, 25.0), 0),
            Outcome::BelowThreshold
        );
        let a = alert("r", Level::High, "1.1.1.1", 2, 75.0);
        assert_eq!(g.add(a.clone(), 0), Outcome::NewGroup);
        assert_eq!(
            g.add(a, 1),
            Outcome::Duplicate,
            "même id d'alerte (redistribution NATS)"
        );
        assert_eq!(g.flush(15 * S)[0].total, 1);
    }

    #[test]
    fn sample_is_the_riskiest_alert_and_most_severe_first() {
        let mut g = Grouper::new(cfg());
        g.add(alert("m", Level::Medium, "9.9.9.9", 1, 50.0), 0);
        g.add(alert("r", Level::High, "1.1.1.1", 2, 75.0), 0);
        g.add(alert("r", Level::High, "1.1.1.1", 3, 95.0), 0);
        let n = g.flush(15 * S);
        assert_eq!(n[0].sample.rule.id, "r", "le plus grave d'abord");
        assert_eq!(n[0].max_risk, 95.0);
        assert_eq!(n[0].sample.event.risk_score, 95.0);
    }

    #[test]
    fn inactive_group_expires_and_reopens_with_a_new_notification() {
        let mut g = Grouper::new(cfg());
        g.add(alert("r", Level::High, "1.1.1.1", 1, 75.0), 0);
        assert_eq!(g.flush(15 * S).len(), 1);
        assert_eq!(g.flush(4000 * S).len(), 0);
        assert_eq!(g.group_count(), 0, "groupe oublié après group_ttl");
        assert_eq!(
            g.add(alert("r", Level::High, "1.1.1.1", 9, 75.0), 4001 * S),
            Outcome::NewGroup
        );
        assert_eq!(g.flush(4016 * S)[0].kind, NotificationKind::New);
    }
}
