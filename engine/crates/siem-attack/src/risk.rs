//! Score de risque d'une alerte (0-100), expliqué facteur par facteur.

use crate::AttackError;
use serde::Deserialize;
use siem_core::{Alert, Level};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct RiskModel {
    levels: Levels,
    bonus: Bonus,
    #[serde(default)]
    critical_assets: CriticalAssets,
}

#[derive(Debug, Clone, Deserialize)]
struct Levels {
    informational: f64,
    low: f64,
    medium: f64,
    high: f64,
    critical: f64,
}

#[derive(Debug, Clone, Deserialize)]
struct Bonus {
    threat_intel: f64,
    correlation: f64,
    critical_asset: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct CriticalAssets {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    users: Vec<String>,
}

impl RiskModel {
    pub fn from_file(path: &Path) -> Result<Self, AttackError> {
        let text = std::fs::read_to_string(path).map_err(|source| AttackError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_yaml(&text).map_err(|message| AttackError::Format {
            path: path.to_owned(),
            message,
        })
    }

    pub fn from_yaml(text: &str) -> Result<Self, String> {
        serde_saphyr::from_str(text).map_err(|e| e.to_string())
    }

    /// Calcule event.risk_score et siem.risk_factors. À appeler APRÈS
    /// l'enrichissement threat intel (le bonus TI en dépend).
    pub fn score(&self, alert: &mut Alert) {
        let base = match alert.siem.level {
            Level::Informational => self.levels.informational,
            Level::Low => self.levels.low,
            Level::Medium => self.levels.medium,
            Level::High => self.levels.high,
            Level::Critical => self.levels.critical,
        };
        let mut factors = vec![format!("niveau {} : {base:+}", alert.siem.level)];
        let mut score = base;

        if !alert.threat.enrichments.is_empty() {
            score += self.bonus.threat_intel;
            let ips: Vec<&str> = alert
                .threat
                .enrichments
                .iter()
                .map(|e| e.indicator.ip.as_str())
                .collect();
            factors.push(format!(
                "IP malveillante connue ({}) : {:+}",
                ips.join(", "),
                self.bonus.threat_intel
            ));
        }
        if alert.siem.correlation.is_some() {
            score += self.bonus.correlation;
            factors.push(format!(
                "corrélation de plusieurs événements : {:+}",
                self.bonus.correlation
            ));
        }
        if let Some(asset) = self.critical_asset(alert) {
            score += self.bonus.critical_asset;
            factors.push(format!(
                "actif critique ({asset}) : {:+}",
                self.bonus.critical_asset
            ));
        }
        alert.event.risk_score = score.min(100.0);
        if score > 100.0 {
            factors.push("plafonné à 100".into());
        }
        alert.siem.risk_factors = factors;
    }

    fn critical_asset(&self, alert: &Alert) -> Option<String> {
        let eq = |list: &[String], v: &str| list.iter().any(|x| x.eq_ignore_ascii_case(v));
        if let Some(h) = alert.host.as_ref().and_then(|h| h.name.as_deref())
            && eq(&self.critical_assets.hosts, h)
        {
            return Some(format!("hôte {h}"));
        }
        let user = alert.user.as_ref();
        for name in [
            user.and_then(|u| u.name.as_deref()),
            user.and_then(|u| u.target.as_ref())
                .and_then(|t| t.name.as_deref()),
        ]
        .into_iter()
        .flatten()
        {
            if eq(&self.critical_assets.users, name) {
                return Some(format!("compte {name}"));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use siem_core::{EcsEvent, Enrichment, Indicator, Matched, RuleMatch};

    const MODEL: &str = r#"
levels: {informational: 10, low: 25, medium: 50, high: 75, critical: 90}
bonus: {threat_intel: 15, correlation: 10, critical_asset: 10}
critical_assets:
  hosts: [DC01.lab.local]
  users: [administrator]
"#;

    fn alert(level: Level, raw: serde_json::Value) -> Alert {
        let m = RuleMatch {
            rule_id: "r".into(),
            title: "t".into(),
            description: None,
            level,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        Alert::from_match(
            &m,
            &EcsEvent::from_value(&raw).unwrap(),
            &raw,
            "1",
            chrono::Utc::now(),
        )
    }

    #[test]
    fn base_score_follows_level() {
        let m = RiskModel::from_yaml(MODEL).unwrap();
        let mut a = alert(Level::High, json!({"host": {"name": "wks"}}));
        m.score(&mut a);
        assert_eq!(a.event.risk_score, 75.0);
        assert_eq!(a.siem.risk_factors, vec!["niveau high : +75"]);
    }

    #[test]
    fn bonuses_add_up_and_are_explained_and_capped() {
        let m = RiskModel::from_yaml(MODEL).unwrap();
        let mut a = alert(
            Level::Critical,
            json!({"host": {"name": "dc01.LAB.local"}, "user": {"name": "x"}}),
        );
        a.threat.enrichments.push(Enrichment {
            indicator: Indicator {
                ip: "203.0.113.77".into(),
                indicator_type: "ipv4-addr".into(),
                provider: "lab".into(),
                confidence: "High".into(),
                description: None,
                reference: None,
            },
            matched: Matched {
                field: "source.ip".into(),
                atomic: "203.0.113.77".into(),
            },
        });
        m.score(&mut a);
        assert_eq!(a.event.risk_score, 100.0, "90 + 15 + 10 plafonné");
        assert_eq!(a.siem.risk_factors.len(), 4, "{:?}", a.siem.risk_factors);
        assert!(a.siem.risk_factors[2].contains("hôte dc01.LAB.local"));
    }

    #[test]
    fn critical_user_can_be_the_target() {
        let m = RiskModel::from_yaml(MODEL).unwrap();
        let mut a = alert(
            Level::Medium,
            json!({"user": {"name": "bob", "target": {"name": "Administrator"}}}),
        );
        m.score(&mut a);
        assert_eq!(a.event.risk_score, 60.0);
    }
}
