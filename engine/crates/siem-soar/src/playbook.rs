//! Playbooks déclaratifs (playbooks/*.yml) : QUAND (déclencheur) et QUOI (actions).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_core::Level;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// Modes d'exécution, du plus prudent au plus permissif (l'ordre compte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Rien n'est exécuté : on journalise ce qui AURAIT été fait
    DryRun,
    /// L'action attend la validation d'un humain (bouton ou siemctl)
    Approval,
    /// Exécution immédiate
    Auto,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::DryRun => "dry-run",
            Mode::Approval => "approval",
            Mode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Result<Mode> {
        match s.trim() {
            "dry-run" => Ok(Mode::DryRun),
            "approval" => Ok(Mode::Approval),
            "auto" => Ok(Mode::Auto),
            other => bail!("mode inconnu : {other:?} (dry-run, approval ou auto)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    BlockIp,
    DisableAccount,
    IsolateHost,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::BlockIp => "block_ip",
            ActionKind::DisableAccount => "disable_account",
            ActionKind::IsolateHost => "isolate_host",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Playbook {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub mode: Mode,
    pub trigger: Trigger,
    pub actions: Vec<ActionSpec>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    /// Règles déclenchantes : id ou `name` Sigma (résolus en id au chargement)
    pub rules: Vec<String>,
    #[serde(default)]
    pub min_level: Option<Level>,
    /// Conditions supplémentaires sur l'alerte : champ -> valeurs acceptées
    #[serde(default)]
    pub conditions: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSpec {
    #[serde(rename = "type")]
    pub kind: ActionKind,
    /// Agent qui exécute l'action (voir SOAR_AGENTS)
    pub agent: String,
    /// Champ de l'alerte qui donne la cible (IP, compte) ; inutile pour isolate_host
    #[serde(default)]
    pub target_field: Option<String>,
    /// block_ip : durée du blocage ("30m", "1h", "1d")
    #[serde(default)]
    pub duration: Option<String>,
    /// Action sensible : deux approbateurs distincts (ADR-0006). Toujours vrai
    /// pour isolate_host.
    #[serde(default)]
    pub sensitive: bool,
}

pub fn parse_duration(s: &str) -> Result<u64> {
    let (num, unit) = s.trim().split_at(s.trim().len().saturating_sub(1));
    let n: u64 = num
        .parse()
        .with_context(|| format!("durée invalide : {s:?}"))?;
    Ok(match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => bail!("unité de durée inconnue dans {s:?} (s, m, h, d)"),
    })
}

/// Valeur d'un champ en notation pointée (clé littérale "a.b" ou objets imbriqués).
pub fn lookup<'a>(v: &'a Value, dotted: &str) -> Option<&'a Value> {
    v.get(dotted)
        .or_else(|| dotted.split('.').try_fold(v, |cur, p| cur.get(p)))
}

impl Playbook {
    /// L'alerte déclenche-t-elle ce playbook ?
    pub fn matches(&self, alert: &Value) -> bool {
        if !self.enabled {
            return false;
        }
        let rule_id = alert["rule"]["id"].as_str().unwrap_or_default();
        if !self.trigger.rules.iter().any(|r| r == rule_id) {
            return false;
        }
        if let Some(min) = self.trigger.min_level {
            let level: Option<Level> = serde_json::from_value(alert["siem"]["level"].clone()).ok();
            if level.is_none_or(|l| l < min) {
                return false;
            }
        }
        self.trigger
            .conditions
            .iter()
            .all(|(field, accepted)| match lookup(alert, field) {
                Some(Value::String(s)) => accepted.contains(s),
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| accepted.iter().any(|a| a == s)),
                _ => false,
            })
    }
}

/// Charge et valide les playbooks. `rule_names` : `name` Sigma -> id de règle.
pub fn load(
    dir: &Path,
    rule_names: &HashMap<String, String>,
    agents: &HashSet<String>,
) -> Result<Vec<Playbook>> {
    let mut playbooks: Vec<Playbook> = vec![];
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("lecture de {}", dir.display()))?
        .collect();
    entries.sort_by_key(|e| e.as_ref().map(|e| e.path()).ok());
    for e in entries {
        let path = e?.path();
        if !matches!(
            path.extension().and_then(|x| x.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let text = std::fs::read_to_string(&path)?;
        let mut pb: Playbook = serde_saphyr::from_str(&text)
            .with_context(|| format!("playbook invalide : {}", path.display()))?;
        let ctx = || format!("{} ({})", pb.id, path.display());
        if playbooks.iter().any(|p| p.id == pb.id) {
            bail!("identifiant de playbook en double : {}", ctx());
        }
        if pb.actions.is_empty() || pb.trigger.rules.is_empty() {
            bail!("{} : au moins une règle et une action sont requises", ctx());
        }
        // Références de règles : id connu, ou `name` Sigma résolu en id
        let known_ids: HashSet<&String> = rule_names.values().collect();
        let mut resolved = vec![];
        for r in &pb.trigger.rules {
            match rule_names.get(r) {
                Some(id) => resolved.push(id.clone()),
                None if known_ids.contains(r) => resolved.push(r.clone()),
                None => bail!("{} : règle inconnue {r:?}", ctx()),
            }
        }
        pb.trigger.rules = resolved;
        for a in &pb.actions {
            if !agents.contains(&a.agent) {
                bail!("{} : agent inconnu {:?}", ctx(), a.agent);
            }
            if matches!(a.kind, ActionKind::BlockIp | ActionKind::DisableAccount)
                && a.target_field.is_none()
            {
                bail!("{} : {} exige target_field", ctx(), a.kind.as_str());
            }
            if let Some(d) = &a.duration {
                parse_duration(d).with_context(ctx)?;
            }
        }
        playbooks.push(pb);
    }
    Ok(playbooks)
}

/// Table `name` -> id (et id -> id) de toutes les règles Sigma du dépôt.
pub fn rule_names(rules_dir: &Path) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    let mut stack = vec![rules_dir.to_owned()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).with_context(|| format!("lecture de {}", dir.display()))? {
            let path = e?.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if !matches!(
                path.extension().and_then(|x| x.to_str()),
                Some("yml" | "yaml")
            ) {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            for doc in text.split("\n---") {
                let Ok(v) = serde_saphyr::from_str::<Value>(doc) else {
                    continue;
                };
                if let Some(id) = v["id"].as_str() {
                    map.insert(id.to_owned(), id.to_owned());
                    if let Some(name) = v["name"].as_str() {
                        map.insert(name.to_owned(), id.to_owned());
                    }
                }
            }
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pb(yaml: &str) -> Playbook {
        serde_saphyr::from_str(yaml).unwrap()
    }

    #[test]
    fn modes_are_ordered_from_safest() {
        assert!(Mode::DryRun < Mode::Approval && Mode::Approval < Mode::Auto);
        assert_eq!(Mode::Auto.min(Mode::DryRun), Mode::DryRun);
        assert!(Mode::parse("yolo").is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("2d").unwrap(), 172_800);
        assert!(parse_duration("1 heure").is_err() && parse_duration("h").is_err());
    }

    #[test]
    fn trigger_matches_rule_level_and_conditions() {
        let p = pb(r#"
id: t
name: t
mode: approval
trigger:
  rules: [r1]
  min_level: medium
  conditions:
    host.name: [victim-linux]
actions:
  - {type: isolate_host, agent: victim-linux}
"#);
        let alert = |rule: &str, level: &str, host: &str| json!({"rule": {"id": rule}, "siem": {"level": level}, "host": {"name": host}});
        assert!(p.matches(&alert("r1", "high", "victim-linux")));
        assert!(
            !p.matches(&alert("r2", "high", "victim-linux")),
            "autre règle"
        );
        assert!(
            !p.matches(&alert("r1", "low", "victim-linux")),
            "niveau trop bas"
        );
        assert!(!p.matches(&alert("r1", "high", "DC01")), "condition d'hôte");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        // une faute de frappe (« targetfield ») ne doit pas passer silencieusement
        assert!(serde_saphyr::from_str::<Playbook>(
            "id: x\nname: x\nmode: auto\ntrigger: {rules: [r]}\nactions: [{type: block_ip, agent: a, targetfield: source.ip}]\n"
        )
        .is_err());
    }
}
