//! Gestion des incidents (lot 7) : règles métier pures, sans base.
//!
//! - Cycle de vie (ARCHITECTURE.md §7) : open → triage → investigating →
//!   containment → eradication → recovery → post_incident → closed ; triage →
//!   closed (faux positif) ; containment → investigating (action refusée ou
//!   défaite). Clore exige un motif (`resolution`).
//! - Regroupement automatique : une alerte assez grave est rattachée à l'incident
//!   ouvert qui partage la même clé (règle + entité) dans la fenêtre de la règle,
//!   sinon un incident est créé.
//! - Rapport Markdown : les champs venus des logs (donc de l'attaquant) sont
//!   échappés, jamais interprétés.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use siem_core::Level;

use crate::db::AlertState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Open,
    Triage,
    Investigating,
    Containment,
    Eradication,
    Recovery,
    PostIncident,
    Closed,
}

impl Status {
    pub const ALL: [Status; 8] = [
        Status::Open,
        Status::Triage,
        Status::Investigating,
        Status::Containment,
        Status::Eradication,
        Status::Recovery,
        Status::PostIncident,
        Status::Closed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Triage => "triage",
            Status::Investigating => "investigating",
            Status::Containment => "containment",
            Status::Eradication => "eradication",
            Status::Recovery => "recovery",
            Status::PostIncident => "post_incident",
            Status::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Status::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// Statuts accessibles depuis celui-ci
    pub fn next(self) -> &'static [Status] {
        use Status::*;
        match self {
            Open => &[Triage],
            Triage => &[Investigating, Closed],
            Investigating => &[Containment],
            Containment => &[Investigating, Eradication],
            Eradication => &[Recovery],
            Recovery => &[PostIncident],
            PostIncident => &[Closed],
            Closed => &[],
        }
    }
}

/// Contrôle d'une transition ; `resolution` obligatoire pour clore
pub fn check_transition(from: Status, to: Status, resolution: Option<&str>) -> Result<(), String> {
    if !from.next().contains(&to) {
        let allowed: Vec<&str> = from.next().iter().map(|s| s.as_str()).collect();
        return Err(format!(
            "transition {} -> {} interdite (possibles : {})",
            from.as_str(),
            to.as_str(),
            if allowed.is_empty() {
                "aucune".to_owned()
            } else {
                allowed.join(", ")
            }
        ));
    }
    let has_reason = resolution.is_some_and(|r| !r.trim().is_empty());
    if to == Status::Closed && !has_reason {
        return Err("motif de clôture (resolution) obligatoire".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn from_level(l: Level) -> Self {
        match l {
            Level::Informational | Level::Low => Severity::Low,
            Level::Medium => Severity::Medium,
            Level::High => Severity::High,
            Level::Critical => Severity::Critical,
        }
    }
}

/// Niveau d'une alerte enregistrée (texte en base)
pub fn level_of(s: &AlertState) -> Option<Level> {
    serde_json::from_value(serde_json::Value::String(s.level.clone())).ok()
}

// --- Regroupement automatique ----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKey {
    SourceIp,
    HostName,
    RuleId,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupingRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    /// Niveau minimal pour OUVRIR un incident
    pub min_level: Level,
    /// Niveau minimal pour REJOINDRE un incident (contexte : par ex. les échecs
    /// répétés qui précèdent une connexion réussie). Par défaut : `min_level`.
    #[serde(default)]
    pub include_min_level: Option<Level>,
    pub key: GroupKey,
    /// Une alerte rejoint l'incident si la précédente date de moins de N minutes
    pub window_minutes: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupingFile {
    pub rules: Vec<GroupingRule>,
}

pub fn parse_rules(yaml: &str) -> Result<Vec<GroupingRule>> {
    let f: GroupingFile = serde_saphyr::from_str(yaml).context("règles de regroupement")?;
    for r in &f.rules {
        if r.id.is_empty()
            || !r
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            bail!("identifiant de règle invalide : {:?}", r.id);
        }
        if r.window_minutes == 0 || r.window_minutes > 24 * 60 {
            bail!("règle {} : fenêtre hors de 1 min à 24 h", r.id);
        }
    }
    Ok(f.rules)
}

impl GroupingRule {
    /// Niveau minimal pour rejoindre un incident (jamais au-dessus de `min_level`)
    pub fn include_level(&self) -> Level {
        self.include_min_level
            .unwrap_or(self.min_level)
            .min(self.min_level)
    }

    /// Niveaux qui peuvent rejoindre un incident de cette règle (textes en base)
    pub fn included_levels(&self) -> Vec<&'static str> {
        [
            Level::Informational,
            Level::Low,
            Level::Medium,
            Level::High,
            Level::Critical,
        ]
        .into_iter()
        .filter(|l| *l >= self.include_level())
        .map(Level::as_str)
        .collect()
    }
}

/// Première règle qui s'applique à l'alerte : (règle, clé, entité, peut ouvrir un
/// incident). Une alerte de contexte (entre `include_min_level` et `min_level`)
/// ne fait que rejoindre un incident déjà ouvert.
pub fn grouping_for<'a>(
    rules: &'a [GroupingRule],
    a: &AlertState,
) -> Option<(&'a GroupingRule, String, String, bool)> {
    let level = level_of(a)?;
    rules.iter().find_map(|r| {
        if level < r.include_level() {
            return None;
        }
        let entity = match r.key {
            GroupKey::SourceIp => a.source_ip.clone(),
            GroupKey::HostName => a.host_name.clone(),
            GroupKey::RuleId => Some(a.rule_id.clone()),
        }
        .filter(|v| !v.is_empty())?;
        Some((
            r,
            format!("{}:{entity}", r.id),
            entity,
            level >= r.min_level,
        ))
    })
}

// --- Rapport Markdown ---------------------------------------------------------------

/// Texte venu des logs ou d'un analyste rendu inerte en Markdown : sur une ligne,
/// caractères de mise en forme échappés (pas de lien, d'image, de HTML, de tableau
/// cassé).
pub fn md(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '!' | '|'
            | '<' | '>' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// Bloc de texte multi-lignes (commentaire, description) : chaque ligne échappée,
/// citée pour rester visuellement séparée.
pub fn md_block(text: &str) -> String {
    text.lines()
        .map(|l| format!("> {}", md(l)))
        .collect::<Vec<_>>()
        .join("\n")
}

pub struct ReportData<'a> {
    pub incident: &'a serde_json::Value,
    pub alerts: &'a [AlertState],
    pub timeline: &'a [serde_json::Value],
    pub tasks: &'a [serde_json::Value],
    pub evidence: &'a [serde_json::Value],
    pub actions: &'a [serde_json::Value],
    pub generated_by: &'a str,
    pub generated_at: DateTime<Utc>,
}

fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

pub fn report(d: &ReportData) -> String {
    let i = d.incident;
    let mut r = String::new();
    r.push_str(&format!("# Rapport d'incident — {}\n\n", md(s(i, "title"))));
    r.push_str(&format!(
        "| Champ | Valeur |\n|---|---|\n| Identifiant | {} |\n| Sévérité | {} |\n| Statut | {} |\n| Assigné à | {} |\n| Ouvert le | {} |\n| Pris en charge le | {} |\n| Clos le | {} |\n| Créé par | {} |\n\n",
        md(s(i, "id")),
        md(s(i, "severity")),
        md(s(i, "status")),
        md(i["assignee"].as_str().unwrap_or("—")),
        md(s(i, "opened_at")),
        md(i["triaged_at"].as_str().unwrap_or("—")),
        md(i["closed_at"].as_str().unwrap_or("—")),
        md(s(i, "created_by")),
    ));
    if !s(i, "description").is_empty() {
        r.push_str(&format!(
            "## Description\n\n{}\n\n",
            md_block(s(i, "description"))
        ));
    }
    if let Some(res) = i["resolution"].as_str() {
        r.push_str(&format!("## Résolution\n\n{}\n\n", md_block(res)));
    }
    r.push_str(&format!("## Alertes rattachées ({})\n\n", d.alerts.len()));
    if !d.alerts.is_empty() {
        r.push_str("| Date (UTC) | Niveau | Règle | Hôte | Source | Statut | Verdict |\n|---|---|---|---|---|---|---|\n");
        for a in d.alerts {
            r.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                a.alert_ts.format("%Y-%m-%d %H:%M:%S"),
                md(&a.level),
                md(&a.rule_name),
                md(a.host_name.as_deref().unwrap_or("—")),
                md(a.source_ip.as_deref().unwrap_or("—")),
                md(&a.status),
                md(a.verdict.as_deref().unwrap_or("—")),
            ));
        }
        r.push('\n');
    }
    if !d.actions.is_empty() {
        r.push_str(&format!(
            "## Actions de réponse ({})\n\n| Action | Cible | Mode | Statut |\n|---|---|---|---|\n",
            d.actions.len()
        ));
        for a in d.actions {
            r.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md(s(&a["action"], "type")),
                md(s(&a["action"], "target")),
                md(s(a, "mode")),
                md(s(a, "status")),
            ));
        }
        r.push('\n');
    }
    r.push_str(&format!("## Tâches ({})\n\n", d.tasks.len()));
    for t in d.tasks {
        let done = s(t, "status") == "done";
        r.push_str(&format!(
            "- [{}] {}{}\n",
            if done { "x" } else { " " },
            md(s(t, "title")),
            if done {
                format!(" (faite par {})", md(s(t, "done_by")))
            } else {
                String::new()
            }
        ));
    }
    r.push_str(&format!("\n## Preuves ({})\n\n", d.evidence.len()));
    if !d.evidence.is_empty() {
        r.push_str(
            "| Nom | Type | Taille | SHA-256 | Collectée par | Le |\n|---|---|---|---|---|---|\n",
        );
        for e in d.evidence {
            r.push_str(&format!(
                "| {} | {} | {} | `{}` | {} | {} |\n",
                md(s(e, "name")),
                md(s(e, "kind")),
                e["size"].as_i64().unwrap_or(0),
                // empreinte hexadécimale calculée par siem-api : sûre telle quelle
                s(e, "sha256")
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect::<String>(),
                md(s(e, "collected_by")),
                md(s(e, "collected_at")),
            ));
        }
        r.push('\n');
    }
    r.push_str("## Chronologie\n\n");
    for ev in d.timeline {
        let detail = match s(ev, "kind") {
            "comment" => md(s(&ev["data"], "body")),
            _ => md(&ev["data"].to_string()),
        };
        r.push_str(&format!(
            "- {} — **{}** — {} : {}\n",
            md(s(ev, "at")),
            md(s(ev, "actor")),
            md(s(ev, "kind")),
            detail
        ));
    }
    r.push_str(&format!(
        "\n---\nRapport généré par {} le {} (siem-api). Les champs issus des journaux sont reproduits sans interprétation.\n",
        md(d.generated_by),
        d.generated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(level: &str, ip: Option<&str>, host: Option<&str>) -> AlertState {
        AlertState {
            alert_id: uuid::Uuid::nil(),
            os_index: "siem-alerts-2026.12.20".into(),
            alert_ts: Utc::now(),
            rule_id: "r1".into(),
            rule_name: "Règle".into(),
            level: level.into(),
            risk_score: None,
            host_name: host.map(Into::into),
            source_ip: ip.map(Into::into),
            message: "m".into(),
            status: "new".into(),
            verdict: None,
            assignee: None,
            version: 1,
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn lifecycle_follows_the_architecture_diagram() {
        use Status::*;
        assert!(check_transition(Open, Triage, None).is_ok());
        assert!(check_transition(Open, Investigating, None).is_err());
        assert!(check_transition(Triage, Closed, Some("faux positif")).is_ok());
        assert!(check_transition(Triage, Closed, None).is_err());
        assert!(check_transition(Triage, Closed, Some("  ")).is_err());
        assert!(check_transition(Containment, Investigating, None).is_ok());
        assert!(check_transition(Containment, Eradication, None).is_ok());
        assert!(check_transition(Investigating, Closed, Some("x")).is_err());
        assert!(check_transition(PostIncident, Closed, Some("leçons")).is_ok());
        assert!(check_transition(Closed, Open, None).is_err());
        for s in Status::ALL {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn default_grouping_rules_parse_and_pick_the_first_match() {
        // fichier livré (monté dans siem-api par Compose)
        let yaml = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../config/incidents/grouping.yml"
        ))
        .unwrap();
        let rules = parse_rules(&yaml).unwrap();
        assert!(!rules.is_empty());
        // alerte grave avec IP source : regroupée par IP
        let (r, key, entity, create) = grouping_for(
            &rules,
            &state("high", Some("172.19.0.2"), Some("victim-linux")),
        )
        .unwrap();
        assert_eq!(r.key, GroupKey::SourceIp);
        assert_eq!(key, format!("{}:172.19.0.2", r.id));
        assert_eq!(entity, "172.19.0.2");
        assert!(create);
        // alerte de contexte (medium) : rejoint un incident, n'en ouvre pas
        let (r, _, _, create) =
            grouping_for(&rules, &state("medium", Some("172.19.0.2"), None)).unwrap();
        assert_eq!(r.key, GroupKey::SourceIp);
        assert!(!create);
        assert_eq!(r.included_levels(), ["medium", "high", "critical"]);
        // sans IP : regroupée par hôte
        let (r, _, _, _) =
            grouping_for(&rules, &state("high", None, Some("victim-linux"))).unwrap();
        assert_eq!(r.key, GroupKey::HostName);
        // alerte faible : pas de regroupement automatique
        assert!(grouping_for(&rules, &state("low", Some("1.2.3.4"), None)).is_none());
    }

    #[test]
    fn invalid_rules_are_refused() {
        assert!(parse_rules("rules:\n  - id: Bad Id\n    min_level: high\n    key: source_ip\n    window_minutes: 60\n").is_err());
        assert!(parse_rules("rules:\n  - id: ok\n    min_level: high\n    key: source_ip\n    window_minutes: 0\n").is_err());
        assert!(parse_rules("rules:\n  - id: ok\n    min_level: high\n    key: inconnue\n    window_minutes: 5\n").is_err());
    }

    #[test]
    fn markdown_from_logs_is_inert() {
        let evil = "a](http://evil)<img src=x onerror=alert(1)>\n# titre | colonne `code`";
        let out = md(evil);
        assert!(!out.contains('\n'));
        // chaque caractère de mise en forme est précédé d'une barre oblique inverse
        let chars: Vec<char> = out.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if "[]()<>|`#".contains(*c) {
                assert!(i > 0 && chars[i - 1] == '\\', "{c} non échappé dans {out}");
            }
        }
        assert!(out.contains("\\]\\(http://evil\\)"));
        assert!(md_block("l1\n# l2").lines().all(|l| l.starts_with("> ")));
    }

    #[test]
    fn report_lists_alerts_tasks_and_evidence() {
        let inc = serde_json::json!({"id": "i1", "title": "Bruteforce [SSH]", "severity": "high", "status": "closed",
            "opened_at": "2026-12-20T01:00:00Z", "created_by": "siem-api", "description": "", "resolution": "IP bloquée"});
        let alerts = vec![state("high", Some("172.19.0.2"), Some("victim-linux"))];
        let tasks = vec![
            serde_json::json!({"title": "Changer le mot de passe", "status": "done", "done_by": "alice"}),
        ];
        let ev = vec![
            serde_json::json!({"name": "pcap", "kind": "file", "size": 3, "sha256": "ab".repeat(32), "collected_by": "alice", "collected_at": "t"}),
        ];
        let tl = vec![
            serde_json::json!({"at": "t", "actor": "alice", "kind": "comment", "data": {"body": "vu <script>"}}),
        ];
        let out = report(&ReportData {
            incident: &inc,
            alerts: &alerts,
            timeline: &tl,
            tasks: &tasks,
            evidence: &ev,
            actions: &[],
            generated_by: "alice",
            generated_at: Utc::now(),
        });
        assert!(out.starts_with("# Rapport d'incident — Bruteforce \\[SSH\\]"));
        assert!(out.contains("- [x] Changer le mot de passe (faite par alice)"));
        assert!(out.contains(&"ab".repeat(32)));
        assert!(out.contains("## Résolution"));
        assert!(!out.contains("<script>"));
    }
}
