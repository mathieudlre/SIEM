//! `siemctl coverage` : couverture MITRE ATT&CK des règles (lot 9).
//!
//! Lit les règles de `rules/sigma/` (détections et corrélations) et de
//! `rules/statistical/` (lot 10), leurs tags
//! `attack.tXXXX` et `attack.<tactique>` et leur `status`, puis les rapproche du
//! catalogue ATT&CK du dépôt (révocations suivies). Sorties : synthèse lisible,
//! JSON, tableau Markdown (docs/COVERAGE.md) et couche ATT&CK Navigator.
//!
//! Une technique « couverte » a au moins une règle active (ni deprecated ni
//! unsupported). Couvrir une technique ne veut pas dire la détecter dans toutes
//! ses variantes : c'est un inventaire, pas une mesure de qualité (voir
//! `siemctl bench evaluate`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use siem_attack::{AttackCatalog, Resolution};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct RuleFile {
    title: String,
    id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    /// présent pour une règle de corrélation
    #[serde(default)]
    correlation: Option<Value>,
    /// présent pour une règle statistique (lot 10)
    #[serde(default, rename = "type")]
    stat_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub status: String,
    pub level: String,
    pub kind: &'static str,
    pub techniques: Vec<String>,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TechniqueCoverage {
    pub id: String,
    pub name: String,
    pub tactics: Vec<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TacticCoverage {
    pub short: String,
    pub id: String,
    pub name: String,
    pub covered: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub attack_version: String,
    pub rules: Vec<RuleInfo>,
    pub by_status: BTreeMap<String, usize>,
    pub techniques: Vec<TechniqueCoverage>,
    pub tactics: Vec<TacticCoverage>,
    pub total_techniques: usize,
    /// Règles actives sans aucune technique ATT&CK
    pub untagged: Vec<String>,
    /// Tags qui ne correspondent à aucune technique du catalogue
    pub unknown_tags: Vec<String>,
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("lecture de {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            collect(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
    Ok(())
}

fn retired(status: &str) -> bool {
    matches!(status, "deprecated" | "unsupported")
}

/// `dirs` : dossiers de règles (rules/sigma, rules/statistical) ; un dossier absent est ignoré
pub fn analyze(dirs: &[&Path], catalog: &AttackCatalog) -> Result<Report> {
    let mut files = vec![];
    for d in dirs {
        if d.exists() {
            let mut f = vec![];
            collect(d, &mut f)?;
            files.extend(
                f.into_iter()
                    .map(|p| (d.parent().unwrap_or(d).to_path_buf(), p)),
            );
        }
    }
    files.sort();
    let mut rules = vec![];
    let mut unknown = BTreeSet::new();
    for (root, path) in &files {
        let text = std::fs::read_to_string(path)?;
        let r: RuleFile = serde_saphyr::from_str(&text)
            .with_context(|| format!("règle illisible : {}", path.display()))?;
        let mut techniques = BTreeSet::new();
        for t in &r.tags {
            let Some(tid) = t.strip_prefix("attack.t") else {
                continue;
            };
            match catalog.resolve_technique(&format!("T{tid}")) {
                Resolution::Current(id) | Resolution::Revoked { current: id, .. } => {
                    techniques.insert(id);
                }
                Resolution::Unknown(id) => {
                    unknown.insert(format!("{id} ({})", r.title));
                }
            }
        }
        rules.push(RuleInfo {
            id: r.id,
            title: r.title,
            status: r.status.unwrap_or_else(|| "experimental".into()),
            level: r.level.unwrap_or_else(|| "medium".into()),
            kind: if r.correlation.is_some() {
                "correlation"
            } else if r.stat_type.is_some() {
                "statistical"
            } else {
                "detection"
            },
            techniques: techniques.into_iter().collect(),
            path: path
                .strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string()
                .replace('\\', "/"),
        });
    }
    let mut by_status = BTreeMap::new();
    for r in &rules {
        *by_status.entry(r.status.clone()).or_insert(0) += 1;
    }
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in rules.iter().filter(|r| !retired(&r.status)) {
        for t in &r.techniques {
            map.entry(t.clone()).or_default().push(r.title.clone());
        }
    }
    let techniques: Vec<TechniqueCoverage> = map
        .into_iter()
        .map(|(id, rules)| {
            let (name, tactics, _) = catalog.technique(&id).unwrap_or_default();
            TechniqueCoverage {
                id,
                name,
                tactics,
                rules,
            }
        })
        .collect();
    let tactics = catalog
        .tactics()
        .into_iter()
        .map(|(short, id, name)| TacticCoverage {
            covered: techniques
                .iter()
                .filter(|t| t.tactics.contains(&short))
                .count(),
            total: catalog.techniques_in(&short),
            short,
            id,
            name,
        })
        .collect();
    let untagged = rules
        .iter()
        .filter(|r| !retired(&r.status) && r.techniques.is_empty())
        .map(|r| r.title.clone())
        .collect();
    Ok(Report {
        attack_version: catalog.version.clone(),
        total_techniques: catalog.technique_count(),
        rules,
        by_status,
        techniques,
        tactics,
        untagged,
        unknown_tags: unknown.into_iter().collect(),
    })
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "ATT&CK Enterprise {} : {} technique(s) couverte(s) sur {} ({:.1} %), {} règle(s) ({})\n\n",
            self.attack_version,
            self.techniques.len(),
            self.total_techniques,
            100.0 * self.techniques.len() as f64 / self.total_techniques.max(1) as f64,
            self.rules.len(),
            self.by_status
                .iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for t in &self.tactics {
            if t.covered > 0 {
                s.push_str(&format!(
                    "  {:<22} {:>3} / {:<3}\n",
                    t.name, t.covered, t.total
                ));
            }
        }
        s.push('\n');
        for t in &self.techniques {
            s.push_str(&format!(
                "  {:<10} {:<45} {}\n",
                t.id,
                t.name,
                t.rules.join(" ; ")
            ));
        }
        if !self.untagged.is_empty() {
            s.push_str(&format!(
                "\nRègles sans technique : {}\n",
                self.untagged.join(" ; ")
            ));
        }
        if !self.unknown_tags.is_empty() {
            s.push_str(&format!(
                "Tags inconnus du catalogue : {}\n",
                self.unknown_tags.join(" ; ")
            ));
        }
        s
    }

    /// Tableau Markdown (docs/COVERAGE.md), régénéré par `siemctl coverage --markdown`
    pub fn markdown(&self) -> String {
        let mut m = String::from("# Couverture MITRE ATT&CK\n\n");
        m.push_str("> Fichier **généré** par `siemctl coverage --markdown ../docs/COVERAGE.md` (dossier `engine`). Ne pas modifier à la main.\n\n");
        m.push_str(&format!(
            "ATT&CK Enterprise **{}** : **{} techniques couvertes** sur {} ({:.1} %), par **{} règles** ({}). Une technique est couverte si au moins une règle active (ni `deprecated` ni `unsupported`) porte son tag. C'est un **inventaire**, pas une mesure de qualité : voir [BENCHMARKS.md](BENCHMARKS.md).\n\n",
            self.attack_version,
            self.techniques.len(),
            self.total_techniques,
            100.0 * self.techniques.len() as f64 / self.total_techniques.max(1) as f64,
            self.rules.len(),
            self.by_status
                .iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        m.push_str("Couche [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) : [coverage/attack-navigator-layer.json](coverage/attack-navigator-layer.json) (« Open Existing Layer » → « Upload from local »).\n\n");
        m.push_str("## Par tactique\n\n| Tactique | Techniques couvertes |\n|---|---|\n");
        for t in &self.tactics {
            m.push_str(&format!(
                "| {} ({}) | {} / {} |\n",
                t.name, t.id, t.covered, t.total
            ));
        }
        m.push_str(
            "\n## Par technique\n\n| Technique | Nom | Tactiques | Règles |\n|---|---|---|---|\n",
        );
        for t in &self.techniques {
            m.push_str(&format!(
                "| [{}](https://attack.mitre.org/techniques/{}/) | {} | {} | {} |\n",
                t.id,
                t.id.replace('.', "/"),
                t.name,
                t.tactics.join(", "),
                t.rules.join(" ; ")
            ));
        }
        m.push_str("\n## Règles\n\n| Règle | Type | Niveau | Statut | Techniques | Fichier |\n|---|---|---|---|---|---|\n");
        for r in &self.rules {
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                r.title,
                r.kind,
                r.level,
                r.status,
                if r.techniques.is_empty() {
                    "—".into()
                } else {
                    r.techniques.join(", ")
                },
                r.path
            ));
        }
        if !self.untagged.is_empty() {
            m.push_str(&format!(
                "\nRègles actives sans technique ATT&CK : {}.\n",
                self.untagged.join(" ; ")
            ));
        }
        m
    }

    /// Couche ATT&CK Navigator (format 4.5) : score = nombre de règles actives
    pub fn navigator(&self) -> Value {
        let major = self
            .attack_version
            .split('.')
            .next()
            .unwrap_or("20")
            .to_owned();
        json!({
            "name": "SIEM lab — couverture des règles",
            "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "Généré par siemctl coverage : score = nombre de règles actives portant la technique.",
            "sorting": 3,
            "hideDisabled": false,
            "techniques": self.techniques.iter().map(|t| json!({
                "techniqueID": t.id,
                "score": t.rules.len(),
                "comment": t.rules.join(" ; "),
                "enabled": true,
            })).collect::<Vec<_>>(),
            "gradient": {"colors": ["#c6dbef", "#08519c"], "minValue": 0, "maxValue": self.techniques.iter().map(|t| t.rules.len()).max().unwrap_or(1)},
            "legendItems": [],
            "showTacticRowBackground": true,
            "selectSubtechniquesWithParent": false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    #[test]
    fn repository_rules_are_all_mapped_to_known_techniques() {
        let catalog =
            AttackCatalog::from_file(&repo().join("rules/attack/enterprise-attack.json")).unwrap();
        let (sigma, stats) = (repo().join("rules/sigma"), repo().join("rules/statistical"));
        let r = analyze(&[&sigma, &stats], &catalog).unwrap();
        assert!(r.rules.len() >= 17);
        assert!(r.rules.iter().any(|x| x.kind == "statistical"));
        assert!(r.techniques.len() >= 10, "{}", r.summary());
        assert!(
            r.unknown_tags.is_empty(),
            "tags inconnus : {:?}",
            r.unknown_tags
        );
        // T1110 (bruteforce) est couverte par plusieurs règles
        let t1110 = r.techniques.iter().find(|t| t.id == "T1110").unwrap();
        assert!(t1110.rules.len() >= 2);
        assert!(
            r.markdown()
                .contains("| [T1110](https://attack.mitre.org/techniques/T1110/)")
        );
        assert_eq!(r.navigator()["domain"], "enterprise-attack");
    }

    #[test]
    fn retired_rules_do_not_count() {
        let catalog =
            AttackCatalog::from_file(&repo().join("rules/attack/enterprise-attack.json")).unwrap();
        let dir = std::env::temp_dir().join(format!("siemctl-coverage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.yml"),
            "title: A\nid: a\nstatus: stable\ntags: [attack.t1110]\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b.yml"),
            "title: B\nid: b\nstatus: deprecated\ntags: [attack.t1059]\n",
        )
        .unwrap();
        let r = analyze(&[&dir], &catalog).unwrap();
        assert_eq!(r.techniques.len(), 1);
        assert_eq!(r.by_status["deprecated"], 1);
    }
}
