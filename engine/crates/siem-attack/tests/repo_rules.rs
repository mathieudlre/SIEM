//! Garde-fou qualité : les règles DU DÉPÔT n'utilisent que des tags ATT&CK
//! actuels (le moteur tolère les anciens tags des règles communautaires, mais
//! nos propres règles doivent être à jour), et le modèle de risque se charge.

use siem_attack::{AttackCatalog, RiskModel};
use siem_attack_test_support::*;

mod siem_attack_test_support {
    use std::path::{Path, PathBuf};

    pub fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .unwrap()
    }

    pub fn rule_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rule_files(&p, out);
            } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")) {
                out.push(p);
            }
        }
    }
}

#[test]
fn repository_rules_use_current_attack_tags() {
    let root = repo_root();
    let catalog =
        AttackCatalog::from_file(&root.join("rules/attack/enterprise-attack.json")).unwrap();
    assert!(catalog.technique_count() > 500);
    let mut files = vec![];
    rule_files(&root.join("rules/sigma"), &mut files);
    let mut problems = vec![];
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        // tous les documents YAML du fichier (règles et corrélations)
        for doc in text.split("\n---") {
            let Ok(v) = serde_saphyr::from_str::<serde_json::Value>(doc) else {
                continue;
            };
            let tags: Vec<String> = v["tags"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let mut threat = siem_core::Threat::from_tags(&tags);
            for w in catalog.enrich(&mut threat) {
                problems.push(format!(
                    "{} : {w}",
                    f.file_name().unwrap().to_string_lossy()
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "tags ATT&CK à mettre à jour :\n{}",
        problems.join("\n")
    );
}

#[test]
fn risk_model_of_the_repository_loads() {
    RiskModel::from_file(&repo_root().join("rules/attack/risk.yml")).unwrap();
}
