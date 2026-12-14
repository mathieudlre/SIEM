//! Tests de détection : pour chaque règle de rules/sigma/, les événements de
//! tests/detection/<nom_de_la_règle>/ doivent :
//!   - match_*.json   : déclencher la règle ;
//!   - nomatch_*.json : ne PAS la déclencher.
//!
//! Chaque règle DOIT avoir au moins un cas de chaque sorte : ajouter une règle
//! sans ses tests fait échouer `cargo test`.

use serde::Deserialize;
use serde_json::Value;
use siem_sigma::{Detector, DetectorConfig};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn detector() -> Detector {
    let root = repo_root();
    Detector::load(&DetectorConfig {
        rules_dir: root.join("rules/sigma"),
        pipeline_file: root.join("rules/mappings/ecs.yml"),
        logsources_file: root.join("rules/mappings/logsources.yml"),
    })
    .expect("chargement des règles")
}

fn rule_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rule_files(&p, out);
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")) {
            out.push(p);
        }
    }
}

#[derive(Deserialize)]
struct RuleHeader {
    id: String,
    /// Présent sur une règle de corrélation : testée par les scénarios de
    /// siem-correlate (tests/correlation/), pas événement par événement.
    correlation: Option<serde_json::Value>,
}

#[test]
fn every_rule_matches_its_positive_cases_and_only_those() {
    let root = repo_root();
    let det = detector();
    let mut files = vec![];
    rule_files(&root.join("rules/sigma"), &mut files);
    assert!(!files.is_empty());

    let mut failures = vec![];
    let mut checked = 0;
    for rule_path in files {
        let stem = rule_path.file_stem().unwrap().to_string_lossy().to_string();
        let header: RuleHeader =
            serde_saphyr::from_str(&std::fs::read_to_string(&rule_path).unwrap())
                .expect("id de règle");
        if header.correlation.is_some() {
            continue;
        }
        let dir = root.join("tests/detection").join(&stem);
        assert!(
            dir.is_dir(),
            "la règle {stem} n'a pas de dossier de tests ({})",
            dir.display()
        );

        let (mut positives, mut negatives) = (0, 0);
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let expected = if name.starts_with("match_") {
                positives += 1;
                true
            } else if name.starts_with("nomatch_") {
                negatives += 1;
                false
            } else {
                continue;
            };
            let event: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{stem}/{name} : JSON invalide : {e}"));
            let fired = det.detect(&event).iter().any(|m| m.rule_id == header.id);
            checked += 1;
            if fired != expected {
                failures.push(format!(
                    "{stem}/{name} : attendu={expected}, obtenu={fired}"
                ));
            }
        }
        assert!(positives > 0, "{stem} : aucun cas match_*.json");
        assert!(negatives > 0, "{stem} : aucun cas nomatch_*.json");
    }
    assert!(
        failures.is_empty(),
        "échecs de détection :\n{}",
        failures.join("\n")
    );
    eprintln!("{checked} cas de détection vérifiés");
}

#[test]
fn rule_metadata_is_exposed() {
    let det = detector();
    assert!(det.rule_count() >= 3);
    let event: Value = serde_json::from_str(
        &std::fs::read_to_string(
            repo_root().join("tests/detection/lnx_download_pipe_shell/match_curl_pipe_sh.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let matches = det.detect(&event);
    let m = matches
        .iter()
        .find(|m| m.rule_id == "5c9385ea-b88d-4260-afdd-2afdec343b00")
        .expect("règle curl|sh déclenchée");
    assert_eq!(m.level, siem_core::Level::High);
    assert!(m.tags.iter().any(|t| t == "attack.t1059.004"));
    assert_eq!(
        m.matched_selections.len(),
        2,
        "all of selection_* : les deux sélections"
    );
}
