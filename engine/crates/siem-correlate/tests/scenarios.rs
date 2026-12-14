//! Scénarios de corrélation : tests/correlation/<scénario>/
//!   events.json : événements ECS (NDJSON), rejoués dans l'ordre, horodatés ;
//!   expect.yml  : nombre d'alertes attendu par corrélation (nom ou id).
//! Les événements passent par le VRAI détecteur Sigma puis par le corrélateur,
//! exactement comme dans le moteur.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use siem_correlate::{Correlator, load_correlations};
use siem_sigma::{Detector, DetectorConfig};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

#[derive(Deserialize)]
struct Expect {
    expect: BTreeMap<String, usize>,
}

#[test]
fn correlation_scenarios_produce_expected_alerts() {
    let root = repo_root();
    let detector = Detector::load(&DetectorConfig {
        rules_dir: root.join("rules/sigma"),
        pipeline_file: root.join("rules/mappings/ecs.yml"),
        logsources_file: root.join("rules/mappings/logsources.yml"),
    })
    .expect("détecteur");
    let defs = load_correlations(&root.join("rules/sigma")).expect("corrélations");
    assert!(defs.len() >= 3);

    let mut failures = vec![];
    let mut scenarios = 0;
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("tests/correlation"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().filter(|d| d.is_dir()) {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let expect: Expect =
            serde_saphyr::from_str(&std::fs::read_to_string(dir.join("expect.yml")).unwrap())
                .unwrap_or_else(|e| panic!("{name}/expect.yml : {e}"));
        // Un corrélateur neuf par scénario : pas d'état partagé entre scénarios
        let mut correlator = Correlator::new(defs.clone(), 10_000);
        let mut fired: BTreeMap<String, usize> = BTreeMap::new();
        for line in std::fs::read_to_string(dir.join("events.json"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let event: Value = serde_json::from_str(line).unwrap();
            let ts: DateTime<Utc> = event["@timestamp"].as_str().unwrap().parse().unwrap();
            let matched: Vec<String> = detector
                .detect(&event)
                .into_iter()
                .map(|m| m.rule_id)
                .collect();
            for hit in correlator.process(ts, &event, &matched) {
                let def = correlator
                    .definitions()
                    .iter()
                    .find(|d| d.id == hit.rule_id)
                    .unwrap();
                *fired
                    .entry(def.name.clone().unwrap_or(def.id.clone()))
                    .or_default() += 1;
            }
        }
        for (rule, want) in &expect.expect {
            let got = fired.get(rule).copied().unwrap_or(0);
            if got != *want {
                failures.push(format!(
                    "{name} : {rule} attendu {want}, obtenu {got} (déclenchements : {fired:?})"
                ));
            }
        }
        scenarios += 1;
    }
    assert!(scenarios >= 5, "{scenarios} scénarios seulement");
    assert!(
        failures.is_empty(),
        "scénarios en échec :\n{}",
        failures.join("\n")
    );
    eprintln!("{scenarios} scénarios de corrélation vérifiés");
}

/// Chaque corrélation du dépôt doit avoir au moins un scénario où elle se
/// déclenche ET un où elle doit rester muette : ajouter une corrélation sans ses
/// deux scénarios fait échouer `cargo test`.
#[test]
fn every_correlation_has_positive_and_negative_scenarios() {
    let root = repo_root();
    let defs = load_correlations(&root.join("rules/sigma")).unwrap();
    let mut seen: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for e in std::fs::read_dir(root.join("tests/correlation")).unwrap() {
        let dir = e.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        let expect: Expect =
            serde_saphyr::from_str(&std::fs::read_to_string(dir.join("expect.yml")).unwrap())
                .unwrap();
        for (rule, n) in expect.expect {
            let entry = seen.entry(rule).or_default();
            if n > 0 { entry.0 += 1 } else { entry.1 += 1 }
        }
    }
    let mut missing = vec![];
    for d in &defs {
        let key = d.name.clone().unwrap_or(d.id.clone());
        let (pos, neg) = seen
            .get(&key)
            .or_else(|| seen.get(&d.id))
            .copied()
            .unwrap_or_default();
        if pos == 0 || neg == 0 {
            missing.push(format!(
                "{key} : {pos} scénario(s) positif(s), {neg} négatif(s)"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "couverture insuffisante :\n{}",
        missing.join("\n")
    );
}

#[test]
fn base_rules_are_silent_but_correlations_are_not() {
    let defs = load_correlations(&repo_root().join("rules/sigma")).unwrap();
    let c = Correlator::new(defs, 100);
    // auth_failure_any, auth_success_any, firewall_connection_denied
    for id in [
        "af77814d-d2b8-447a-a0e5-864ab4050b9f",
        "13045359-d60b-496b-878e-67b26dcf90b0",
        "5d968166-47d4-41d5-95fa-d512d50a3377",
    ] {
        assert!(c.is_silent(id), "{id} devrait être silencieuse");
    }
    // bruteforce_auth : référencée par une autre corrélation, mais émet quand même
    assert!(!c.is_silent("16a133d2-dbfa-4fbf-bed4-6822d1da1862"));
    // une règle autonome (échec SSH de la phase 2) n'est pas concernée
    assert!(!c.is_silent("619aa7d2-1ed9-4e1a-be2a-b921f0b260cc"));
}
