//! Scénarios statistiques (lot 10) : tests/statistical/<scénario>/
//!   events.json : événements ECS (NDJSON) rejoués dans l'ordre ;
//!   expect.yml  : nombre d'alertes attendu par règle statistique (id), ou par
//!                 corrélation (nom ou id) pour vérifier qu'elle ne voit rien.
//! Les événements passent par le VRAI détecteur Sigma, puis par les détections
//! statistiques et le corrélateur, comme dans le moteur. Chaque règle de
//! rules/statistical doit avoir au moins un scénario positif et un négatif.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use siem_correlate::stats::{StatEngine, load_statistical};
use siem_correlate::{Correlator, load_correlations};
use siem_sigma::{Detector, DetectorConfig};
use std::collections::{BTreeMap, BTreeSet};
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
fn statistical_scenarios_produce_expected_alerts() {
    let root = repo_root();
    let detector = Detector::load(&DetectorConfig {
        rules_dir: root.join("rules/sigma"),
        pipeline_file: root.join("rules/mappings/ecs.yml"),
        logsources_file: root.join("rules/mappings/logsources.yml"),
    })
    .expect("détecteur");
    let stat_defs = load_statistical(&root.join("rules/statistical")).expect("règles statistiques");
    assert!(stat_defs.len() >= 3);
    let known: std::collections::HashSet<String> =
        detector.rules().map(|(id, _)| id.to_owned()).collect();
    for d in &stat_defs {
        assert!(
            known.contains(&d.input),
            "{} : règle d'entrée inconnue {}",
            d.id,
            d.input
        );
    }
    let corr_defs = load_correlations(&root.join("rules/sigma")).expect("corrélations");
    let alias: BTreeMap<String, String> = corr_defs
        .iter()
        .flat_map(|d| {
            let mut v = vec![(d.id.clone(), d.id.clone())];
            if let Some(n) = &d.name {
                v.push((n.clone(), d.id.clone()));
            }
            v
        })
        .collect();

    let mut positive: BTreeSet<String> = BTreeSet::new();
    let mut negative: BTreeSet<String> = BTreeSet::new();
    let mut failures = vec![];
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("tests/statistical"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in &dirs {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let expect: Expect =
            serde_saphyr::from_str(&std::fs::read_to_string(dir.join("expect.yml")).unwrap())
                .unwrap_or_else(|e| panic!("{name}/expect.yml : {e}"));
        let mut stats = StatEngine::new(stat_defs.clone(), 10_000);
        let mut corr = Correlator::new(corr_defs.clone(), 10_000);
        let mut got: BTreeMap<String, usize> = BTreeMap::new();
        for line in std::fs::read_to_string(dir.join("events.json"))
            .unwrap()
            .lines()
        {
            if line.trim().is_empty() {
                continue;
            }
            let ev: Value = serde_json::from_str(line).unwrap();
            let ts: DateTime<Utc> = ev["@timestamp"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc))
                .expect("@timestamp");
            let ids: Vec<String> = detector
                .detect(&ev)
                .iter()
                .map(|m| m.rule_id.clone())
                .collect();
            for m in stats.process(ts, &ev, &ids) {
                *got.entry(m.rule_id).or_default() += 1;
            }
            for m in corr.process(ts, &ev, &ids) {
                *got.entry(m.rule_id).or_default() += 1;
            }
        }
        for (k, n) in &expect.expect {
            let id = alias.get(k).cloned().unwrap_or_else(|| k.clone());
            let g = got.get(&id).copied().unwrap_or(0);
            if g != *n {
                failures.push(format!("{name} : {k} attendu {n}, obtenu {g}"));
            }
            if stat_defs.iter().any(|d| d.id == id) {
                if *n > 0 {
                    positive.insert(id);
                } else {
                    negative.insert(id);
                }
            }
        }
    }
    for d in &stat_defs {
        if !positive.contains(&d.id) || !negative.contains(&d.id) {
            failures.push(format!(
                "{} ({}) : il faut un scénario positif ET un négatif",
                d.title, d.id
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
