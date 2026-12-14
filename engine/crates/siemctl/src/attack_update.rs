//! Génère le catalogue ATT&CK compact (rules/attack/enterprise-attack.json)
//! à partir du bundle STIX officiel de MITRE (~50 Mo).
//!
//! Le moteur n'a besoin que de : technique -> nom, tactiques, URL ; tactique
//! (nom court) -> identifiant TAxxxx, nom, URL. Clés triées (BTreeMap) : une
//! mise à jour d'ATT&CK produit un diff git lisible.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

pub const STIX_BASE: &str =
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack";

pub async fn run(version: &str, output: &Path) -> Result<()> {
    let url = format!("{STIX_BASE}/enterprise-attack-{version}.json");
    println!("téléchargement de {url}");
    let bundle: Value = reqwest::get(&url)
        .await
        .with_context(|| format!("téléchargement de {url}"))?
        .error_for_status()?
        .json()
        .await
        .context("bundle STIX illisible")?;
    let catalog = compact(&bundle, version, &url)?;
    let n_tech = catalog["techniques"].as_object().map_or(0, |o| o.len());
    let n_tac = catalog["tactics"].as_object().map_or(0, |o| o.len());
    if let Some(dir) = output.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(output, serde_json::to_string_pretty(&catalog)? + "\n")?;
    println!(
        "{n_tac} tactiques, {n_tech} techniques et sous-techniques -> {}",
        output.display()
    );
    Ok(())
}

/// Identifiant ATT&CK (T1003.001, TA0006) et URL d'un objet STIX.
fn mitre_ref(obj: &Value) -> Option<(String, String)> {
    obj["external_references"].as_array()?.iter().find_map(|r| {
        (r["source_name"] == "mitre-attack").then(|| {
            (
                r["external_id"].as_str().unwrap_or_default().to_owned(),
                r["url"].as_str().unwrap_or_default().to_owned(),
            )
        })
    })
}

fn is_current(obj: &Value) -> bool {
    obj["revoked"] != true && obj["x_mitre_deprecated"] != true
}

pub fn compact(bundle: &Value, version: &str, source: &str) -> Result<Value> {
    let Some(objects) = bundle["objects"].as_array() else {
        bail!("pas de tableau `objects` : est-ce bien un bundle STIX ?");
    };
    let mut tactics = BTreeMap::new();
    let mut techniques = BTreeMap::new();
    // Identifiant STIX -> identifiant ATT&CK, y compris techniques révoquées
    let stix_to_attack: BTreeMap<&str, String> = objects
        .iter()
        .filter(|o| o["type"] == "attack-pattern")
        .filter_map(|o| Some((o["id"].as_str()?, mitre_ref(o)?.0)))
        .collect();
    // Techniques révoquées -> leur remplaçante (relations STIX "revoked-by")
    let mut revoked = BTreeMap::new();
    for rel in objects
        .iter()
        .filter(|o| o["type"] == "relationship" && o["relationship_type"] == "revoked-by")
    {
        let (Some(old), Some(new)) = (
            rel["source_ref"]
                .as_str()
                .and_then(|s| stix_to_attack.get(s)),
            rel["target_ref"]
                .as_str()
                .and_then(|s| stix_to_attack.get(s)),
        ) else {
            continue;
        };
        if old != new {
            revoked.insert(old.clone(), new.clone());
        }
    }
    for obj in objects.iter().filter(|o| is_current(o)) {
        match obj["type"].as_str() {
            Some("x-mitre-tactic") => {
                let (Some(short), Some((id, url))) =
                    (obj["x_mitre_shortname"].as_str(), mitre_ref(obj))
                else {
                    continue;
                };
                tactics.insert(
                    short.to_owned(),
                    json!({"id": id, "name": obj["name"], "reference": url}),
                );
            }
            Some("attack-pattern") => {
                let Some((id, url)) = mitre_ref(obj) else {
                    continue;
                };
                if !id.starts_with('T') {
                    continue;
                }
                let phases: Vec<&str> = obj["kill_chain_phases"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|p| p["kill_chain_name"] == "mitre-attack")
                            .filter_map(|p| p["phase_name"].as_str())
                            .collect()
                    })
                    .unwrap_or_default();
                techniques.insert(
                    id,
                    json!({"name": obj["name"], "tactics": phases, "reference": url}),
                );
            }
            _ => {}
        }
    }
    if techniques.is_empty() || tactics.is_empty() {
        bail!("aucune technique ou tactique trouvée");
    }
    Ok(json!({
        "attribution": "MITRE ATT&CK®, The MITRE Corporation. Reproduit selon les conditions d'utilisation : https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "version": version,
        "source": source,
        "tactics": tactics,
        "techniques": techniques,
        "revoked": revoked,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_tactics_and_techniques_skipping_revoked() {
        let bundle = json!({"objects": [
            {"type": "x-mitre-tactic", "name": "Credential Access", "x_mitre_shortname": "credential-access",
             "external_references": [{"source_name": "mitre-attack", "external_id": "TA0006", "url": "https://attack.mitre.org/tactics/TA0006"}]},
            {"type": "attack-pattern", "name": "LSASS Memory",
             "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1003.001", "url": "https://attack.mitre.org/techniques/T1003/001"}]},
            {"type": "attack-pattern", "name": "Ancienne", "revoked": true,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
            {"type": "attack-pattern", "id": "attack-pattern--new", "name": "Disable or Modify Cloud Log",
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1685.002"}]},
            {"type": "attack-pattern", "id": "attack-pattern--old", "name": "ancienne", "revoked": true,
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1562.008"}]},
            {"type": "relationship", "relationship_type": "revoked-by",
             "source_ref": "attack-pattern--old", "target_ref": "attack-pattern--new"},
            {"type": "malware", "name": "ignoré"}
        ]});
        let c = compact(&bundle, "20.1", "test").unwrap();
        assert_eq!(c["tactics"]["credential-access"]["id"], "TA0006");
        assert_eq!(c["techniques"]["T1003.001"]["name"], "LSASS Memory");
        assert_eq!(
            c["techniques"]["T1003.001"]["tactics"][0],
            "credential-access"
        );
        assert!(
            c["techniques"].get("T9999").is_none(),
            "technique révoquée exclue"
        );
        assert_eq!(
            c["revoked"]["T1562.008"], "T1685.002",
            "correspondance ancienne -> nouvelle"
        );
    }
}
