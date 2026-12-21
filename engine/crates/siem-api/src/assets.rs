//! Inventaire des actifs et criticité (lot 13b).
//!
//! Fichier YAML versionné (`config/assets/assets.yml`, Detection-as-Code) :
//! chaque actif a un nom, une criticité (`low` à `critical`), un responsable et
//! les noms d'hôte qui le désignent (`*` accepté comme joker). La criticité
//! pondère la PRIORITÉ d'une alerte (× 0,8 à × 1,5) ; elle ne change ni son
//! niveau ni son statut. Un hôte absent de l'inventaire garde × 1,0 et est
//! signalé « non inventorié » : un inventaire incomplet se voit.

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use siem_auth::users::Role;
use std::collections::HashSet;

use crate::web::{AppState, db_error, require};

/// Actifs au plus dans l'inventaire
const MAX_ASSETS: usize = 1000;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Criticality {
    Low,
    Medium,
    High,
    Critical,
}

impl Criticality {
    /// Pondération de la priorité
    pub fn factor(self) -> f64 {
        match self {
            Criticality::Low => 0.8,
            Criticality::Medium => 1.0,
            Criticality::High => 1.25,
            Criticality::Critical => 1.5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Criticality::Low => "faible",
            Criticality::Medium => "moyenne",
            Criticality::High => "élevée",
            Criticality::Critical => "critique",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub criticality: Criticality,
    #[serde(default)]
    pub owner: String,
    /// Noms d'hôte (insensibles à la casse) ; `*` remplace toute suite de caractères
    pub hosts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetFile {
    version: u32,
    assets: Vec<Asset>,
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub assets: Vec<Asset>,
}

/// Correspondance insensible à la casse avec `*` pour joker
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.to_lowercase(), text.to_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == t;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !t.starts_with(first) || t.len() < first.len() + last.len() || !t.ends_with(last) {
        return false;
    }
    let mut rest = &t[first.len()..t.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

impl Inventory {
    pub fn parse(yaml: &str) -> Result<Self> {
        let f: AssetFile = serde_saphyr::from_str(yaml).context("inventaire des actifs")?;
        if f.version != 1 {
            bail!("version d'inventaire non gérée : {}", f.version);
        }
        if f.assets.len() > MAX_ASSETS {
            bail!("{MAX_ASSETS} actifs au plus");
        }
        let mut names = HashSet::new();
        for a in &f.assets {
            if a.name.trim().is_empty() || !names.insert(a.name.to_lowercase()) {
                bail!("nom d'actif vide ou en double : « {} »", a.name);
            }
            if a.hosts.is_empty()
                || a.hosts
                    .iter()
                    .any(|h| h.trim().is_empty() || h.len() > 253 || h == "*")
            {
                bail!(
                    "actif « {} » : noms d'hôte absents, vides, trop longs ou « * » seul",
                    a.name
                );
            }
        }
        Ok(Inventory { assets: f.assets })
    }

    /// Inventaire lu au démarrage ; sans fichier, inventaire vide (tout est « non inventorié »)
    pub fn load(path: &str) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Inventory::parse(&text).with_context(|| path.to_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Inventory::default()),
            Err(e) => Err(e).with_context(|| path.to_owned()),
        }
    }

    /// Position de l'actif d'un hôte : un nom exact l'emporte sur un joker, puis l'ordre du fichier
    pub fn position(&self, host: &str) -> Option<usize> {
        let exact = self.assets.iter().position(|a| {
            a.hosts
                .iter()
                .any(|h| !h.contains('*') && h.eq_ignore_ascii_case(host))
        });
        exact.or_else(|| {
            self.assets
                .iter()
                .position(|a| a.hosts.iter().any(|h| h.contains('*') && glob(h, host)))
        })
    }

    pub fn lookup(&self, host: &str) -> Option<&Asset> {
        self.position(host).map(|i| &self.assets[i])
    }
}

/// `GET /api/assets` : inventaire et alertes ouvertes par actif
pub async fn list(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/assets").await {
        return r;
    }
    let open = match crate::priority::ranked(&st.db, &st.assets, 500).await {
        Ok(v) => v,
        Err(e) => return db_error(crate::db::Error::Db(e.into())),
    };
    let mut uninventoried = 0usize;
    let mut counts = vec![0usize; st.assets.assets.len()];
    for (s, ..) in &open {
        match s.host_name.as_deref().and_then(|h| st.assets.position(h)) {
            Some(i) => counts[i] += 1,
            None => uninventoried += 1,
        }
    }
    let assets: Vec<_> = st
        .assets
        .assets
        .iter()
        .zip(counts)
        .map(|(a, n)| json!({"asset": a, "factor": a.criticality.factor(), "open_alerts": n}))
        .collect();
    Json(json!({"assets": assets, "open_alerts_uninventoried": uninventoried})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
version: 1
assets:
  - name: DC01
    criticality: critical
    owner: équipe AD
    hosts: [DC01.lab.local, "*-DC"]
  - name: Postes de travail
    criticality: low
    hosts: ["WKS-*", "WORKSTATION*"]
  - name: victim-linux
    criticality: high
    hosts: [victim-linux]
"#;

    #[test]
    fn glob_matches_with_wildcards_and_case() {
        assert!(glob("WKS-*", "wks-lab01.lab.local"));
        assert!(glob("*-DC", "BENCH-20261220-r50-DC"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXcYYb"));
        assert!(!glob("*-DC", "DC"));
        assert!(glob("victim-linux", "VICTIM-LINUX"));
        assert!(!glob("victim", "victim-linux"));
    }

    #[test]
    fn lookup_prefers_exact_names() {
        let inv = Inventory::parse(YAML).unwrap();
        assert_eq!(inv.lookup("dc01.lab.local").unwrap().name, "DC01");
        assert_eq!(
            inv.lookup("BENCH-r50-DC").unwrap().criticality,
            Criticality::Critical
        );
        assert_eq!(
            inv.lookup("WKS-LAB01.lab.local").unwrap().name,
            "Postes de travail"
        );
        assert!(inv.lookup("inconnu").is_none());
    }

    #[test]
    fn committed_lab_inventory_is_valid() {
        let inv = Inventory::parse(include_str!("../../../../config/assets/assets.yml")).unwrap();
        assert_eq!(
            inv.lookup("DC01.lab.local").unwrap().criticality,
            Criticality::Critical
        );
        assert_eq!(
            inv.lookup("WKS-LAB01.lab.local").unwrap().criticality,
            Criticality::Low
        );
        assert_eq!(
            inv.lookup("victim-linux").unwrap().criticality,
            Criticality::Critical
        );
    }

    #[test]
    fn inventory_agrees_with_the_engine_critical_assets() {
        // rules/attack/risk.yml : bonus de risque des actifs critiques (moteur, lot 8)
        let risk: serde_json::Value =
            serde_saphyr::from_str(include_str!("../../../../rules/attack/risk.yml")).unwrap();
        let inv = Inventory::parse(include_str!("../../../../config/assets/assets.yml")).unwrap();
        for h in risk["critical_assets"]["hosts"].as_array().unwrap() {
            let h = h.as_str().unwrap();
            let a = inv
                .lookup(h)
                .unwrap_or_else(|| panic!("{h} absent de l'inventaire"));
            assert_eq!(
                a.criticality,
                Criticality::Critical,
                "{h} : critique pour le moteur"
            );
        }
    }

    #[test]
    fn invalid_inventories_are_refused() {
        for bad in [
            "version: 2\nassets: []",
            "version: 1\nassets:\n  - {name: a, criticality: high, hosts: []}",
            "version: 1\nassets:\n  - {name: a, criticality: high, hosts: ['*']}",
            "version: 1\nassets:\n  - {name: a, criticality: extreme, hosts: [h]}",
            "version: 1\nassets:\n  - {name: a, criticality: low, hosts: [h]}\n  - {name: A, criticality: low, hosts: [g]}",
            "version: 1\nassets:\n  - {name: a, criticality: low, hosts: [h], ip: 1.2.3.4}",
        ] {
            assert!(Inventory::parse(bad).is_err(), "{bad}");
        }
        assert!(
            Inventory::load("/nexiste/pas.yml")
                .unwrap()
                .assets
                .is_empty()
        );
    }
}
