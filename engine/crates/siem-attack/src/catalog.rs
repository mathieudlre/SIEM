use crate::AttackError;
use serde::Deserialize;
use siem_core::Threat;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// Tactiques renommées entre versions d'ATT&CK (ancien nom court -> nouveau).
/// ATT&CK v20 : "Defense Evasion" (TA0005) devient "Stealth" ; les techniques
/// qui désactivent les défenses passent dans la nouvelle tactique
/// "Defense Impairment" (TA0112), via les révocations du catalogue.
const LEGACY_TACTICS: &[(&str, &str)] = &[("defense-evasion", "stealth")];

/// Profondeur maximale d'une chaîne de révocations (A révoquée par B, B par C...).
const MAX_REVOCATION_HOPS: usize = 5;

#[derive(Debug, Clone, Deserialize)]
pub struct AttackCatalog {
    pub version: String,
    tactics: BTreeMap<String, TacticEntry>,
    techniques: HashMap<String, TechniqueEntry>,
    #[serde(default)]
    revoked: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TacticEntry {
    id: String,
    name: String,
    reference: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TechniqueEntry {
    name: String,
    tactics: Vec<String>,
    reference: String,
}

/// Résultat de la résolution d'un tag ATT&CK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Current(String),
    /// Ancien identifiant -> identifiant actuel
    Revoked {
        old: String,
        current: String,
    },
    Unknown(String),
}

impl AttackCatalog {
    pub fn from_file(path: &Path) -> Result<Self, AttackError> {
        let text = std::fs::read_to_string(path).map_err(|source| AttackError::Io {
            path: path.to_owned(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|e| AttackError::Format {
            path: path.to_owned(),
            message: e.to_string(),
        })
    }

    /// Tactiques dans l'ordre de leur identifiant (TA0001...) : (nom court, id, nom)
    pub fn tactics(&self) -> Vec<(String, String, String)> {
        let mut v: Vec<_> = self
            .tactics
            .iter()
            .map(|(short, t)| (short.clone(), t.id.clone(), t.name.clone()))
            .collect();
        v.sort_by(|a, b| a.1.cmp(&b.1));
        v
    }

    /// Technique actuelle : (nom, tactiques, référence)
    pub fn technique(&self, id: &str) -> Option<(String, Vec<String>, String)> {
        self.techniques
            .get(&id.to_uppercase())
            .map(|t| (t.name.clone(), t.tactics.clone(), t.reference.clone()))
    }

    /// Nombre de techniques (sous-techniques comprises) rattachées à une tactique
    pub fn techniques_in(&self, tactic: &str) -> usize {
        self.techniques
            .values()
            .filter(|t| t.tactics.iter().any(|x| x == tactic))
            .count()
    }

    pub fn technique_count(&self) -> usize {
        self.techniques.len()
    }

    /// Identifiant de technique actuel (suit les révocations).
    pub fn resolve_technique(&self, id: &str) -> Resolution {
        let id = id.to_uppercase();
        if self.techniques.contains_key(&id) {
            return Resolution::Current(id);
        }
        let mut current = id.clone();
        for _ in 0..MAX_REVOCATION_HOPS {
            match self.revoked.get(&current) {
                Some(next) if self.techniques.contains_key(next) => {
                    return Resolution::Revoked {
                        old: id,
                        current: next.clone(),
                    };
                }
                Some(next) => current = next.clone(),
                None => break,
            }
        }
        Resolution::Unknown(id)
    }

    /// Nom court de tactique actuel ("defense-evasion" -> "stealth").
    pub fn resolve_tactic(&self, short: &str) -> Option<String> {
        let short = LEGACY_TACTICS
            .iter()
            .find(|(old, _)| *old == short)
            .map_or(short, |(_, new)| *new);
        self.tactics.contains_key(short).then(|| short.to_owned())
    }

    /// Complète threat.* avec les données officielles. Renvoie les avertissements
    /// (tags inconnus ou périmés) pour journalisation.
    pub fn enrich(&self, threat: &mut Threat) -> Vec<String> {
        let mut warnings = vec![];
        if threat.is_empty() {
            return warnings;
        }

        // 1. Techniques et sous-techniques : identifiants actuels
        let mut wanted: Vec<String> = threat.technique.subtechnique.id.clone();
        for t in &threat.technique.id {
            // un parent déjà couvert par une sous-technique n'est pas ajouté deux fois
            if !wanted
                .iter()
                .any(|s| s.split('.').next() == Some(t.as_str()))
            {
                wanted.push(t.clone());
            }
        }
        let mut techniques: Vec<String> = vec![];
        let mut subtechniques: Vec<String> = vec![];
        let mut unknown: Vec<String> = vec![];
        for raw in wanted {
            let id = match self.resolve_technique(&raw) {
                Resolution::Current(id) => id,
                Resolution::Revoked { old, current } => {
                    warnings.push(format!(
                        "technique {old} révoquée dans ATT&CK {} : remplacée par {current}",
                        self.version
                    ));
                    current
                }
                Resolution::Unknown(id) => {
                    warnings.push(format!(
                        "technique {id} inconnue dans ATT&CK {}",
                        self.version
                    ));
                    unknown.push(id);
                    continue;
                }
            };
            let parent = id.split('.').next().unwrap_or(&id).to_owned();
            if !techniques.contains(&parent) {
                techniques.push(parent);
            }
            if id.contains('.') && !subtechniques.contains(&id) {
                subtechniques.push(id);
            }
        }

        // 2. Tactiques : celles des tags, sinon celles des techniques
        let mut tactics: Vec<String> = vec![];
        for short in &threat.tactic.name {
            match self.resolve_tactic(short) {
                Some(s) => {
                    if s != *short {
                        warnings.push(format!(
                            "tactique {short} renommée {s} dans ATT&CK {}",
                            self.version
                        ));
                    }
                    if !tactics.contains(&s) {
                        tactics.push(s);
                    }
                }
                None => warnings.push(format!(
                    "tactique {short} inconnue dans ATT&CK {}",
                    self.version
                )),
            }
        }
        if tactics.is_empty() {
            for id in subtechniques.iter().chain(techniques.iter()) {
                for s in self
                    .techniques
                    .get(id)
                    .map(|t| t.tactics.clone())
                    .unwrap_or_default()
                {
                    if !tactics.contains(&s) {
                        tactics.push(s);
                    }
                }
            }
        }

        // 3. Réécriture des champs ECS
        threat.framework = Some("MITRE ATT&CK".into());
        threat.technique.id = techniques.clone();
        threat.technique.id.extend(unknown);
        threat.technique.name = techniques
            .iter()
            .filter_map(|id| self.techniques.get(id))
            .map(|t| t.name.clone())
            .collect();
        threat.technique.reference = techniques
            .iter()
            .filter_map(|id| self.techniques.get(id))
            .map(|t| t.reference.clone())
            .collect();
        threat.technique.subtechnique.id = subtechniques.clone();
        threat.technique.subtechnique.name = subtechniques
            .iter()
            .filter_map(|id| self.techniques.get(id))
            .map(|t| t.name.clone())
            .collect();
        threat.technique.subtechnique.reference = subtechniques
            .iter()
            .filter_map(|id| self.techniques.get(id))
            .map(|t| t.reference.clone())
            .collect();
        let entries: Vec<&TacticEntry> =
            tactics.iter().filter_map(|s| self.tactics.get(s)).collect();
        threat.tactic.id = entries.iter().map(|t| t.id.clone()).collect();
        threat.tactic.name = entries.iter().map(|t| t.name.clone()).collect();
        threat.tactic.reference = entries.iter().map(|t| t.reference.clone()).collect();
        warnings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> AttackCatalog {
        serde_json::from_value(serde_json::json!({
            "version": "20.1",
            "tactics": {
                "stealth": {"id": "TA0005", "name": "Stealth", "reference": "https://attack.mitre.org/tactics/TA0005"},
                "defense-impairment": {"id": "TA0112", "name": "Defense Impairment", "reference": "https://attack.mitre.org/tactics/TA0112"},
                "credential-access": {"id": "TA0006", "name": "Credential Access", "reference": "https://attack.mitre.org/tactics/TA0006"}
            },
            "techniques": {
                "T1003": {"name": "OS Credential Dumping", "tactics": ["credential-access"], "reference": "u1"},
                "T1003.001": {"name": "LSASS Memory", "tactics": ["credential-access"], "reference": "u2"},
                "T1685": {"name": "Disable or Modify Tools", "tactics": ["defense-impairment"], "reference": "u3"},
                "T1685.002": {"name": "Disable or Modify Cloud Log", "tactics": ["defense-impairment"], "reference": "u4"}
            },
            "revoked": {"T1562.008": "T1685.002"}
        }))
        .unwrap()
    }

    #[test]
    fn enriches_subtechnique_with_parent_and_tactic() {
        let mut t =
            Threat::from_tags(&["attack.credential-access".into(), "attack.t1003.001".into()]);
        let w = catalog().enrich(&mut t);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(t.technique.id, vec!["T1003"]);
        assert_eq!(t.technique.name, vec!["OS Credential Dumping"]);
        assert_eq!(t.technique.subtechnique.id, vec!["T1003.001"]);
        assert_eq!(t.technique.subtechnique.name, vec!["LSASS Memory"]);
        assert_eq!(t.tactic.id, vec!["TA0006"]);
        assert_eq!(t.tactic.name, vec!["Credential Access"]);
    }

    #[test]
    fn translates_legacy_tags_from_older_attack_versions() {
        // Tags d'une règle SigmaHQ écrite avant ATT&CK v20
        let mut t =
            Threat::from_tags(&["attack.defense-evasion".into(), "attack.t1562.008".into()]);
        let w = catalog().enrich(&mut t);
        assert_eq!(t.technique.subtechnique.id, vec!["T1685.002"]);
        assert_eq!(t.technique.id, vec!["T1685"]);
        assert_eq!(t.tactic.name, vec!["Stealth"]);
        assert_eq!(w.len(), 2, "{w:?}");
    }

    #[test]
    fn tactic_derived_from_technique_when_tags_have_none() {
        let mut t = Threat::from_tags(&["attack.t1685.002".into()]);
        catalog().enrich(&mut t);
        assert_eq!(t.tactic.name, vec!["Defense Impairment"]);
    }

    #[test]
    fn unknown_technique_is_kept_and_reported() {
        let mut t = Threat::from_tags(&["attack.t9999".into()]);
        let w = catalog().enrich(&mut t);
        assert_eq!(t.technique.id, vec!["T9999"]);
        assert!(t.technique.name.is_empty());
        assert_eq!(w.len(), 1);
    }
}
