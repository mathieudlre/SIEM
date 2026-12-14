//! IOC locaux (rules/intel/local_iocs.yml) : adresses ou plages CIDR.
//! Toujours disponibles, sans réseau ni quota : flux maison, listes partagées
//! par un CERT, ou IOC d'un incident en cours.

use crate::{IntelError, Verdict};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct LocalIocs {
    entries: Vec<(IpNet, Verdict)>,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    indicators: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    /// Adresse ("203.0.113.77") ou plage ("198.51.100.0/24")
    value: String,
    #[serde(default = "default_confidence")]
    confidence: String,
    description: Option<String>,
    reference: Option<String>,
}

fn default_confidence() -> String {
    "High".into()
}

impl LocalIocs {
    pub fn from_file(path: &Path) -> Result<Self, IntelError> {
        let text = std::fs::read_to_string(path).map_err(|source| IntelError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_yaml(&text).map_err(|e| IntelError::Config(format!("{} : {e}", path.display())))
    }

    pub fn from_yaml(text: &str) -> Result<Self, String> {
        let f: File = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        let mut entries = vec![];
        for e in f.indicators {
            // Une adresse seule devient une plage /32 (ou /128)
            let net: IpNet = match e.value.parse::<IpNet>() {
                Ok(n) => n,
                Err(_) => e
                    .value
                    .parse::<IpAddr>()
                    .map(IpNet::from)
                    .map_err(|_| format!("IOC invalide : {}", e.value))?,
            };
            let confidence = match e.confidence.to_lowercase().as_str() {
                "high" => "High",
                "medium" => "Medium",
                "low" => "Low",
                other => {
                    return Err(format!(
                        "confiance invalide pour {} : {other} (high, medium, low)",
                        e.value
                    ));
                }
            };
            entries.push((
                net,
                Verdict {
                    provider: "local".into(),
                    confidence: confidence.into(),
                    description: e.description,
                    reference: e.reference,
                },
            ));
        }
        Ok(LocalIocs { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Premier IOC qui contient l'adresse (le plus spécifique d'abord si l'on
    /// ordonne le fichier du plus précis au plus large).
    pub fn lookup(&self, ip: IpAddr) -> Option<Verdict> {
        self.entries
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, v)| v.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_addresses_and_ranges() {
        let iocs = LocalIocs::from_yaml(
            r#"
indicators:
  - value: 203.0.113.77
    description: attaquant du lab
  - value: 198.51.100.0/24
    confidence: medium
"#,
        )
        .unwrap();
        assert_eq!(iocs.len(), 2);
        assert_eq!(
            iocs.lookup("203.0.113.77".parse().unwrap())
                .unwrap()
                .confidence,
            "High"
        );
        assert_eq!(
            iocs.lookup("198.51.100.23".parse().unwrap())
                .unwrap()
                .confidence,
            "Medium"
        );
        assert!(iocs.lookup("203.0.113.78".parse().unwrap()).is_none());
    }

    #[test]
    fn rejects_invalid_entries() {
        assert!(LocalIocs::from_yaml("indicators:\n  - value: pas-une-ip\n").is_err());
        assert!(
            LocalIocs::from_yaml("indicators:\n  - value: 1.2.3.4\n    confidence: énorme\n")
                .is_err()
        );
    }
}
