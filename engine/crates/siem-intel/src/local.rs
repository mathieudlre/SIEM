//! IOC locaux (rules/intel/local_iocs.yml) : adresses ou plages CIDR, domaines,
//! empreintes SHA-256. Toujours disponibles, sans réseau ni quota : flux maison,
//! listes partagées par un CERT, ou IOC d'un incident en cours.
//!
//! Cycle de vie d'un indicateur (lot 8) :
//! - `valid_until` : au-delà de cette date, l'indicateur n'est plus utilisé ;
//! - `added` + `decay_days` : la confiance baisse d'un cran (High → Medium →
//!   Low) tous les `decay_days` jours après `added` ; sous Low, l'indicateur
//!   n'est plus utilisé. Un indicateur vieillit : une IP d'hébergeur réattribuée
//!   ne doit pas produire des alertes pendant des années.

use crate::{IntelError, Verdict};
use chrono::{DateTime, NaiveDate, Utc};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ip(IpNet),
    Domain,
    Sha256,
}

#[derive(Debug, Clone)]
struct Indicator {
    kind: Kind,
    /// domaine ou empreinte, en minuscules (vide pour une IP)
    value: String,
    /// 3 = High, 2 = Medium, 1 = Low
    confidence: u8,
    description: Option<String>,
    reference: Option<String>,
    valid_until: Option<DateTime<Utc>>,
    added: Option<DateTime<Utc>>,
    decay_days: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct LocalIocs {
    entries: Vec<Indicator>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    indicators: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// Adresse ("203.0.113.77"), plage ("198.51.100.0/24"), domaine ou empreinte
    value: String,
    /// ip (défaut), domain, sha256
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default = "default_confidence")]
    confidence: String,
    description: Option<String>,
    reference: Option<String>,
    /// AAAA-MM-JJ ou RFC 3339
    valid_until: Option<String>,
    added: Option<String>,
    decay_days: Option<u32>,
}

fn default_confidence() -> String {
    "High".into()
}

fn parse_date(s: &str) -> Result<DateTime<Utc>, String> {
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Ok(d.with_timezone(&Utc));
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .map(|d| d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc())
        .map_err(|_| format!("date invalide : {s} (AAAA-MM-JJ ou RFC 3339)"))
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn level_name(n: u8) -> &'static str {
    match n {
        3 => "High",
        2 => "Medium",
        _ => "Low",
    }
}

impl Indicator {
    /// Confiance à l'instant `now` (0 : indicateur inactif)
    fn confidence_at(&self, now: DateTime<Utc>) -> u8 {
        if self.valid_until.is_some_and(|v| now > v) {
            return 0;
        }
        match (self.added, self.decay_days) {
            (Some(added), Some(days)) if days > 0 && now > added => {
                let steps = (now - added).num_days() / i64::from(days);
                (i64::from(self.confidence) - steps).max(0) as u8
            }
            _ => self.confidence,
        }
    }

    fn verdict(&self, confidence: u8) -> Verdict {
        Verdict {
            provider: "local".into(),
            confidence: level_name(confidence).into(),
            description: self.description.clone(),
            reference: self.reference.clone(),
        }
    }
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
            let raw = e.value.trim();
            let (kind, value) = match e.kind.as_deref().unwrap_or("ip") {
                "ip" => {
                    // Une adresse seule devient une plage /32 (ou /128)
                    let net: IpNet = match raw.parse::<IpNet>() {
                        Ok(n) => n,
                        Err(_) => raw
                            .parse::<IpAddr>()
                            .map(IpNet::from)
                            .map_err(|_| format!("IOC invalide : {raw}"))?,
                    };
                    (Kind::Ip(net), String::new())
                }
                "domain" => {
                    let d = raw.trim_end_matches('.').to_ascii_lowercase();
                    if !valid_domain(&d) {
                        return Err(format!("domaine invalide : {raw}"));
                    }
                    (Kind::Domain, d)
                }
                "sha256" => {
                    let h = raw.to_ascii_lowercase();
                    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(format!("empreinte SHA-256 invalide : {raw}"));
                    }
                    (Kind::Sha256, h)
                }
                other => {
                    return Err(format!(
                        "type d'IOC invalide : {other} (ip, domain, sha256)"
                    ));
                }
            };
            let confidence = match e.confidence.to_lowercase().as_str() {
                "high" => 3,
                "medium" => 2,
                "low" => 1,
                other => {
                    return Err(format!(
                        "confiance invalide pour {raw} : {other} (high, medium, low)"
                    ));
                }
            };
            let valid_until = e.valid_until.as_deref().map(parse_date).transpose()?;
            let added = e.added.as_deref().map(parse_date).transpose()?;
            if e.decay_days.is_some() && added.is_none() {
                return Err(format!("{raw} : decay_days exige added"));
            }
            entries.push(Indicator {
                kind,
                value,
                confidence,
                description: e.description,
                reference: e.reference,
                valid_until,
                added,
                decay_days: e.decay_days,
            });
        }
        Ok(LocalIocs { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Indicateurs encore actifs à l'instant `now`
    pub fn active_count(&self, now: DateTime<Utc>) -> usize {
        self.entries
            .iter()
            .filter(|e| e.confidence_at(now) > 0)
            .count()
    }

    fn first(&self, now: DateTime<Utc>, hit: impl Fn(&Indicator) -> bool) -> Option<Verdict> {
        self.entries.iter().find_map(|e| {
            if !hit(e) {
                return None;
            }
            let c = e.confidence_at(now);
            (c > 0).then(|| e.verdict(c))
        })
    }

    /// Premier IOC actif qui contient l'adresse (le plus spécifique d'abord si l'on
    /// ordonne le fichier du plus précis au plus large).
    pub fn lookup(&self, ip: IpAddr) -> Option<Verdict> {
        self.lookup_at(ip, Utc::now())
    }

    pub fn lookup_at(&self, ip: IpAddr, now: DateTime<Utc>) -> Option<Verdict> {
        self.first(
            now,
            |e| matches!(e.kind, Kind::Ip(net) if net.contains(&ip)),
        )
    }

    /// Domaine exact ou sous-domaine (« a.evil.example » correspond à « evil.example »)
    pub fn lookup_domain(&self, name: &str, now: DateTime<Utc>) -> Option<Verdict> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.first(now, |e| {
            e.kind == Kind::Domain && (name == e.value || name.ends_with(&format!(".{}", e.value)))
        })
    }

    pub fn lookup_sha256(&self, hash: &str, now: DateTime<Utc>) -> Option<Verdict> {
        let hash = hash.to_ascii_lowercase();
        self.first(now, |e| e.kind == Kind::Sha256 && e.value == hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        parse_date(s).unwrap()
    }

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
    fn domains_and_hashes() {
        let h = "a".repeat(64);
        let iocs = LocalIocs::from_yaml(&format!(
            "indicators:\n  - value: Evil.Example.\n    type: domain\n  - value: {}\n    type: sha256\n    confidence: low\n",
            h.to_uppercase()
        ))
        .unwrap();
        let now = Utc::now();
        assert!(iocs.lookup_domain("evil.example", now).is_some());
        assert!(iocs.lookup_domain("cdn.EVIL.example.", now).is_some());
        assert!(iocs.lookup_domain("notevil.example", now).is_none());
        assert_eq!(iocs.lookup_sha256(&h, now).unwrap().confidence, "Low");
        assert!(iocs.lookup_sha256(&"b".repeat(64), now).is_none());
    }

    #[test]
    fn indicators_expire_and_lose_confidence_over_time() {
        let iocs = LocalIocs::from_yaml(
            r#"
indicators:
  - value: 203.0.113.5
    valid_until: 2026-12-31
  - value: 203.0.113.6
    added: 2026-12-01
    decay_days: 30
"#,
        )
        .unwrap();
        let ip5: IpAddr = "203.0.113.5".parse().unwrap();
        let ip6: IpAddr = "203.0.113.6".parse().unwrap();
        assert!(iocs.lookup_at(ip5, at("2026-12-20")).is_some());
        assert!(iocs.lookup_at(ip5, at("2027-01-02")).is_none());
        // High -> Medium après 30 jours -> Low après 60 -> inactif après 90
        assert_eq!(
            iocs.lookup_at(ip6, at("2026-12-20")).unwrap().confidence,
            "High"
        );
        assert_eq!(
            iocs.lookup_at(ip6, at("2027-01-05")).unwrap().confidence,
            "Medium"
        );
        assert_eq!(
            iocs.lookup_at(ip6, at("2027-02-05")).unwrap().confidence,
            "Low"
        );
        assert!(iocs.lookup_at(ip6, at("2027-03-05")).is_none());
        assert_eq!(iocs.active_count(at("2027-03-05")), 0);
    }

    #[test]
    fn rejects_invalid_entries() {
        for bad in [
            "indicators:\n  - value: pas-une-ip\n",
            "indicators:\n  - value: 1.2.3.4\n    confidence: énorme\n",
            "indicators:\n  - value: pas un domaine\n    type: domain\n",
            "indicators:\n  - value: abc\n    type: sha256\n",
            "indicators:\n  - value: x.example\n    type: url\n",
            "indicators:\n  - value: 1.2.3.4\n    decay_days: 10\n",
            "indicators:\n  - value: 1.2.3.4\n    valid_until: demain\n",
            "indicators:\n  - value: 1.2.3.4\n    inconnu: 1\n",
        ] {
            assert!(LocalIocs::from_yaml(bad).is_err(), "{bad}");
        }
    }
}
