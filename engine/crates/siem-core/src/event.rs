//! Vue typée d'un événement ECS.
//!
//! Tous les champs sont optionnels (`#[serde(default)]`) : une source ne
//! remplit que ce qu'elle connaît. Deux désérialiseurs « tolérants » évitent
//! qu'une valeur inattendue fasse rejeter tout l'événement :
//! - [`one_or_many`] : ECS autorise `event.category: "x"` comme `["x"]` ;
//! - [`lenient_ip`] : une IP invalide (`"?"`, `"-"`) devient `None`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EcsEvent {
    #[serde(rename = "@timestamp", skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub event: EventFields,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub category: Vec<String>,
    #[serde(
        rename = "type",
        deserialize_with = "one_or_many",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub kind_type: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Os {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub os_type: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<UserRef>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserRef {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    #[serde(
        deserialize_with = "lenient_ip",
        skip_serializing_if = "Option::is_none"
    )]
    pub ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Process {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
}

impl EcsEvent {
    /// Désérialise sans copier l'arbre JSON (`&Value` implémente `Deserializer`).
    pub fn from_value(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        EcsEvent::deserialize(value)
    }

    pub fn host_name(&self) -> Option<&str> {
        self.host.as_ref()?.name.as_deref()
    }

    pub fn user_name(&self) -> Option<&str> {
        self.user.as_ref()?.name.as_deref()
    }

    pub fn source_ip(&self) -> Option<IpAddr> {
        self.source.as_ref()?.ip
    }
}

/// Accepte une chaîne seule ou une liste de chaînes (ECS autorise les deux).
fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
        Null(()),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
        OneOrMany::Null(()) => vec![],
    })
}

/// Une adresse IP invalide ne doit pas faire rejeter l'événement entier.
fn lenient_ip<'de, D: Deserializer<'de>>(d: D) -> Result<Option<IpAddr>, D::Error> {
    let raw = Option::<String>::deserialize(d)?;
    Ok(raw.and_then(|s| s.parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_vector_ssh_event() {
        let v = json!({
            "@timestamp": "2026-12-14T10:00:00.000Z",
            "event": {"module": "system", "category": ["authentication"], "type": ["start"], "outcome": "failure"},
            "host": {"name": "victim-linux", "os": {"type": "linux"}},
            "user": {"name": "alice"},
            "source": {"ip": "172.19.0.2", "port": 50122},
            "champ_inconnu": {"ignoré": true}
        });
        let e = EcsEvent::from_value(&v).unwrap();
        assert_eq!(e.event.category, vec!["authentication"]);
        assert_eq!(e.user_name(), Some("alice"));
        assert_eq!(e.source_ip(), Some("172.19.0.2".parse().unwrap()));
        assert_eq!(e.source.unwrap().port, Some(50122));
    }

    #[test]
    fn accepts_scalar_category_and_bad_ip() {
        let v = json!({"event": {"category": "process"}, "source": {"ip": "?"}});
        let e = EcsEvent::from_value(&v).unwrap();
        assert_eq!(e.event.category, vec!["process"]);
        assert_eq!(e.source_ip(), None);
    }

    #[test]
    fn empty_object_is_a_valid_event() {
        let e = EcsEvent::from_value(&json!({})).unwrap();
        assert!(e.timestamp.is_none() && e.event.category.is_empty());
    }
}
