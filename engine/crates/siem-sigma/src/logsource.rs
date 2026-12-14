//! Calcul du logsource Sigma d'un événement ECS (rules/mappings/logsources.yml).

use crate::SigmaError;
use rsigma_parser::LogSource;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct LogsourceMapper {
    logsources: Vec<Entry>,
}

#[derive(Debug, Clone, Deserialize)]
struct Entry {
    /// Toutes les conditions doivent être vraies.
    when: BTreeMap<String, OneOrMany>,
    /// Complète le logsource PRINCIPAL de l'événement
    #[serde(default)]
    set: Option<Assign>,
    /// Logsource SUPPLÉMENTAIRE : l'événement est aussi évalué sous ce logsource
    /// (ex. category: threat_intel pour un événement annoté par la threat intel)
    #[serde(default)]
    extra: Option<Assign>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Assign {
    product: Option<String>,
    category: Option<String>,
    service: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn contains(&self, candidate: &str) -> bool {
        match self {
            OneOrMany::One(v) => v == candidate,
            OneOrMany::Many(vs) => vs.iter().any(|v| v == candidate),
        }
    }
}

impl LogsourceMapper {
    pub fn from_file(path: &Path) -> Result<Self, SigmaError> {
        let text = std::fs::read_to_string(path).map_err(|source| SigmaError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_yaml(&text).map_err(|message| SigmaError::Yaml {
            path: path.to_owned(),
            message,
        })
    }

    pub fn from_yaml(text: &str) -> Result<Self, String> {
        serde_saphyr::from_str(text).map_err(|e| e.to_string())
    }

    /// Logsource de l'événement : toutes les entrées dont les conditions sont
    /// vraies s'appliquent, dans l'ordre (une entrée peut compléter la précédente).
    pub fn logsource_for(&self, event: &Value) -> LogSource {
        self.logsources_for(event).swap_remove(0)
    }

    /// Logsource principal (toujours en premier) puis logsources supplémentaires.
    pub fn logsources_for(&self, event: &Value) -> Vec<LogSource> {
        let mut primary = LogSource::default();
        let mut extras = vec![];
        for entry in &self.logsources {
            if !entry
                .when
                .iter()
                .all(|(path, expected)| field_matches(event, path, expected))
            {
                continue;
            }
            if let Some(set) = &entry.set {
                set.apply(&mut primary);
            }
            if let Some(extra) = &entry.extra {
                let mut ls = LogSource::default();
                extra.apply(&mut ls);
                extras.push(ls);
            }
        }
        let mut all = vec![primary];
        all.extend(extras);
        all
    }
}

impl Assign {
    fn apply(&self, ls: &mut LogSource) {
        if let Some(p) = &self.product {
            ls.product = Some(p.clone());
        }
        if let Some(c) = &self.category {
            ls.category = Some(c.clone());
        }
        if let Some(s) = &self.service {
            ls.service = Some(s.clone());
        }
    }
}

/// Lit un champ ECS en notation pointée (`event.category`), en objets imbriqués.
pub(crate) fn lookup<'a>(event: &'a Value, dotted: &str) -> Option<&'a Value> {
    if let Some(v) = event.get(dotted) {
        return Some(v); // clé littérale "a.b" prioritaire, comme dans Sigma
    }
    dotted.split('.').try_fold(event, |cur, part| cur.get(part))
}

/// Un champ scalaire correspond s'il vaut l'une des valeurs attendues ;
/// un champ tableau (ex. `event.category`) s'il en CONTIENT une.
fn field_matches(event: &Value, path: &str, expected: &OneOrMany) -> bool {
    match lookup(event, path) {
        Some(Value::String(s)) => expected.contains(s),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|s| expected.contains(s)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const YAML: &str = r#"
logsources:
  - when: { host.os.type: linux }
    set: { product: linux }
  - when: { host.os.type: linux, event.category: process, event.type: start }
    set: { category: process_creation }
  - when: { event.dataset: [system.auth, system.secure] }
    set: { service: auth }
"#;

    fn mapper() -> LogsourceMapper {
        LogsourceMapper::from_yaml(YAML).unwrap()
    }

    #[test]
    fn process_start_is_process_creation() {
        let ev = json!({"host": {"os": {"type": "linux"}}, "event": {"category": ["process"], "type": ["start"]}});
        let ls = mapper().logsource_for(&ev);
        assert_eq!(ls.product.as_deref(), Some("linux"));
        assert_eq!(ls.category.as_deref(), Some("process_creation"));
        assert_eq!(ls.service, None);
    }

    #[test]
    fn list_condition_and_scalar_field() {
        let ev = json!({"host": {"os": {"type": "linux"}}, "event": {"dataset": "system.secure"}});
        let ls = mapper().logsource_for(&ev);
        assert_eq!(ls.service.as_deref(), Some("auth"));
        assert_eq!(ls.category, None);
    }

    #[test]
    fn extra_logsource_is_added_without_touching_primary() {
        let m = LogsourceMapper::from_yaml(
            r#"
logsources:
  - when: { host.os.type: windows }
    set: { product: windows, category: network_connection }
  - when: { siem.intel.status: match }
    extra: { category: threat_intel }
"#,
        )
        .unwrap();
        let ev =
            json!({"host": {"os": {"type": "windows"}}, "siem": {"intel": {"status": "match"}}});
        let all = m.logsources_for(&ev);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].category.as_deref(), Some("network_connection"));
        assert_eq!(all[1].category.as_deref(), Some("threat_intel"));
        assert_eq!(all[1].product, None);
        assert_eq!(
            m.logsources_for(&json!({"host": {"os": {"type": "windows"}}}))
                .len(),
            1
        );
    }

    #[test]
    fn unknown_event_gets_empty_logsource() {
        let ls = mapper().logsource_for(&json!({"message": "?"}));
        assert_eq!(ls, LogSource::default());
    }

    #[test]
    fn lookup_supports_nested_and_literal_dotted_keys() {
        let ev = json!({"a": {"b": 1}, "x.y": 2});
        assert_eq!(lookup(&ev, "a.b"), Some(&json!(1)));
        assert_eq!(lookup(&ev, "x.y"), Some(&json!(2)));
        assert_eq!(lookup(&ev, "a.c"), None);
    }
}
