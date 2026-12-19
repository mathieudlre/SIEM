//! Validation stricte des événements à l'entrée du moteur (lot 5).
//!
//! Un événement invalide n'est pas analysé : il part dans le stream `DLQ`
//! (sujet `dlq.events`) avec la raison du rejet, au lieu d'être jeté sans trace.
//! Les raisons sont un petit ensemble fixe : elles servent d'étiquette de
//! métrique (pas d'explosion de cardinalité avec des valeurs choisies par
//! l'émetteur).

use chrono::DateTime;
use serde_json::Value;

/// Profondeur JSON maximale acceptée (un événement ECS réel dépasse rarement 6)
pub const MAX_DEPTH: usize = 32;
/// Longueur maximale de `event.module`
const MAX_MODULE_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// JSON illisible
    Json,
    /// Document qui n'est pas un objet JSON
    NotObject,
    /// Imbrication trop profonde
    Depth,
    /// `@timestamp` absent ou pas au format RFC 3339
    Timestamp,
    /// `event.module` absent, vide, trop long ou hors de [a-z0-9_]
    Module,
}

impl Invalid {
    pub fn as_str(self) -> &'static str {
        match self {
            Invalid::Json => "json",
            Invalid::NotObject => "not_object",
            Invalid::Depth => "depth",
            Invalid::Timestamp => "timestamp",
            Invalid::Module => "module",
        }
    }
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Object(m) => 1 + m.values().map(depth).max().unwrap_or(0),
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Événement prêt à l'analyse, ou raison du rejet
pub fn validate(payload: &[u8]) -> Result<Value, Invalid> {
    let v: Value = serde_json::from_slice(payload).map_err(|_| Invalid::Json)?;
    if !v.is_object() {
        return Err(Invalid::NotObject);
    }
    if depth(&v) > MAX_DEPTH {
        return Err(Invalid::Depth);
    }
    let ts_ok = v["@timestamp"]
        .as_str()
        .is_some_and(|t| DateTime::parse_from_rfc3339(t).is_ok());
    if !ts_ok {
        return Err(Invalid::Timestamp);
    }
    let module_ok = v["event"]["module"].as_str().is_some_and(|m| {
        !m.is_empty()
            && m.len() <= MAX_MODULE_LEN
            && m.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    });
    if !module_ok {
        return Err(Invalid::Module);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok() -> Value {
        json!({"@timestamp": "2026-12-19T10:00:00.123Z", "event": {"module": "system"}, "message": "m"})
    }

    fn check(v: &Value) -> Result<Value, Invalid> {
        validate(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn valid_event_passes_unchanged() {
        assert_eq!(check(&ok()).unwrap(), ok());
        // module avec chiffres et soulignés (o365, aws), fuseau explicite
        let v =
            json!({"@timestamp": "2026-12-19T10:00:00+01:00", "event": {"module": "o365_audit"}});
        assert!(check(&v).is_ok());
    }

    #[test]
    fn each_defect_has_its_reason() {
        assert_eq!(validate(b"{pas du json").unwrap_err(), Invalid::Json);
        assert_eq!(validate(b"[1,2]").unwrap_err(), Invalid::NotObject);
        assert_eq!(validate(b"\"texte\"").unwrap_err(), Invalid::NotObject);
        let mut v = ok();
        v.as_object_mut().unwrap().remove("@timestamp");
        assert_eq!(check(&v).unwrap_err(), Invalid::Timestamp);
        let mut v = ok();
        v["@timestamp"] = json!("hier soir");
        assert_eq!(check(&v).unwrap_err(), Invalid::Timestamp);
        let mut v = ok();
        v["@timestamp"] = json!(1734600000);
        assert_eq!(check(&v).unwrap_err(), Invalid::Timestamp);
        for bad in [
            json!(null),
            json!(""),
            json!("System"),
            json!("a b"),
            json!("x".repeat(33)),
            json!(3),
        ] {
            let mut v = ok();
            v["event"]["module"] = bad.clone();
            assert_eq!(check(&v).unwrap_err(), Invalid::Module, "{bad}");
        }
    }

    #[test]
    fn deep_nesting_is_refused() {
        let mut deep = json!("feuille");
        for _ in 0..MAX_DEPTH {
            deep = json!({"n": deep});
        }
        let mut v = ok();
        v["x"] = deep;
        assert_eq!(check(&v).unwrap_err(), Invalid::Depth);
        // profondeur ordinaire acceptée
        let mut v = ok();
        v["a"] = json!({"b": {"c": {"d": [1, {"e": 2}]}}});
        assert!(check(&v).is_ok());
    }

    #[test]
    fn reasons_are_a_closed_set() {
        let all = [
            Invalid::Json,
            Invalid::NotObject,
            Invalid::Depth,
            Invalid::Timestamp,
            Invalid::Module,
        ];
        assert!(all.iter().all(|r| {
            r.as_str()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_')
        }));
    }
}
