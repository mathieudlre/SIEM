//! Rejeu de datasets vers l'entrée HTTP de Vector.
//!
//! Formats acceptés (détectés automatiquement) :
//!   - NDJSON : un objet JSON par ligne (OTRF Security-Datasets, exports NXLog) ;
//!   - `{"Records": [...]}` : export AWS CloudTrail ;
//!   - `[...]` : tableau JSON (export Microsoft 365 Unified Audit Log).
//!
//! Horodatage : chaque événement reçoit `@timestamp` = heure d'envoi, dans
//! l'ordre du fichier. L'heure d'origine est conservée dans
//! `siem_replay.original_timestamp`. On NE recale PAS les heures d'origine :
//! dans les datasets Windows, `TimeCreated` est souvent en heure locale alors
//! que `UtcTime` (Sysmon) est en UTC ; un recalage mélangerait les deux.

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::time::Duration;

/// Champs d'horodatage d'origine, par ordre de préférence.
const TIME_FIELDS: &[&str] = &[
    "@timestamp",
    "UtcTime",
    "eventTime",
    "CreationTime",
    "TimeCreated",
    "timestamp",
];

/// Lit un fichier et renvoie la liste de ses événements (objets JSON).
pub fn read_events(path: &Path) -> Result<Vec<Map<String, Value>>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("lecture de {}", path.display()))?;
    parse_events(&text).with_context(|| format!("format non reconnu : {}", path.display()))
}

pub fn parse_events(text: &str) -> Result<Vec<Map<String, Value>>> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    // Document JSON unique (CloudTrail ou tableau M365) ?
    if let Ok(doc) = serde_json::from_str::<Value>(trimmed) {
        return match doc {
            Value::Object(mut o) => match o.remove("Records") {
                Some(Value::Array(records)) => objects(records),
                Some(_) => bail!("`Records` n'est pas un tableau"),
                None => Ok(vec![o]), // un seul événement
            },
            Value::Array(items) => objects(items),
            _ => bail!("document JSON ni objet ni tableau"),
        };
    }
    // Sinon : NDJSON
    trimmed
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| match serde_json::from_str::<Value>(l) {
            Ok(Value::Object(o)) => Ok(o),
            Ok(_) => bail!("ligne {} : pas un objet JSON", i + 1),
            Err(e) => bail!("ligne {} : {e}", i + 1),
        })
        .collect()
}

fn objects(items: Vec<Value>) -> Result<Vec<Map<String, Value>>> {
    items
        .into_iter()
        .enumerate()
        .map(|(i, v)| match v {
            Value::Object(o) => Ok(o),
            _ => bail!("élément {i} : pas un objet JSON"),
        })
        .collect()
}

/// Heure d'origine de l'événement, telle qu'écrite dans la source.
pub fn original_timestamp(event: &Map<String, Value>) -> Option<String> {
    TIME_FIELDS
        .iter()
        .find_map(|f| event.get(*f).and_then(Value::as_str).map(str::to_owned))
}

/// Prépare un événement pour l'envoi : horodatage d'envoi + métadonnées de rejeu.
pub fn stamp(mut event: Map<String, Value>, dataset: &str) -> Map<String, Value> {
    let original = original_timestamp(&event);
    event.insert(
        "@timestamp".into(),
        json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
    );
    event.insert(
        "siem_replay".into(),
        json!({ "dataset": dataset, "original_timestamp": original }),
    );
    event
}

pub struct ReplayOptions<'a> {
    pub url: &'a str,
    pub source: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    /// CA du lab (PEM) : seule autorité reconnue pour le certificat de Vector
    pub ca_pem: Option<&'a [u8]>,
    pub batch: usize,
    /// Événements par seconde (0 = sans limite).
    pub rate: u32,
}

/// Envoie les événements par lots NDJSON ; renvoie le nombre envoyé.
pub async fn send(
    events: Vec<Map<String, Value>>,
    dataset: &str,
    opts: &ReplayOptions<'_>,
) -> Result<usize> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(30));
    if let Some(pem) = opts.ca_pem {
        builder = builder
            .tls_certs_only([reqwest::Certificate::from_pem(pem).context("CA du lab illisible")?]);
    }
    let client = builder.build()?;
    let endpoint = format!("{}/{}", opts.url.trim_end_matches('/'), opts.source);
    let mut sent = 0;
    for chunk in events.chunks(opts.batch.max(1)) {
        let mut body = String::new();
        for e in chunk {
            body.push_str(&serde_json::to_string(&stamp(e.clone(), dataset))?);
            body.push('\n');
        }
        let resp = client
            .post(&endpoint)
            .basic_auth(opts.user, Some(opts.password))
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await
            .with_context(|| format!("envoi vers {endpoint}"))?;
        if !resp.status().is_success() {
            bail!(
                "{endpoint} a répondu {} : {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        sent += chunk.len();
        if opts.rate > 0 {
            tokio::time::sleep(Duration::from_secs_f64(
                chunk.len() as f64 / f64::from(opts.rate),
            ))
            .await;
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ndjson() {
        let ev = parse_events("{\"EventID\":1}\n\n{\"EventID\":2}\n").unwrap();
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[1]["EventID"], 2);
    }

    #[test]
    fn unwraps_cloudtrail_records() {
        let ev = parse_events(
            r#"{"Records":[{"eventName":"StopLogging"},{"eventName":"ConsoleLogin"}]}"#,
        )
        .unwrap();
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0]["eventName"], "StopLogging");
    }

    #[test]
    fn parses_m365_array_and_bom() {
        let ev = parse_events("\u{feff}[{\"Operation\":\"New-InboxRule\"}]").unwrap();
        assert_eq!(ev[0]["Operation"], "New-InboxRule");
    }

    #[test]
    fn rejects_garbage_with_line_number() {
        let err = parse_events("{\"a\":1}\nnot json\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ligne 2"), "{err}");
    }

    #[test]
    fn stamp_keeps_original_time_and_sets_now() {
        let ev = parse_events(
            r#"{"UtcTime":"2020-10-18 23:50:05.910","TimeCreated":"2020-10-18 07:50:05.910"}"#,
        )
        .unwrap();
        let s = stamp(ev.into_iter().next().unwrap(), "otrf-test");
        // UtcTime (UTC) préféré à TimeCreated (heure locale)
        assert_eq!(
            s["siem_replay"]["original_timestamp"],
            "2020-10-18 23:50:05.910"
        );
        assert_eq!(s["siem_replay"]["dataset"], "otrf-test");
        assert!(s["@timestamp"].as_str().unwrap().starts_with("20"));
    }
}
