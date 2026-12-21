//! Vue « En direct » (lot 15) : `GET /api/live?minutes=1..60`.
//!
//! Instantané de l'activité récente, pensé pour être interrogé toutes les
//! quelques secondes par l'interface : histogramme par intervalle, derniers
//! événements et dernières alertes, sources les plus actives, incidents ouverts
//! dans la fenêtre. Tout est BORNÉ : fenêtre d'une heure au plus, 30 lignes par
//! flux, 8 sources, champs renvoyés choisis ici (jamais le document entier),
//! message tronqué. Deux recherches OpenSearch et une requête PostgreSQL par
//! appel. Rôle viewer : lecture seule, aucune écriture, aucun audit par appel
//! (une consultation toutes les 5 s noierait le journal).

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_auth::users::Role;
use std::collections::BTreeMap;
use tracing::warn;

use crate::search::BoundedSearch;
use crate::web::{AppState, error, require};

/// Fenêtre maximale, en minutes
pub const MAX_MINUTES: i64 = 60;
/// Lignes par flux (événements, alertes)
pub const FEED: usize = 30;
/// Nombre d'intervalles de l'histogramme
pub const BUCKETS: i64 = 30;
/// Sources les plus actives renvoyées
pub const TOP_SOURCES: usize = 8;
/// Longueur maximale d'un message renvoyé
pub const MESSAGE_MAX: usize = 200;

#[derive(Deserialize)]
pub struct Params {
    minutes: Option<i64>,
}

pub fn minutes(raw: Option<i64>) -> Result<i64, String> {
    match raw.unwrap_or(15) {
        m @ 1..=MAX_MINUTES => Ok(m),
        _ => Err(format!("fenêtre de 1 à {MAX_MINUTES} minutes")),
    }
}

/// Largeur d'un intervalle de l'histogramme, en secondes (au moins 2 s)
pub fn interval_secs(minutes: i64) -> i64 {
    (minutes * 60 / BUCKETS).max(2)
}

fn histogram(from: DateTime<Utc>, to: DateTime<Utc>, minutes: i64) -> Value {
    json!({"date_histogram": {
        "field": "@timestamp",
        "fixed_interval": format!("{}s", interval_secs(minutes)),
        "min_doc_count": 0,
        "extended_bounds": {"min": from.timestamp_millis(), "max": to.timestamp_millis()}
    }})
}

fn window(from: DateTime<Utc>, to: DateTime<Utc>) -> Value {
    json!({"range": {"@timestamp": {"gte": from.to_rfc3339(), "lte": to.to_rfc3339()}}})
}

/// Requête des événements : derniers documents, histogramme, sources, modules
pub fn events_query(minutes: i64, now: DateTime<Utc>) -> BoundedSearch {
    let from = now - Duration::minutes(minutes);
    BoundedSearch {
        index: "siem-events-*",
        body: json!({
            "size": FEED, "timeout": "5s", "track_total_hits": 100_000,
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "message", "event.module", "event.dataset", "event.category",
                        "event.outcome", "event.action", "source.ip", "destination.ip",
                        "user.name", "host.name"],
            "query": {"bool": {"filter": [window(from, now)]}},
            "aggs": {
                "per_bucket": histogram(from, now, minutes),
                "sources": {"terms": {"field": "source.ip", "size": TOP_SOURCES}},
                "modules": {"terms": {"field": "event.module", "size": 10}}
            }
        }),
    }
}

/// Requête des alertes : dernières alertes, histogramme, risque par source
pub fn alerts_query(minutes: i64, now: DateTime<Utc>) -> BoundedSearch {
    let from = now - Duration::minutes(minutes);
    BoundedSearch {
        index: "siem-alerts-*",
        body: json!({
            "size": FEED, "timeout": "5s", "track_total_hits": 100_000,
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "rule.name", "siem.level", "event.risk_score", "source.ip",
                        "host.name", "user.name", "threat.technique.id"],
            "query": {"bool": {"filter": [window(from, now)]}},
            "aggs": {
                "per_bucket": histogram(from, now, minutes),
                "levels": {"terms": {"field": "siem.level", "size": 5}},
                "sources": {"terms": {"field": "source.ip", "size": TOP_SOURCES},
                            "aggs": {"risk": {"max": {"field": "event.risk_score"}}}}
            }
        }),
    }
}

fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('.')
        .fold(v, |v, k| v.get(k).unwrap_or(&Value::Null))
}

/// Texte d'un champ (chaîne, ou premier élément d'une liste), tronqué
fn text(v: &Value, path: &str, max: usize) -> Value {
    let v = at(v, path);
    let s = match v {
        Value::String(s) => s.as_str(),
        Value::Array(a) => match a.first() {
            Some(Value::String(s)) => s.as_str(),
            _ => return Value::Null,
        },
        _ => return Value::Null,
    };
    if s.chars().count() > max {
        Value::String(s.chars().take(max).collect::<String>() + "…")
    } else {
        Value::String(s.to_owned())
    }
}

fn total(resp: &Value) -> u64 {
    at(resp, "hits.total.value").as_u64().unwrap_or(0)
}

fn buckets(resp: &Value, agg: &str) -> Vec<Value> {
    at(resp, &format!("aggregations.{agg}.buckets"))
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn series(resp: &Value) -> Vec<(i64, u64)> {
    buckets(resp, "per_bucket")
        .iter()
        .map(|b| {
            (
                b["key"].as_i64().unwrap_or(0),
                b["doc_count"].as_u64().unwrap_or(0),
            )
        })
        .collect()
}

fn counts(resp: &Value, agg: &str) -> Value {
    Value::Array(
        buckets(resp, agg)
            .iter()
            .map(|b| json!({"key": b["key"], "count": b["doc_count"]}))
            .collect(),
    )
}

fn hits(resp: &Value) -> Vec<Value> {
    at(resp, "hits.hits")
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Met en forme les deux réponses OpenSearch (fonction pure, testée) :
/// histogramme commun, flux, et sources classées par alertes puis événements
pub fn shape(minutes: i64, now: DateTime<Utc>, events: &Value, alerts: &Value) -> Value {
    let ev = series(events);
    let al: BTreeMap<i64, u64> = series(alerts).into_iter().collect();
    let timeline: Vec<Value> = ev
        .iter()
        .map(|(t, n)| json!({"t": t, "events": n, "alerts": al.get(t).copied().unwrap_or(0)}))
        .collect();

    let event_feed: Vec<Value> = hits(events)
        .iter()
        .map(|h| {
            let s = &h["_source"];
            json!({
                "id": h["_id"],
                "ts": at(s, "@timestamp"),
                "module": text(s, "event.module", 40).as_str().map(str::to_owned)
                    .map(Value::String).unwrap_or_else(|| text(s, "event.dataset", 40)),
                "category": text(s, "event.category", 40),
                "outcome": text(s, "event.outcome", 20),
                "action": text(s, "event.action", 80),
                "source_ip": text(s, "source.ip", 64),
                "destination_ip": text(s, "destination.ip", 64),
                "user": text(s, "user.name", 64),
                "host": text(s, "host.name", 128),
                "message": text(s, "message", MESSAGE_MAX),
            })
        })
        .collect();

    let alert_feed: Vec<Value> = hits(alerts)
        .iter()
        .map(|h| {
            let s = &h["_source"];
            json!({
                "id": h["_id"],
                "ts": at(s, "@timestamp"),
                "rule": text(s, "rule.name", 160),
                "level": text(s, "siem.level", 20),
                "risk": at(s, "event.risk_score"),
                "source_ip": text(s, "source.ip", 64),
                "host": text(s, "host.name", 128),
                "user": text(s, "user.name", 64),
                "technique": text(s, "threat.technique.id", 20),
            })
        })
        .collect();

    // sources : union des deux classements ; d'abord celles qui ont des alertes
    let mut src: BTreeMap<String, (u64, u64, f64)> = BTreeMap::new();
    for b in buckets(events, "sources") {
        if let Some(ip) = b["key"].as_str() {
            src.entry(ip.to_owned()).or_default().0 = b["doc_count"].as_u64().unwrap_or(0);
        }
    }
    for b in buckets(alerts, "sources") {
        if let Some(ip) = b["key"].as_str() {
            let e = src.entry(ip.to_owned()).or_default();
            e.1 = b["doc_count"].as_u64().unwrap_or(0);
            e.2 = b["risk"]["value"].as_f64().unwrap_or(0.0);
        }
    }
    let mut sources: Vec<(String, (u64, u64, f64))> = src.into_iter().collect();
    sources.sort_by(|a, b| {
        (b.1.1, b.1.0)
            .cmp(&(a.1.1, a.1.0))
            .then_with(|| a.0.cmp(&b.0))
    });
    sources.truncate(TOP_SOURCES);

    json!({
        "generated_at": now.to_rfc3339(),
        "window_minutes": minutes,
        "interval_seconds": interval_secs(minutes),
        "timeline": timeline,
        "events": {"total": total(events), "by_module": counts(events, "modules"), "latest": event_feed},
        "alerts": {"total": total(alerts), "by_level": counts(alerts, "levels"), "latest": alert_feed},
        "sources": sources.into_iter().map(|(ip, (e, a, r))| json!({
            "ip": ip, "events": e, "alerts": a, "max_risk": r})).collect::<Vec<_>>(),
    })
}

pub async fn live(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/live").await {
        return r;
    }
    let m = match minutes(p.minutes) {
        Ok(m) => m,
        Err(msg) => return error(StatusCode::BAD_REQUEST, &msg),
    };
    let now = Utc::now();
    let (eq, aq) = (events_query(m, now), alerts_query(m, now));
    let (ev, al) = tokio::join!(st.os.search_raw(&eq), st.os.search_raw(&aq));
    let (ev, al) = match (ev, al) {
        (Ok(e), Ok(a)) => (e, a),
        (Err(e), _) | (_, Err(e)) => {
            warn!("en direct : {e:#}");
            return error(StatusCode::BAD_GATEWAY, "OpenSearch indisponible");
        }
    };
    let mut out = shape(m, now, &ev, &al);
    let since = now - Duration::minutes(m);
    match crate::incident_db::list(&st.db, None, 10).await {
        Ok(list) => {
            out["incidents"] = Value::Array(
                list.into_iter()
                    .filter(|i| i.opened_at >= since)
                    .map(|i| {
                        json!({"id": i.id, "title": i.title, "severity": i.severity,
                        "status": i.status, "opened_at": i.opened_at, "alert_count": i.alert_count})
                    })
                    .collect(),
            );
        }
        Err(e) => {
            warn!("en direct, incidents : {e:?}");
            out["incidents"] = Value::Array(vec![]);
        }
    }
    Json(out).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-12-21T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn window_is_bounded() {
        assert_eq!(minutes(None), Ok(15));
        assert_eq!(minutes(Some(60)), Ok(60));
        assert!(minutes(Some(0)).is_err());
        assert!(minutes(Some(61)).is_err());
        assert!(minutes(Some(-5)).is_err());
        assert_eq!(interval_secs(15), 30);
        assert_eq!(interval_secs(60), 120);
        assert_eq!(interval_secs(1), 2);
    }

    #[test]
    fn queries_are_bounded_and_select_fields() {
        for q in [events_query(60, now()), alerts_query(60, now())] {
            assert_eq!(q.body["size"], FEED);
            assert_eq!(q.body["timeout"], "5s");
            assert!(q.body["_source"].as_array().unwrap().len() <= 11);
            let r = &q.body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
            assert_eq!(r["gte"], "2026-12-21T11:00:00+00:00");
            assert_eq!(r["lte"], "2026-12-21T12:00:00+00:00");
            assert_eq!(
                q.body["aggs"]["per_bucket"]["date_histogram"]["fixed_interval"],
                "120s"
            );
        }
        assert_eq!(events_query(5, now()).index, "siem-events-*");
        assert_eq!(alerts_query(5, now()).index, "siem-alerts-*");
    }

    fn resp(hits: Value, aggs: Value, total: u64) -> Value {
        json!({"hits": {"total": {"value": total}, "hits": hits}, "aggregations": aggs})
    }

    #[test]
    fn shape_merges_timeline_sources_and_truncates() {
        let long = "x".repeat(500);
        let events = resp(
            json!([{"_id": "e1", "_source": {"@timestamp": "2026-12-21T11:59:00Z", "message": long,
                "event": {"module": "sshd", "category": ["authentication"], "outcome": "failure"},
                "source": {"ip": "172.19.0.2"}, "user": {"name": "alice"}, "host": {"name": "victim-linux"}}}]),
            json!({
                "per_bucket": {"buckets": [{"key": 1000, "doc_count": 4}, {"key": 2000, "doc_count": 9}]},
                "sources": {"buckets": [{"key": "10.0.0.9", "doc_count": 50}, {"key": "172.19.0.2", "doc_count": 9}]},
                "modules": {"buckets": [{"key": "sshd", "doc_count": 13}]}
            }),
            13,
        );
        let alerts = resp(
            json!([{"_id": "a1", "_source": {"@timestamp": "2026-12-21T11:59:30Z",
                "rule": {"name": "Bruteforce"}, "siem": {"level": "high"}, "event": {"risk_score": 73},
                "source": {"ip": "172.19.0.2"}, "threat": {"technique": {"id": ["T1110"]}}}}]),
            json!({
                "per_bucket": {"buckets": [{"key": 2000, "doc_count": 2}]},
                "levels": {"buckets": [{"key": "high", "doc_count": 2}]},
                "sources": {"buckets": [{"key": "172.19.0.2", "doc_count": 2, "risk": {"value": 73.0}}]}
            }),
            2,
        );
        let out = shape(15, now(), &events, &alerts);
        assert_eq!(
            out["timeline"],
            json!([
            {"t": 1000, "events": 4, "alerts": 0}, {"t": 2000, "events": 9, "alerts": 2}])
        );
        assert_eq!(out["events"]["total"], 13);
        let e = &out["events"]["latest"][0];
        assert_eq!(e["category"], "authentication");
        assert_eq!(
            e["message"].as_str().unwrap().chars().count(),
            MESSAGE_MAX + 1
        );
        assert_eq!(out["alerts"]["latest"][0]["technique"], "T1110");
        assert_eq!(out["alerts"]["latest"][0]["id"], "a1");
        // une source qui a des alertes passe devant une source plus bavarde
        assert_eq!(out["sources"][0]["ip"], "172.19.0.2");
        assert_eq!(out["sources"][0]["alerts"], 2);
        assert_eq!(out["sources"][0]["max_risk"], 73.0);
        assert_eq!(out["sources"][1]["ip"], "10.0.0.9");
        assert_eq!(out["sources"][1]["alerts"], 0);
    }

    #[test]
    fn shape_tolerates_empty_or_partial_answers() {
        let out = shape(5, now(), &json!({}), &json!({"hits": {"hits": []}}));
        assert_eq!(out["timeline"], json!([]));
        assert_eq!(out["events"]["total"], 0);
        assert_eq!(out["sources"], json!([]));
        // champ d'un type inattendu : ignoré, pas d'erreur
        let odd = resp(
            json!([{"_id": "x", "_source": {"message": 42, "source": {"ip": {"a": 1}}}}]),
            json!({}),
            1,
        );
        let out = shape(5, now(), &odd, &json!({}));
        assert_eq!(out["events"]["latest"][0]["message"], Value::Null);
        assert_eq!(out["events"]["latest"][0]["source_ip"], Value::Null);
    }
}
