//! Accès OpenSearch de siem-api : recherche BORNÉE, lecture d'une alerte,
//! recopie du statut de travail dans le document d'alerte (pour les dashboards).
//! PostgreSQL reste la source de vérité de l'état (ADR-0004).

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::db::AlertState;

/// Taille maximale d'une page de résultats
pub const MAX_SIZE: usize = 100;
/// Fenêtre de temps maximale d'une recherche
pub const MAX_RANGE_DAYS: i64 = 7;
/// Longueur maximale d'une requête
pub const MAX_QUERY_LEN: usize = 512;

pub struct OpenSearch {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
}

/// Paramètres d'une recherche, tels que reçus
#[derive(Debug, Deserialize)]
pub struct SearchParams {
    pub q: String,
    /// `events` (défaut) ou `alerts`
    #[serde(default)]
    pub target: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub size: Option<usize>,
}

/// Recherche validée, prête à envoyer
#[derive(Debug, PartialEq)]
pub struct BoundedSearch {
    pub index: &'static str,
    pub body: Value,
}

/// Borne une recherche : taille, fenêtre de temps, syntaxe de requête restreinte
/// (pas de joker en tête, pas d'expression régulière, pas de recherche floue),
/// délai et nombre de documents examinés limités côté OpenSearch.
pub fn bound(p: &SearchParams, now: DateTime<Utc>) -> Result<BoundedSearch, String> {
    let q = p.q.trim();
    if q.is_empty() || q.chars().count() > MAX_QUERY_LEN {
        return Err(format!(
            "requête vide ou trop longue ({MAX_QUERY_LEN} caractères au plus)"
        ));
    }
    let index = match p.target.as_deref().unwrap_or("events") {
        "events" => "siem-events-*",
        "alerts" => "siem-alerts-*",
        other => return Err(format!("cible inconnue : {other} (events ou alerts)")),
    };
    let to = p.to.unwrap_or(now);
    let from = p.from.unwrap_or(to - Duration::hours(24));
    if from >= to {
        return Err("intervalle de temps vide".into());
    }
    if to - from > Duration::days(MAX_RANGE_DAYS) {
        return Err(format!("intervalle limité à {MAX_RANGE_DAYS} jours"));
    }
    let size = p.size.unwrap_or(50).clamp(1, MAX_SIZE);
    Ok(BoundedSearch {
        index,
        body: json!({
            "size": size,
            "timeout": "5s",
            "terminate_after": 100_000,
            "track_total_hits": 10_000,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": from.to_rfc3339(), "lte": to.to_rfc3339()}}},
                {"simple_query_string": {
                    "query": q,
                    "default_operator": "and",
                    "analyze_wildcard": false,
                    // opérateurs autorisés : ET, OU, NON, phrases, parenthèses
                    "flags": "AND|OR|NOT|PHRASE|PRECEDENCE|ESCAPE|WHITESPACE"
                }}
            ]}}
        }),
    })
}

/// Plan de recherche proposé par l'assistant (lot 12b), tel que renvoyé par
/// siem-ai. Revalidé ici : siem-api ne fait confiance qu'à sa propre liste
/// autorisée et construit lui-même la requête.
#[derive(Debug, Deserialize)]
pub struct SearchPlan {
    pub target: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub filters: Vec<PlanFilter>,
    pub hours: i64,
}

#[derive(Debug, Deserialize)]
pub struct PlanFilter {
    pub field: String,
    pub value: String,
}

/// Champs filtrables par cible (même liste que siem-ai)
fn plan_fields(target: &str) -> Option<&'static [&'static str]> {
    match target {
        "events" => Some(&[
            "source.ip",
            "destination.ip",
            "user.name",
            "host.name",
            "event.outcome",
            "event.category",
            "event.module",
        ]),
        "alerts" => Some(&[
            "source.ip",
            "destination.ip",
            "user.name",
            "host.name",
            "threat.technique.id",
            "event.module",
        ]),
        _ => None,
    }
}

/// Recherche bornée construite à partir d'un plan : filtres `term` sur des
/// champs autorisés, mots-clés optionnels avec la syntaxe restreinte de
/// `bound`, fenêtre de 1 à 168 heures.
pub fn bound_plan(p: &SearchPlan, now: DateTime<Utc>) -> Result<BoundedSearch, String> {
    let fields = plan_fields(&p.target).ok_or_else(|| format!("cible inconnue : {}", p.target))?;
    if !(1..=168).contains(&p.hours) {
        return Err("fenêtre limitée à 1 à 168 heures".into());
    }
    if p.filters.len() > 4 {
        return Err("4 filtres au plus".into());
    }
    let mut filter = vec![json!({"range": {"@timestamp": {
        "gte": (now - Duration::hours(p.hours)).to_rfc3339(), "lte": now.to_rfc3339()}}})];
    for f in &p.filters {
        if !fields.contains(&f.field.as_str()) {
            return Err(format!("champ non autorisé : {}", f.field));
        }
        let v = f.value.trim();
        if v.is_empty() || v.chars().count() > 128 {
            return Err(format!("valeur invalide pour {}", f.field));
        }
        if f.field.ends_with(".ip") && v.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("adresse IP invalide : {v}"));
        }
        filter.push(json!({"term": {f.field.as_str(): v}}));
    }
    let text = p.text.trim();
    if text.chars().count() > 200 || text.contains(['*', '?', '~', '/', '\\']) {
        return Err("mots-clés invalides".into());
    }
    if !text.is_empty() {
        filter.push(json!({"simple_query_string": {
            "query": text, "default_operator": "and", "analyze_wildcard": false,
            "flags": "AND|OR|NOT|PHRASE|PRECEDENCE|ESCAPE|WHITESPACE"}}));
    } else if p.filters.is_empty() {
        return Err("plan vide : ni filtre ni mot-clé".into());
    }
    Ok(BoundedSearch {
        index: if p.target == "alerts" {
            "siem-alerts-*"
        } else {
            "siem-events-*"
        },
        body: json!({
            "size": 50, "timeout": "5s", "terminate_after": 100_000, "track_total_hits": 10_000,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"filter": filter}}
        }),
    })
}

impl OpenSearch {
    pub fn new(url: &str, user: &str, password: &str, ca_pem: Option<&[u8]>) -> Result<Self> {
        let mut b = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15));
        if let Some(pem) = ca_pem {
            b = b.tls_certs_only([reqwest::Certificate::from_pem(pem)?]);
        }
        Ok(OpenSearch {
            http: b.build()?,
            url: url.trim_end_matches('/').into(),
            user: user.into(),
            password: password.into(),
        })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let resp = self
            .http
            .post(format!("{}{path}", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .json(body)
            .send()
            .await
            .context("OpenSearch injoignable")?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "OpenSearch : HTTP {status} {}",
                v["error"]["reason"].as_str().unwrap_or_default()
            );
        }
        Ok(v)
    }

    /// Résultats (`_source` et total) d'une recherche bornée
    pub async fn search(&self, s: &BoundedSearch) -> Result<Value> {
        let v = self
            .post(
                &format!(
                    "/{}/_search?ignore_unavailable=true&allow_no_indices=true",
                    s.index
                ),
                &s.body,
            )
            .await?;
        Ok(json!({
            "total": v["hits"]["total"]["value"],
            "timed_out": v["timed_out"],
            "hits": v["hits"]["hits"].as_array().map(|h| h.iter().map(|x| x["_source"].clone()).collect::<Vec<_>>()).unwrap_or_default(),
        }))
    }

    /// Réponse brute (hits et agrégations) d'une recherche bornée : réservée aux
    /// modules qui construisent eux-mêmes leur requête et filtrent la sortie (lot 15)
    pub async fn search_raw(&self, s: &BoundedSearch) -> Result<Value> {
        self.post(
            &format!(
                "/{}/_search?ignore_unavailable=true&allow_no_indices=true",
                s.index
            ),
            &s.body,
        )
        .await
    }

    /// Événement par identifiant (7 derniers jours, preuve d'incident) : (index, _source)
    pub async fn event_by_id(&self, id: &str) -> Result<Option<(String, Value)>> {
        let v = self
            .post(
                "/siem-events-*/_search?ignore_unavailable=true&allow_no_indices=true",
                &json!({"size": 1, "query": {"bool": {"filter": [
                    {"ids": {"values": [id]}},
                    {"range": {"@timestamp": {"gte": "now-7d"}}}
                ]}}}),
            )
            .await?;
        Ok(v["hits"]["hits"].get(0).map(|h| {
            (
                h["_index"].as_str().unwrap_or_default().to_owned(),
                h["_source"].clone(),
            )
        }))
    }

    /// Document complet d'une alerte
    pub async fn alert(&self, st: &AlertState) -> Result<Option<Value>> {
        let v = self
            .post(
                &format!("/{}/_search", st.os_index),
                &json!({"size": 1, "query": {"ids": {"values": [st.alert_id.to_string()]}}}),
            )
            .await?;
        Ok(v["hits"]["hits"].get(0).map(|h| h["_source"].clone()))
    }

    /// Recopie le statut de travail dans le document d'alerte (au mieux)
    pub async fn copy_workflow(&self, st: &AlertState) -> Result<()> {
        self.post(
            &format!("/{}/_update/{}", st.os_index, st.alert_id),
            &json!({"doc": {"siem": {"workflow": {
                "status": st.status, "verdict": st.verdict, "assignee": st.assignee,
                "version": st.version, "updated_at": st.updated_at
            }}}}),
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(q: &str) -> SearchParams {
        SearchParams {
            q: q.into(),
            target: None,
            from: None,
            to: None,
            size: None,
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
            .unwrap()
            .into()
    }

    #[test]
    fn defaults_are_bounded() {
        let b = bound(&params("source.ip:203.0.113.77"), now()).unwrap();
        assert_eq!(b.index, "siem-events-*");
        assert_eq!(b.body["size"], 50);
        assert_eq!(b.body["timeout"], "5s");
        let range = &b.body["query"]["bool"]["filter"][0]["range"]["@timestamp"];
        assert_eq!(range["gte"], "2026-12-18T12:00:00+00:00");
        let sqs = &b.body["query"]["bool"]["filter"][1]["simple_query_string"];
        assert_eq!(sqs["analyze_wildcard"], false);
        // pas de PREFIX, FUZZY, REGEXP...
        let flags = sqs["flags"].as_str().unwrap();
        assert!(!flags.contains("PREFIX") && !flags.contains("FUZZY") && !flags.contains("ALL"));
    }

    #[test]
    fn limits_are_enforced() {
        let mut p = params("x");
        p.size = Some(10_000);
        assert_eq!(bound(&p, now()).unwrap().body["size"], MAX_SIZE);
        let mut p = params("x");
        p.from = Some(now() - Duration::days(30));
        assert!(bound(&p, now()).unwrap_err().contains("7 jours"));
        let mut p = params("x");
        p.from = Some(now());
        p.to = Some(now() - Duration::hours(1));
        assert!(bound(&p, now()).is_err());
        assert!(bound(&params(""), now()).is_err());
        assert!(bound(&params(&"a".repeat(MAX_QUERY_LEN + 1)), now()).is_err());
        let mut p = params("x");
        p.target = Some("siem-audit".into());
        assert!(bound(&p, now()).unwrap_err().contains("cible inconnue"));
        let mut p = params("x");
        p.target = Some("alerts".into());
        assert_eq!(bound(&p, now()).unwrap().index, "siem-alerts-*");
    }

    fn plan(target: &str, text: &str, filters: &[(&str, &str)], hours: i64) -> SearchPlan {
        SearchPlan {
            target: target.into(),
            text: text.into(),
            filters: filters
                .iter()
                .map(|(f, v)| PlanFilter {
                    field: (*f).into(),
                    value: (*v).into(),
                })
                .collect(),
            hours,
        }
    }

    #[test]
    fn plans_become_bounded_term_queries() {
        let b = bound_plan(
            &plan(
                "events",
                "ssh",
                &[("source.ip", "198.51.100.23"), ("event.outcome", "failure")],
                6,
            ),
            now(),
        )
        .unwrap();
        assert_eq!(b.index, "siem-events-*");
        let f = b.body["query"]["bool"]["filter"].as_array().unwrap();
        assert_eq!(
            f[0]["range"]["@timestamp"]["gte"],
            "2026-12-19T06:00:00+00:00"
        );
        assert_eq!(f[1]["term"]["source.ip"], "198.51.100.23");
        assert_eq!(f[3]["simple_query_string"]["analyze_wildcard"], false);
        assert_eq!(b.body["size"], 50);
    }

    #[test]
    fn plans_outside_the_allowlist_are_refused() {
        let cases = [
            plan("siem-audit", "x", &[], 24),
            plan("events", "x", &[], 0),
            plan("events", "x", &[], 169),
            plan("events", "", &[("message", "x")], 24),
            plan("events", "", &[("threat.technique.id", "T1110")], 24),
            plan("events", "", &[("source.ip", "pas-une-ip")], 24),
            plan("events", "adm*", &[], 24),
            plan("events", "", &[], 24),
        ];
        for p in &cases {
            assert!(bound_plan(p, now()).is_err(), "{p:?}");
        }
        let b = bound_plan(
            &plan("alerts", "", &[("threat.technique.id", "T1110")], 24),
            now(),
        );
        assert_eq!(b.unwrap().index, "siem-alerts-*");
    }
}
