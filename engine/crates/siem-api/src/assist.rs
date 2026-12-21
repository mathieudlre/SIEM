//! Assistant SOC (lot 12, ADR-0009).
//!
//! siem-api reste le seul point d'entrée humain :
//! - il construit lui-même le contexte avec ses OUTILS EN LECTURE SEULE (l'alerte
//!   et son événement source, ou l'incident, ses alertes et sa timeline) ; le
//!   modèle ne choisit ni ne lance aucune requête ;
//! - il l'envoie à siem-ai par TLS mutuel, qui appelle le modèle local et
//!   vérifie la réponse (schéma, citations, ancrage des entités) ;
//! - il trace chaque analyse (table `ai_analysis`, en ajout seul) et la journalise
//!   dans l'audit chaîné ; il n'agit JAMAIS sur son contenu : aucun statut, aucun
//!   verdict, aucune action SOAR ne découle d'une réponse de l'IA ;
//! - quota par compte (`AI_MAX_PER_MINUTE`) : au-delà, 429.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use siem_auth::users::Role;
use sqlx::{PgPool, Row};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;
use uuid::Uuid;

use crate::db;
use crate::incident_db as idb;
use crate::search;
use crate::web::{AppState, audit, csrf, db_error, error, require};

/// Alertes et entrées de timeline d'un incident passées au modèle, au plus
const MAX_INCIDENT_ALERTS: usize = 20;
const MAX_TIMELINE: usize = 50;

/// Fenêtre glissante d'une minute par compte
pub struct Limiter {
    per_minute: usize,
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Limiter {
    pub fn new(per_minute: usize) -> Self {
        Limiter {
            per_minute,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Vrai si `user` peut lancer une analyse à `now` (et la compte)
    pub fn allow(&self, user: &str, now: Instant) -> bool {
        let mut hits = self.hits.lock().unwrap_or_else(|p| p.into_inner());
        let q = hits.entry(user.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() >= self.per_minute {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct AssistClient {
    client: reqwest::Client,
    url: String,
    pub limiter: Limiter,
}

impl AssistClient {
    pub fn new(client: reqwest::Client, url: &str, per_minute: usize) -> Self {
        AssistClient {
            client,
            url: url.trim_end_matches('/').to_owned(),
            limiter: Limiter::new(per_minute),
        }
    }

    async fn analyze(&self, kind: &str, context: &Value) -> Result<Value, String> {
        self.call("/v1/analyze", &json!({"kind": kind, "context": context}))
            .await
    }

    async fn search_plan(&self, question: &str) -> Result<Value, String> {
        self.call("/v1/search-plan", &json!({"question": question}))
            .await
    }

    async fn call(&self, path: &str, body: &Value) -> Result<Value, String> {
        let r = self
            .client
            .post(format!("{}{path}", self.url))
            .timeout(Duration::from_secs(300))
            .json(body)
            .send()
            .await
            .map_err(|e| format!("siem-ai injoignable : {e}"))?;
        let status = r.status();
        let body: Value = r
            .json()
            .await
            .map_err(|e| format!("réponse de siem-ai illisible : {e}"))?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(format!(
                "siem-ai : HTTP {} ({})",
                status.as_u16(),
                body["error"].as_str().unwrap_or("")
            ))
        }
    }
}

/// Analyse tracée (ajout seul) ; renvoie son identifiant
async fn store(
    pool: &PgPool,
    actor: &str,
    kind: &str,
    target: Uuid,
    r: &Value,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ai_analysis (id, actor, kind, target_id, provider, prompt_version, status, \
         reason, context_ids, output, issues, latency_ms, prompt_tokens, completion_tokens) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(actor)
    .bind(kind)
    .bind(target)
    .bind(r["provider"].as_str().unwrap_or("inconnu"))
    .bind(r["prompt_version"].as_str().unwrap_or(""))
    .bind(r["status"].as_str().unwrap_or("error"))
    .bind(r["reason"].as_str())
    .bind(r["context_ids"].clone())
    .bind(r.get("output").filter(|v| !v.is_null()).cloned())
    .bind(r["issues"].clone())
    .bind(r["latency_ms"].as_i64().unwrap_or(0) as i32)
    .bind(r["usage"]["prompt_tokens"].as_i64().unwrap_or(0) as i32)
    .bind(r["usage"]["completion_tokens"].as_i64().unwrap_or(0) as i32)
    .execute(pool)
    .await?;
    Ok(id)
}

async fn run(
    st: &AppState,
    headers: &HeaderMap,
    kind: &str,
    target: Uuid,
    route: &str,
    context: impl std::future::Future<Output = Result<Value, Response>>,
) -> Response {
    if let Err(r) = csrf(headers) {
        return r;
    }
    let user = match require(st, headers, Role::Analyst, route).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(ai) = st.assist.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "assistant désactivé (profil Compose « ai »)",
        );
    };
    if !ai.limiter.allow(&user.name, Instant::now()) {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "quota d'analyses atteint, réessayer dans une minute",
        );
    }
    let context = match context.await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let result = match ai.analyze(kind, &context).await {
        Ok(v) => v,
        Err(e) => {
            warn!("{e}");
            json!({"status": "error", "reason": e, "provider": "siem-ai", "context_ids": [], "issues": []})
        }
    };
    let id = match store(&st.db, &user.name, kind, target, &result).await {
        Ok(id) => id,
        Err(e) => return db_error(db::Error::Db(e.into())),
    };
    let status = result["status"].as_str().unwrap_or("error");
    audit(
        st,
        Entry::new(
            &user.name,
            ActorType::Human,
            "ai.analysis",
            if status == "error" {
                Outcome::Failure
            } else {
                Outcome::Success
            },
            (kind, &target.to_string()),
        )
        .details(json!({
            "analysis_id": id,
            "status": status,
            "provider": result["provider"],
            "prompt_version": result["prompt_version"],
            "context_ids": result["context_ids"],
        })),
    )
    .await;
    let mut body = result;
    body["id"] = json!(id);
    body["target_id"] = json!(target);
    body["generated_by_ai"] = json!(true);
    Json(body).into_response()
}

async fn alert_context(st: &AppState, id: Uuid) -> Result<Value, Response> {
    let state = match db::get_alert(&st.db, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return Err(error(StatusCode::NOT_FOUND, "alerte inconnue")),
        Err(e) => return Err(db_error(db::Error::Db(e))),
    };
    let alert = st.os.alert(&state).await.unwrap_or_else(|e| {
        warn!("lecture de l'alerte dans OpenSearch : {e:#}");
        None
    });
    Ok(json!({"state": state, "alert": alert}))
}

async fn incident_context(st: &AppState, id: Uuid) -> Result<Value, Response> {
    let inc = match idb::get(&st.db, id).await {
        Ok(Some(i)) => i,
        Ok(None) => return Err(error(StatusCode::NOT_FOUND, "incident inconnu")),
        Err(e) => return Err(db_error(e)),
    };
    let states = idb::alerts(&st.db, id).await.map_err(db_error)?;
    let mut alerts = Vec::new();
    for s in states.into_iter().take(MAX_INCIDENT_ALERTS) {
        let doc = st.os.alert(&s).await.unwrap_or(None);
        alerts.push(json!({"state": s, "alert": doc}));
    }
    let mut timeline = idb::timeline(&st.db, id).await.map_err(db_error)?;
    let skip = timeline.len().saturating_sub(MAX_TIMELINE);
    timeline.drain(..skip);
    Ok(json!({"incident": inc, "alerts": alerts, "timeline": timeline}))
}

pub async fn alert(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = alert_context(&st, id);
    run(
        &st,
        &headers,
        "alert",
        id,
        "POST /api/alerts/{id}/assist",
        ctx,
    )
    .await
}

pub async fn incident(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let ctx = incident_context(&st, id);
    run(
        &st,
        &headers,
        "incident",
        id,
        "POST /api/incidents/{id}/assist",
        ctx,
    )
    .await
}

/// Longueur maximale d'une question en langage naturel
const MAX_QUESTION: usize = 300;

#[derive(Deserialize)]
pub struct AskSearch {
    question: String,
}

/// Recherche en langage naturel (lot 12b) : le modèle propose un PLAN (cible,
/// filtres sur champs autorisés, fenêtre), vérifié par siem-ai puis REVALIDÉ
/// ici ; siem-api construit et lance lui-même la recherche bornée. Le plan est
/// renvoyé avec les résultats : l'analyste voit toujours ce qui a été cherché.
pub async fn search(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AskSearch>,
) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    let route = "POST /api/search/assist";
    let user = match require(&st, &headers, Role::Analyst, route).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let question = req.question.trim().to_owned();
    if question.is_empty() || question.chars().count() > MAX_QUESTION {
        return error(
            StatusCode::BAD_REQUEST,
            &format!("question vide ou trop longue ({MAX_QUESTION} caractères au plus)"),
        );
    }
    let Some(ai) = st.assist.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "assistant désactivé (profil Compose « ai »)",
        );
    };
    if !ai.limiter.allow(&user.name, Instant::now()) {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "quota d'analyses atteint, réessayer dans une minute",
        );
    }
    let mut result = match ai.search_plan(&question).await {
        Ok(v) => v,
        Err(e) => {
            warn!("{e}");
            json!({"status": "error", "reason": e, "provider": "siem-ai", "context_ids": [], "issues": []})
        }
    };
    let mut results = Value::Null;
    if result["status"] == "verified" {
        let checked = serde_json::from_value::<search::SearchPlan>(result["output"].clone())
            .map_err(|e| e.to_string())
            .and_then(|p| search::bound_plan(&p, chrono::Utc::now()));
        match checked {
            Ok(bounded) => {
                results = match st.os.search(&bounded).await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("recherche assistée : {e:#}");
                        json!({"error": "recherche indisponible"})
                    }
                }
            }
            Err(e) => {
                result["status"] = json!("rejected");
                result["reason"] = json!(format!("plan refusé par siem-api : {e}"));
            }
        }
    }
    let mut stored = result.clone();
    stored["output"] = json!({"question": question, "plan": result.get("output")});
    let id = match store(&st.db, &user.name, "search", Uuid::nil(), &stored).await {
        Ok(id) => id,
        Err(e) => return db_error(db::Error::Db(e.into())),
    };
    let status = result["status"].as_str().unwrap_or("error").to_owned();
    audit(
        &st,
        Entry::new(
            &user.name,
            ActorType::Human,
            "ai.search",
            if status == "error" {
                Outcome::Failure
            } else {
                Outcome::Success
            },
            ("search", &id.to_string()),
        )
        .details(json!({
            "analysis_id": id,
            "status": status,
            "provider": result["provider"],
            "prompt_version": result["prompt_version"],
            "total": results["total"],
        })),
    )
    .await;
    result["id"] = json!(id);
    result["question"] = json!(question);
    result["results"] = results;
    result["generated_by_ai"] = json!(true);
    Json(result).into_response()
}

#[derive(Deserialize)]
pub struct ListParams {
    target: Uuid,
}

/// Analyses déjà produites pour une alerte ou un incident (les 20 dernières)
pub async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<ListParams>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/ai/analyses").await {
        return r;
    }
    let rows = sqlx::query(
        "SELECT id, at, actor, kind, target_id, provider, prompt_version, status, reason, \
         context_ids, output, issues, latency_ms, prompt_tokens, completion_tokens \
         FROM ai_analysis WHERE target_id = $1 ORDER BY at DESC LIMIT 20",
    )
    .bind(p.target)
    .fetch_all(&st.db)
    .await;
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return db_error(db::Error::Db(e.into())),
    };
    let out: Result<Vec<Value>, sqlx::Error> = rows
        .iter()
        .map(|r| {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "at": r.try_get::<chrono::DateTime<chrono::Utc>, _>("at")?,
                "actor": r.try_get::<String, _>("actor")?,
                "kind": r.try_get::<String, _>("kind")?,
                "target_id": r.try_get::<Uuid, _>("target_id")?,
                "provider": r.try_get::<String, _>("provider")?,
                "prompt_version": r.try_get::<String, _>("prompt_version")?,
                "status": r.try_get::<String, _>("status")?,
                "reason": r.try_get::<Option<String>, _>("reason")?,
                "context_ids": r.try_get::<Value, _>("context_ids")?,
                "output": r.try_get::<Option<Value>, _>("output")?,
                "issues": r.try_get::<Value, _>("issues")?,
                "latency_ms": r.try_get::<i32, _>("latency_ms")?,
                "usage": {
                    "prompt_tokens": r.try_get::<i32, _>("prompt_tokens")?,
                    "completion_tokens": r.try_get::<i32, _>("completion_tokens")?,
                },
                "generated_by_ai": true,
            }))
        })
        .collect();
    match out {
        Ok(v) => Json(json!({"analyses": v})).into_response(),
        Err(e) => db_error(db::Error::Db(e.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_is_per_account_and_slides() {
        let l = Limiter::new(2);
        let t0 = Instant::now();
        assert!(l.allow("alice", t0));
        assert!(l.allow("alice", t0 + Duration::from_secs(1)));
        assert!(!l.allow("alice", t0 + Duration::from_secs(2)));
        assert!(l.allow("bob", t0 + Duration::from_secs(2)));
        // une minute après la première analyse, une place se libère
        assert!(l.allow("alice", t0 + Duration::from_secs(60)));
        assert!(!l.allow("alice", t0 + Duration::from_secs(60)));
    }

    /// Base : une analyse rejetée est tracée comme une vérifiée, puis figée
    #[tokio::test]
    async fn analyses_are_stored_and_append_only() {
        let Some(db) = crate::db::tests::TestDb::new().await else {
            return;
        };
        let target = Uuid::new_v4();
        let rejected = json!({"status": "rejected", "reason": "citation inexistante", "provider": "ollama:test",
            "prompt_version": "v1", "context_ids": ["alert:x"], "issues": [], "latency_ms": 1200,
            "usage": {"prompt_tokens": 300, "completion_tokens": 90}});
        let verified = json!({"status": "verified", "provider": "ollama:test", "prompt_version": "v1",
            "context_ids": ["alert:x"], "output": {"summary": "s", "facts": []}, "issues": ["fait retiré"],
            "latency_ms": 900, "usage": {}});
        let id = store(&db.pool, "alice", "alert", target, &rejected)
            .await
            .unwrap();
        store(&db.pool, "alice", "alert", target, &verified)
            .await
            .unwrap();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ai_analysis WHERE target_id = $1")
            .bind(target)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(n, 2);
        // recherche assistée (lot 12b) : sans cible, tracée de la même façon
        let search = json!({"status": "verified", "provider": "ollama:test", "prompt_version": "search-v1",
            "context_ids": [], "output": {"question": "q", "plan": {"target": "events"}}, "issues": [], "usage": {}});
        store(&db.pool, "alice", "search", Uuid::nil(), &search)
            .await
            .unwrap();
        assert!(
            store(&db.pool, "alice", "autre", target, &search)
                .await
                .is_err(),
            "type d'analyse inconnu accepté"
        );
        for sql in [
            "UPDATE ai_analysis SET status = 'verified' WHERE id = $1",
            "DELETE FROM ai_analysis WHERE id = $1",
        ] {
            let e = sqlx::query(sql).bind(id).execute(&db.pool).await;
            assert!(e.is_err(), "{sql} accepté");
        }
        db.drop().await;
    }
}
