//! Routes des incidents (lot 7). Lecture dès `viewer` ; création et travail sur
//! un incident (transition, assignation, rattachement, commentaire, tâche,
//! preuve) dès `analyst`. Toute requête POST exige l'en-tête anti-CSRF.

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use siem_auth::users::Role;
use tracing::warn;
use uuid::Uuid;

use crate::incident::{self, Severity, Status};
use crate::incident_db::{self as idb, NewEvidence, NewIncident};
use crate::web::{AppState, csrf, db_error, error, require};

/// Taille maximale d'une preuve de type fichier (avant encodage base64)
pub const MAX_EVIDENCE: usize = 1024 * 1024;

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
    limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/incidents").await {
        return r;
    }
    let status = match q.status.as_deref() {
        None | Some("") => None,
        Some(s) => match Status::parse(s) {
            Some(s) => Some(s),
            None => return error(StatusCode::BAD_REQUEST, "statut inconnu"),
        },
    };
    match idb::list(&st.db, status, q.limit.unwrap_or(50)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    title: String,
    #[serde(default)]
    description: String,
    severity: Severity,
    #[serde(default)]
    alert_ids: Vec<Uuid>,
}

pub async fn create(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<CreateBody>,
) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    let user = match require(&st, &headers, Role::Analyst, "POST /api/incidents").await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match idb::create(
        &st.db,
        &user.name,
        &NewIncident {
            title: &b.title,
            description: &b.description,
            severity: b.severity,
            alert_ids: &b.alert_ids,
            grouping_key: None,
        },
    )
    .await
    {
        Ok(i) => (StatusCode::CREATED, Json(i)).into_response(),
        Err(e) => db_error(e),
    }
}

/// Actions SOAR liées aux alertes de l'incident (au mieux : SOAR injoignable → liste vide)
async fn soar_actions(st: &AppState, alert_ids: &[String]) -> Vec<Value> {
    if alert_ids.is_empty() {
        return vec![];
    }
    match st.soar.list(None).await {
        Ok((s, Value::Array(list))) if s.is_success() => list
            .into_iter()
            .filter(|a| {
                a["alert"]["id"]
                    .as_str()
                    .is_some_and(|id| alert_ids.iter().any(|x| x == id))
            })
            .collect(),
        Ok(_) | Err(_) => {
            warn!("actions SOAR de l'incident : siem-soar injoignable ou réponse inattendue");
            vec![]
        }
    }
}

/// Incident complet : état, alertes, timeline, tâches, preuves, actions SOAR
async fn detail(st: &AppState, id: Uuid) -> Result<Value, Response> {
    let inc = match idb::get(&st.db, id).await {
        Ok(Some(i)) => i,
        Ok(None) => return Err(error(StatusCode::NOT_FOUND, "incident inconnu")),
        Err(e) => return Err(db_error(e)),
    };
    let alerts = idb::alerts(&st.db, id).await.map_err(db_error)?;
    let timeline = idb::timeline(&st.db, id).await.map_err(db_error)?;
    let tasks = idb::tasks(&st.db, id).await.map_err(db_error)?;
    let evidence = idb::evidence(&st.db, id).await.map_err(db_error)?;
    let ids: Vec<String> = alerts.iter().map(|a| a.alert_id.to_string()).collect();
    let actions = soar_actions(st, &ids).await;
    Ok(json!({
        "incident": inc,
        "alerts": alerts,
        "timeline": timeline,
        "tasks": tasks,
        "evidence": evidence,
        "actions": actions,
    }))
}

pub async fn show(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/incidents/{id}").await {
        return r;
    }
    match detail(&st, id).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

pub async fn report(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let user = match require(
        &st,
        &headers,
        Role::Viewer,
        "GET /api/incidents/{id}/report",
    )
    .await
    {
        Ok(u) => u,
        Err(r) => return r,
    };
    let d = match detail(&st, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let alerts: Vec<crate::db::AlertState> = idb::alerts(&st.db, id).await.unwrap_or_default();
    let empty = vec![];
    let arr = |k: &str| d[k].as_array().unwrap_or(&empty).clone();
    let (timeline, tasks, evidence, actions) = (
        arr("timeline"),
        arr("tasks"),
        arr("evidence"),
        arr("actions"),
    );
    let md = incident::report(&incident::ReportData {
        incident: &d["incident"],
        alerts: &alerts,
        timeline: &timeline,
        tasks: &tasks,
        evidence: &evidence,
        actions: &actions,
        generated_by: &user.name,
        generated_at: chrono::Utc::now(),
    });
    let mut resp = (StatusCode::OK, md).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"incident-{id}.md\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionBody {
    to: Status,
    reason: Option<String>,
    version: i32,
}

/// Routes POST de travail sur un incident : CSRF puis rôle `analyst`
async fn worker(st: &AppState, headers: &HeaderMap, route: &str) -> Result<String, Response> {
    csrf(headers)?;
    Ok(require(st, headers, Role::Analyst, route).await?.name)
}

pub async fn transition(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<TransitionBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/transition").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match idb::transition(&st.db, id, &actor, b.to, b.reason.as_deref(), b.version).await {
        Ok(i) => Json(i).into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignBody {
    assignee: Option<String>,
    version: i32,
}

pub async fn assign(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<AssignBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/assign").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(a) = &b.assignee
        && st.gate.directory().find(a).is_none()
    {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "compte inconnu ou désactivé",
        );
    }
    match idb::assign(&st.db, id, &actor, b.assignee.as_deref(), b.version).await {
        Ok(i) => Json(i).into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBody {
    alert_id: Uuid,
}

pub async fn attach(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<AlertBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/alerts").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match idb::attach(&st.db, id, &actor, b.alert_id).await {
        Ok(i) => Json(i).into_response(),
        Err(e) => db_error(e),
    }
}

pub async fn detach(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, alert_id)): Path<(Uuid, Uuid)>,
) -> Response {
    let actor = match worker(
        &st,
        &headers,
        "POST /api/incidents/{id}/alerts/{alert_id}/detach",
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return r,
    };
    match idb::detach(&st.db, id, &actor, alert_id).await {
        Ok(i) => Json(i).into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentBody {
    body: String,
}

pub async fn comment(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<CommentBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/comments").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match idb::comment(&st.db, id, &actor, &b.body).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBody {
    title: String,
    assignee: Option<String>,
}

pub async fn add_task(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<TaskBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/tasks").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(a) = &b.assignee
        && st.gate.directory().find(a).is_none()
    {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "compte inconnu ou désactivé",
        );
    }
    match idb::add_task(&st.db, id, &actor, &b.title, b.assignee.as_deref()).await {
        Ok(t) => (StatusCode::CREATED, Json(json!({"id": t}))).into_response(),
        Err(e) => db_error(e),
    }
}

pub async fn task_done(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, task)): Path<(Uuid, Uuid)>,
) -> Response {
    let actor = match worker(
        &st,
        &headers,
        "POST /api/incidents/{id}/tasks/{task_id}/done",
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return r,
    };
    match idb::task_done(&st.db, id, &actor, task).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBody {
    kind: String,
    name: String,
    #[serde(default)]
    description: String,
    /// kind = file : contenu encodé en base64 (1 Mio au plus une fois décodé)
    content_base64: Option<String>,
    /// kind = event : identifiant du document dans siem-events-*
    event_id: Option<String>,
}

pub async fn add_evidence(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<EvidenceBody>,
) -> Response {
    let actor = match worker(&st, &headers, "POST /api/incidents/{id}/evidence").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (location, content, sha) = match b.kind.as_str() {
        "file" => {
            let Some(b64) = &b.content_base64 else {
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "content_base64 obligatoire pour un fichier",
                );
            };
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                return error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "content_base64 : base64 invalide",
                );
            };
            if bytes.is_empty() || bytes.len() > MAX_EVIDENCE {
                return error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "fichier vide ou de plus de 1 Mio",
                );
            }
            let sha = hex(&Sha256::digest(&bytes));
            (None, Some(bytes), sha)
        }
        "event" => {
            let Some(eid) = b.event_id.as_deref().filter(|e| valid_doc_id(e)) else {
                return error(StatusCode::UNPROCESSABLE_ENTITY, "event_id invalide");
            };
            // l'empreinte porte sur le document tel qu'OpenSearch le rend maintenant
            match st.os.event_by_id(eid).await {
                Ok(Some((index, doc))) => {
                    let bytes = serde_json::to_vec(&doc).unwrap_or_default();
                    (
                        Some(format!("{index}/_doc/{eid}")),
                        Some(bytes.clone()),
                        hex(&Sha256::digest(&bytes)),
                    )
                }
                Ok(None) => {
                    return error(
                        StatusCode::NOT_FOUND,
                        "événement introuvable (7 derniers jours)",
                    );
                }
                Err(e) => {
                    warn!("preuve : lecture de l'événement : {e:#}");
                    return error(StatusCode::BAD_GATEWAY, "OpenSearch injoignable");
                }
            }
        }
        _ => return error(StatusCode::UNPROCESSABLE_ENTITY, "kind : file ou event"),
    };
    let size = content.as_ref().map(|c| c.len()).unwrap_or(0) as i32;
    match idb::add_evidence(
        &st.db,
        id,
        &actor,
        &NewEvidence {
            kind: &b.kind,
            name: &b.name,
            description: &b.description,
            location: location.as_deref(),
            content: content.as_deref(),
            size,
            sha256: &sha,
        },
    )
    .await
    {
        Ok(e) => (
            StatusCode::CREATED,
            Json(json!({"id": e, "sha256": sha, "size": size})),
        )
            .into_response(),
        Err(e) => db_error(e),
    }
}

/// Téléchargement d'une preuve : toujours en pièce jointe, jamais interprétée
pub async fn get_evidence(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, eid)): Path<(Uuid, Uuid)>,
) -> Response {
    if let Err(r) = require(
        &st,
        &headers,
        Role::Viewer,
        "GET /api/incidents/{id}/evidence/{evidence_id}",
    )
    .await
    {
        return r;
    }
    match idb::evidence_content(&st.db, id, eid).await {
        Ok(Some((name, content, sha))) => {
            let mut resp = Response::new(Body::from(content));
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            let safe: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            // ni chemin relatif ni fichier caché
            let safe = match safe.trim_start_matches('.') {
                "" => "preuve".to_owned(),
                s => s.to_owned(),
            };
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            if let Ok(v) = HeaderValue::from_str(&sha) {
                h.insert("x-evidence-sha256", v);
            }
            resp
        }
        Ok(None) => error(StatusCode::NOT_FOUND, "preuve inconnue ou sans contenu"),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
pub struct MetricsQuery {
    days: Option<i64>,
}

pub async fn metrics(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<MetricsQuery>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/incidents/metrics").await {
        return r;
    }
    match idb::metrics(&st.db, q.days.unwrap_or(30)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(e),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Identifiant de document OpenSearch : caractères sûrs seulement
fn valid_doc_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_ids_are_restricted() {
        assert!(valid_doc_id(&"a1".repeat(32)));
        assert!(!valid_doc_id("../_search"));
        assert!(!valid_doc_id("a b"));
        assert!(!valid_doc_id(""));
    }
}
