//! API interne de siem-soar (port 9102, lot 6b, ADR-0005).
//!
//! Plus aucun humain ne parle directement au SOAR : l'API n'est servie qu'en
//! HTTPS à TLS mutuel, et seule l'identité `siem-api` (certificat de la CA du
//! lab, nom dans le `subjectAltName`) peut ouvrir une connexion
//! (`siem_auth::serve::serve_mtls`).
//!
//! `siem-api` authentifie l'analyste, vérifie son rôle (`responder` et plus),
//! journalise la DEMANDE dans PostgreSQL, puis transmet la décision ici avec le
//! nom du compte (`actor`). Le SOAR applique ses propres règles : mode effectif,
//! expiration, quatre yeux (deux noms distincts pour une action sensible).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::soar::Soar;

#[derive(Clone)]
pub struct ApiState {
    pub soar: Arc<Soar>,
}

fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
}

async fn list(State(st): State<ApiState>, Query(q): Query<ListQuery>) -> Response {
    match st.soar.store.list(q.status.as_deref(), 100).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn show(State(st): State<ApiState>, Path(id): Path<String>) -> Response {
    match st.soar.store.get(&id).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "action inconnue"),
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct Decision {
    /// Compte nominatif authentifié par siem-api
    actor: String,
}

async fn decide(
    State(st): State<ApiState>,
    Path((id, verb)): Path<(String, String)>,
    Json(d): Json<Decision>,
) -> Response {
    if !matches!(verb.as_str(), "approve" | "reject" | "rollback") {
        return error(StatusCode::NOT_FOUND, "décision inconnue");
    }
    // nom vérifié une seconde fois : il est inscrit dans l'historique de l'action
    if !siem_auth::users::valid_name(&d.actor) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "nom de compte invalide");
    }
    let result = match verb.as_str() {
        "approve" => st.soar.approve(&id, &d.actor).await,
        "reject" => st.soar.reject(&id, &d.actor).await,
        _ => st.soar.rollback(&id, &d.actor).await,
    };
    match result {
        Ok(r) => Json(r).into_response(),
        Err(e) => error(StatusCode::CONFLICT, &format!("{e:#}")),
    }
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/actions", get(list))
        .route("/v1/actions/{id}", get(show))
        .route("/v1/actions/{id}/{verb}", post(decide))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditSink;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// API devant un faux OpenSearch (journal des actions vide)
    async fn lab() -> (ApiState, MockServer) {
        let os = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex("_search$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hits": {"hits": []}})))
            .mount(&os)
            .await;
        Mock::given(method("GET"))
            .and(path_regex("/_doc/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&os)
            .await;
        let soar = Arc::new(Soar {
            playbooks: vec![],
            max_mode: crate::playbook::Mode::Approval,
            approval_ttl: chrono::Duration::hours(1),
            store: crate::backends::Store::new(&os.uri(), "u", "p", None, false).unwrap(),
            agents: Default::default(),
            lock: tokio::sync::Mutex::new(()),
            audit: Arc::new(AuditSink::memory()),
        });
        (ApiState { soar }, os)
    }

    async fn send(st: &ApiState, req: Request<Body>) -> (StatusCode, String) {
        let resp = router(st.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn decision(uri: &str, body: &str) -> Request<Body> {
        Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn lists_and_shows_actions() {
        let (st, _os) = lab().await;
        let (s, body) = send(
            &st,
            Request::get("/v1/actions").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, "[]");
        let (s, _) = send(
            &st,
            Request::get("/v1/actions/x").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn decisions_need_a_valid_actor_and_a_known_verb() {
        let (st, _os) = lab().await;
        // sans corps JSON : refusé par axum
        let (s, _) = send(
            &st,
            Request::post("/v1/actions/x/approve")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(s.is_client_error());
        // nom de compte invalide (injection dans l'historique)
        let (s, _) = send(
            &st,
            decision("/v1/actions/x/approve", r#"{"actor":"a b\n"}"#),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        // verbe inconnu
        let (s, _) = send(
            &st,
            decision("/v1/actions/x/execute", r#"{"actor":"rita"}"#),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // action inconnue : 409 avec le message du SOAR
        let (s, body) = send(
            &st,
            decision("/v1/actions/x/approve", r#"{"actor":"rita"}"#),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{body}");
    }
}
