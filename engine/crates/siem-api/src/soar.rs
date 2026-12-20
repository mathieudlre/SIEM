//! Décisions de réponse (SOAR) passant par siem-api (lot 6b, ADR-0005).
//!
//! L'analyste s'authentifie ici (compte nominatif, rôle `responder` et plus) ;
//! la DEMANDE est inscrite dans le journal d'audit en base AVANT d'appeler le
//! SOAR (pas de décision sans trace), puis le résultat. Le SOAR n'est joignable
//! qu'en TLS mutuel avec le certificat de siem-api, et c'est lui qui applique
//! le mode effectif, l'expiration et la règle des quatre yeux.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use siem_auth::users::Role;
use tracing::warn;

use crate::db;
use crate::web::{AppState, csrf, error, require};

/// Client de l'API interne de siem-soar
pub struct SoarClient {
    client: reqwest::Client,
    url: String,
}

impl SoarClient {
    pub fn new(client: reqwest::Client, url: &str) -> Self {
        SoarClient {
            client,
            url: url.trim_end_matches('/').to_owned(),
        }
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<(StatusCode, Value), String> {
        let resp = req.send().await.map_err(|e| {
            warn!("siem-soar injoignable : {e:#}");
            "siem-soar injoignable".to_owned()
        })?;
        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let body = resp.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    pub async fn list(&self, status: Option<&str>) -> Result<(StatusCode, Value), String> {
        let mut req = self.client.get(format!("{}/v1/actions", self.url));
        if let Some(s) = status {
            req = req.query(&[("status", s)]);
        }
        self.call(req).await
    }

    pub async fn get(&self, id: &str) -> Result<(StatusCode, Value), String> {
        self.call(
            self.client
                .get(format!("{}/v1/actions/{}", self.url, enc(id))),
        )
        .await
    }

    pub async fn decide(
        &self,
        id: &str,
        verb: &str,
        actor: &str,
    ) -> Result<(StatusCode, Value), String> {
        self.call(
            self.client
                .post(format!("{}/v1/actions/{}/{verb}", self.url, enc(id)))
                .json(&json!({"actor": actor})),
        )
        .await
    }
}

/// Identifiant d'action placé dans un chemin : caractères sûrs seulement
fn enc(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && enc(id) == id
}

fn relay(r: Result<(StatusCode, Value), String>) -> Response {
    match r {
        Ok((s, body)) if s.is_success() => (StatusCode::OK, Json(body)).into_response(),
        Ok((s, body)) if s == StatusCode::NOT_FOUND || s == StatusCode::CONFLICT => {
            (s, Json(body)).into_response()
        }
        Ok((s, body)) => {
            warn!(status = %s, "réponse inattendue de siem-soar : {body}");
            error(StatusCode::BAD_GATEWAY, "siem-soar a refusé la requête")
        }
        Err(m) => error(StatusCode::BAD_GATEWAY, &m),
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
}

pub async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/actions").await {
        return r;
    }
    let status = q.status.filter(|s| !s.is_empty());
    if let Some(s) = &status
        && !s.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    {
        return error(StatusCode::BAD_REQUEST, "statut invalide");
    }
    relay(st.soar.list(status.as_deref()).await)
}

pub async fn show(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/actions/{id}").await {
        return r;
    }
    if !valid_id(&id) {
        return error(StatusCode::NOT_FOUND, "action inconnue");
    }
    relay(st.soar.get(&id).await)
}

pub async fn decide(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path((id, verb)): Path<(String, String)>,
) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    if !matches!(verb.as_str(), "approve" | "reject" | "rollback") {
        return error(StatusCode::NOT_FOUND, "décision inconnue");
    }
    let user = match require(
        &st,
        &headers,
        Role::Responder,
        "POST /api/actions/{id}/{verb}",
    )
    .await
    {
        Ok(u) => u,
        Err(r) => return r,
    };
    if !valid_id(&id) {
        return error(StatusCode::NOT_FOUND, "action inconnue");
    }
    let action = format!("soar.{verb}");
    // Demande journalisée AVANT d'agir : pas de décision sans trace
    let request = Entry::new(
        &user.name,
        ActorType::Human,
        &format!("{action}.request"),
        Outcome::Success,
        ("soar_action", &id),
    )
    .details(json!({"role": user.role.as_str()}));
    if db::audit(&st.db, request).await.is_err() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "journal d'audit indisponible : décision non prise",
        );
    }
    let result = st.soar.decide(&id, &verb, &user.name).await;
    let (outcome, details) = match &result {
        Ok((s, body)) if s.is_success() => (
            Outcome::Success,
            json!({
                "status": body["status"],
                "approvals": body["approvals"].as_array().map(|a| a.len()),
                "required_approvals": body["required_approvals"],
            }),
        ),
        Ok((s, body)) => (
            Outcome::Failure,
            json!({"http": s.as_u16(), "error": body["error"]}),
        ),
        Err(m) => (Outcome::Failure, json!({"error": m})),
    };
    crate::web::audit(
        &st,
        Entry::new(
            &user.name,
            ActorType::Human,
            &action,
            outcome,
            ("soar_action", &id),
        )
        .details(details),
    )
    .await;
    relay(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_ids_are_restricted_before_reaching_a_path() {
        assert!(valid_id("2f1c9e2a-0b7e-4c1e-9b1a-1f2e3d4c5b6a"));
        assert!(!valid_id("../_cluster"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id(""));
        assert!(!valid_id(&"a".repeat(129)));
        assert_eq!(enc("a/../b?c"), "abc");
    }
}
