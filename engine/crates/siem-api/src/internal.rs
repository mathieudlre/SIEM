//! Écoute interne de siem-api (port 9106, lot 6b) : HTTPS à TLS mutuel, seule
//! l'identité `siem-soar` est admise (`siem_auth::serve::serve_mtls`).
//!
//! `POST /internal/audit` : faits de service du SOAR (proposition, exécution
//! automatique, expiration) chaînés dans le journal d'audit en base. L'acteur
//! est IMPOSÉ ici (`siem-soar`, type service) : un SOAR compromis ne peut pas
//! écrire au nom d'un analyste, ni sous un autre type d'objet.

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use sqlx::PgPool;
use tracing::error;

use crate::db;

/// Taille maximale d'un fait transmis (les détails restent courts)
const MAX_BODY: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFact {
    action: String,
    outcome: Outcome,
    object_type: String,
    object_id: String,
    #[serde(default)]
    details: Value,
}

/// Contrôle d'un fait du SOAR ; renvoie l'entrée à chaîner
pub fn entry(f: ServiceFact) -> Result<Entry, &'static str> {
    let short =
        |s: &str, n: usize| !s.is_empty() && s.len() <= n && !s.chars().any(char::is_control);
    if !f.action.starts_with("soar.") || !short(&f.action, 64) {
        return Err("action hors du domaine soar.*");
    }
    if f.object_type != "soar_action" {
        return Err("type d'objet refusé");
    }
    if !short(&f.object_id, 128) {
        return Err("identifiant d'objet invalide");
    }
    if !(f.details.is_object() || f.details.is_null()) {
        return Err("détails : objet JSON attendu");
    }
    Ok(Entry::new(
        "siem-soar",
        ActorType::Service,
        &f.action,
        f.outcome,
        ("soar_action", &f.object_id),
    )
    .details(if f.details.is_null() {
        json!({})
    } else {
        f.details
    }))
}

async fn audit(State(db): State<PgPool>, Json(f): Json<ServiceFact>) -> Response {
    let e = match entry(f) {
        Ok(e) => e,
        Err(m) => {
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": m}))).into_response();
        }
    };
    match db::audit(&db, e).await {
        Ok(()) => StatusCode::CREATED.into_response(),
        Err(e) => {
            error!("journal d'audit (fait du SOAR) : {e:#}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "journal d'audit indisponible"})),
            )
                .into_response()
        }
    }
}

pub fn router(db: PgPool) -> Router {
    Router::new()
        .route("/internal/audit", post(audit))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(v: Value) -> Result<Entry, &'static str> {
        entry(serde_json::from_value(v).unwrap())
    }

    #[test]
    fn the_actor_is_always_the_soar_service() {
        let e = fact(json!({"action": "soar.proposed", "outcome": "success", "object_type": "soar_action", "object_id": "a1", "details": {"mode": "approval"}})).unwrap();
        assert_eq!(e.actor, "siem-soar");
        assert_eq!(e.actor_type, ActorType::Service);
        assert_eq!(e.details["mode"], "approval");
        // un champ « actor » est refusé, pas ignoré
        assert!(
            serde_json::from_value::<ServiceFact>(json!({"actor": "alice", "action": "soar.approve", "outcome": "success", "object_type": "soar_action", "object_id": "a1"}))
                .is_err()
        );
    }

    #[test]
    fn facts_outside_the_soar_domain_are_refused() {
        let base = |action: &str, ty: &str, id: &str| {
            fact(
                json!({"action": action, "outcome": "success", "object_type": ty, "object_id": id}),
            )
        };
        assert!(base("alert.transition", "soar_action", "a1").is_err());
        assert!(base("soar.approve", "alert", "a1").is_err());
        assert!(base("soar.approve", "soar_action", "").is_err());
        assert!(base("soar.approve", "soar_action", "a\nb").is_err());
        assert!(base("soar.approve", "soar_action", "a1").is_ok());
        assert!(fact(json!({"action": "soar.x", "outcome": "success", "object_type": "soar_action", "object_id": "a", "details": [1]})).is_err());
    }
}
