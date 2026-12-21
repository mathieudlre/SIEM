//! API REST et interface de triage de siem-api (lot 6, ADR-0005).
//!
//! - Identité : comptes nominatifs (siem-auth, même fichier que siem-soar) ;
//!   jeton d'API (`Bearer`) ou cookie de session.
//! - Rôles : lecture dès `viewer` ; triage (statut, verdict, assignation) dès
//!   `analyst` ; vérification du journal d'audit pour `admin`.
//! - Anti-CSRF : en-tête `X-SIEM-Request` exigé sur toute requête POST de l'API.
//! - Interface : HTML et JavaScript servis comme fichiers ; la politique CSP
//!   interdit tout script en ligne (`script-src 'self'`).
//! - Contrat : `openapi.json` décrit chaque route (vérifié par les tests).

use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use metrics::counter;
use serde::Deserialize;
use serde_json::json;
use siem_audit::{ActorType, Entry, Outcome};
use siem_auth::gate::{CLEAR_COOKIE, Gate, Login, clean_name};
use siem_auth::users::{Role, User};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{error, warn};
use uuid::Uuid;

use crate::db::{self, AlertState};
use crate::search::{self, OpenSearch, SearchParams};
use crate::workflow::{Status, Verdict};

pub const OPENAPI: &str = include_str!("../openapi.json");
const INDEX_HTML: &str = include_str!("../static/index.html");
const LOGIN_HTML: &str = include_str!("../static/login.html");
const APP_JS: &str = include_str!("../static/app.js");
const APP_CSS: &str = include_str!("../static/app.css");

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub gate: Arc<Gate>,
    pub os: Arc<OpenSearch>,
    /// API interne de siem-soar (TLS mutuel)
    pub soar: Arc<crate::soar::SoarClient>,
    /// Assistant SOC (lot 12) : absent si `AI_URL` est vide
    pub assist: Option<Arc<crate::assist::AssistClient>>,
    /// Inventaire des actifs (lot 13b) : criticité dans la priorisation
    pub assets: Arc<crate::assets::Inventory>,
}

pub(crate) fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

fn cookies(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
}

fn identify(st: &AppState, headers: &HeaderMap) -> Option<User> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    st.gate.identify(authorization, cookies(headers))
}

/// Fait isolé dans le journal d'audit ; un échec est compté et journalisé
pub(crate) async fn audit(st: &AppState, entry: Entry) {
    if let Err(e) = db::audit(&st.db, entry).await {
        counter!("siem_audit_write_errors_total").increment(1);
        error!("journal d'audit : {e:#}");
    }
}

/// Utilisateur authentifié ayant au moins `role` ; sinon 401, ou 403 journalisé
pub(crate) async fn require(
    st: &AppState,
    headers: &HeaderMap,
    role: Role,
    route: &str,
) -> Result<User, Response> {
    let Some(user) = identify(st, headers) else {
        return Err(error(StatusCode::UNAUTHORIZED, "authentification requise"));
    };
    if !user.role.allows(role) {
        audit(
            st,
            Entry::new(
                &user.name,
                ActorType::Human,
                "authz.denied",
                Outcome::Denied,
                ("route", route),
            )
            .details(json!({"role": user.role.as_str(), "required": role.as_str()})),
        )
        .await;
        return Err(error(
            StatusCode::FORBIDDEN,
            &format!(
                "rôle {} insuffisant : {} requis",
                user.role.as_str(),
                role.as_str()
            ),
        ));
    }
    Ok(user)
}

#[allow(clippy::result_large_err)]
pub(crate) fn csrf(headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key("x-siem-request") {
        Ok(())
    } else {
        Err(error(
            StatusCode::FORBIDDEN,
            "en-tête X-SIEM-Request manquant (protection CSRF)",
        ))
    }
}

pub(crate) fn db_error(e: db::Error) -> Response {
    match e {
        db::Error::NotFound => error(StatusCode::NOT_FOUND, "alerte inconnue"),
        db::Error::Conflict(m) => error(StatusCode::CONFLICT, &m),
        db::Error::Invalid(m) => error(StatusCode::UNPROCESSABLE_ENTITY, &m),
        db::Error::Db(e) => {
            error!("base : {e:#}");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "base de données indisponible",
            )
        }
    }
}

/// Recopie le statut dans OpenSearch, sans bloquer la réponse (PostgreSQL fait foi)
fn copy_workflow(st: &AppState, s: &AlertState) {
    let (os, db, s) = (st.os.clone(), st.db.clone(), s.clone());
    tokio::spawn(async move { sync_one(&os, &db, &s).await });
}

/// Recopie une alerte puis note la version recopiée ; un échec sera repris par
/// la tâche de resynchronisation ([`resync`]).
pub async fn sync_one(os: &OpenSearch, db: &PgPool, s: &AlertState) -> bool {
    match os.copy_workflow(s).await {
        Ok(()) => {
            if let Err(e) = db::mark_synced(db, s.alert_id, s.version).await {
                warn!(alert = %s.alert_id, "suivi de la recopie : {e:#}");
            }
            true
        }
        Err(e) => {
            counter!("siem_api_workflow_copy_errors_total").increment(1);
            warn!(alert = %s.alert_id, "recopie du statut dans OpenSearch : {e:#}");
            false
        }
    }
}

/// Resynchronisation périodique : reprend les recopies en échec (OpenSearch
/// indisponible, redémarrage pendant la recopie) et publie le retard restant.
pub async fn resync(os: Arc<OpenSearch>, db: PgPool, every: std::time::Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        match db::unsynced(&db, 100).await {
            Ok(list) => {
                for s in &list {
                    if !sync_one(&os, &db, s).await {
                        break; // OpenSearch indisponible : inutile d'insister ce tour-ci
                    }
                }
            }
            Err(e) => warn!("resynchronisation : {e:#}"),
        }
        if let Ok(n) = db::unsynced_count(&db).await {
            metrics::gauge!("siem_api_workflow_unsynced").set(n as f64);
        }
    }
}

// --- Alertes ---------------------------------------------------------------------

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    limit: Option<i64>,
}

async fn list_alerts(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/alerts").await {
        return r;
    }
    let status = match q.status.as_deref() {
        None | Some("") => None,
        Some(s) => match Status::parse(s) {
            Some(s) => Some(s),
            None => return error(StatusCode::BAD_REQUEST, "statut inconnu"),
        },
    };
    match db::list_alerts(&st.db, status, q.limit.unwrap_or(50)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(db::Error::Db(e)),
    }
}

async fn get_alert(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/alerts/{id}").await {
        return r;
    }
    let state = match db::get_alert(&st.db, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return error(StatusCode::NOT_FOUND, "alerte inconnue"),
        Err(e) => return db_error(db::Error::Db(e)),
    };
    // Document complet dans OpenSearch : au mieux (l'état suffit à trier)
    let alert = st.os.alert(&state).await.unwrap_or_else(|e| {
        warn!("lecture de l'alerte dans OpenSearch : {e:#}");
        None
    });
    Json(json!({"state": state, "alert": alert})).into_response()
}

#[derive(Deserialize)]
struct TransitionBody {
    to: Status,
    verdict: Option<Verdict>,
    version: i32,
}

async fn transition(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<TransitionBody>,
) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    let user = match require(
        &st,
        &headers,
        Role::Analyst,
        "POST /api/alerts/{id}/transition",
    )
    .await
    {
        Ok(u) => u,
        Err(r) => return r,
    };
    match db::transition(&st.db, id, &user.name, b.to, b.verdict, b.version).await {
        Ok(s) => {
            copy_workflow(&st, &s);
            Json(s).into_response()
        }
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct AssignBody {
    /// Compte existant, ou `null` pour retirer l'assignation
    assignee: Option<String>,
    version: i32,
}

async fn assign(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<AssignBody>,
) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    let user = match require(&st, &headers, Role::Analyst, "POST /api/alerts/{id}/assign").await {
        Ok(u) => u,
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
    match db::assign(&st.db, id, &user.name, b.assignee.as_deref(), b.version).await {
        Ok(s) => {
            copy_workflow(&st, &s);
            Json(s).into_response()
        }
        Err(e) => db_error(e),
    }
}

// --- Recherche bornée, audit, identité ----------------------------------------------------

async fn search(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<SearchParams>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/search").await {
        return r;
    }
    let bounded = match search::bound(&p, chrono::Utc::now()) {
        Ok(b) => b,
        Err(m) => return error(StatusCode::BAD_REQUEST, &m),
    };
    match st.os.search(&bounded).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            warn!("recherche : {e:#}");
            error(
                StatusCode::BAD_GATEWAY,
                "recherche impossible (requête refusée par OpenSearch ?)",
            )
        }
    }
}

async fn audit_verify(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require(&st, &headers, Role::Admin, "GET /api/audit/verify").await {
        return r;
    }
    match db::audit_docs(&st.db).await {
        Ok(docs) => {
            let r = siem_audit::verify(&docs);
            Json(json!({
                "records": docs.len(),
                "verified": r.count,
                "head": r.head,
                "intact": r.first_break.is_none(),
                "first_break": r.first_break.map(|b| json!({"seq": b.seq, "reason": b.reason})),
            }))
            .into_response()
        }
        Err(e) => db_error(db::Error::Db(e)),
    }
}

async fn whoami(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match require(&st, &headers, Role::Viewer, "GET /api/whoami").await {
        Ok(u) => Json(json!({"name": u.name, "role": u.role.as_str()})).into_response(),
        Err(r) => r,
    }
}

// --- Connexion et pages -----------------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

fn login_page(code: StatusCode, message: &str) -> Response {
    // message : texte fixe choisi ici, jamais une donnée du client
    (code, Html(LOGIN_HTML.replace("{{message}}", message))).into_response()
}

async fn login_form(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if identify(&st, &headers).is_some() {
        return Redirect::to("/").into_response();
    }
    login_page(StatusCode::OK, "")
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(f): Form<LoginForm>,
) -> Response {
    let name = clean_name(&f.username);
    let source = peer.ip().to_string();
    let entry = |action: &str, outcome: Outcome| {
        Entry::new(&name, ActorType::Human, action, outcome, ("session", &name))
            .details(json!({"source_ip": source, "service": "siem-api"}))
    };
    let (gate, n, p, s) = (st.gate.clone(), name.clone(), f.password, source.clone());
    let outcome = tokio::task::spawn_blocking(move || gate.login(&n, &p, &s))
        .await
        .unwrap_or(Login::Refused { locked_now: false });
    match outcome {
        Login::Locked => {
            audit(&st, entry("login.locked", Outcome::Denied)).await;
            login_page(
                StatusCode::TOO_MANY_REQUESTS,
                "Trop d'essais : compte ou adresse verrouillé temporairement.",
            )
        }
        Login::Refused { .. } => {
            audit(&st, entry("login.failure", Outcome::Failure)).await;
            login_page(StatusCode::UNAUTHORIZED, "Identifiants incorrects.")
        }
        Login::Opened { cookie, .. } => {
            audit(&st, entry("login.success", Outcome::Success)).await;
            let mut resp = Redirect::to("/").into_response();
            if let Ok(v) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, v);
            }
            resp
        }
    }
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    if let Some(u) = st.gate.logout(cookies(&headers)) {
        audit(
            &st,
            Entry::new(
                &u.name,
                ActorType::Human,
                "logout",
                Outcome::Success,
                ("session", &u.name),
            ),
        )
        .await;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static(CLEAR_COOKIE));
    resp
}

async fn index(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if identify(&st, &headers).is_none() {
        return Redirect::to("/login").into_response();
    }
    Html(INDEX_HTML).into_response()
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

/// En-têtes de sécurité : aucun script en ligne, aucune ressource tierce, pas de cadre
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/health", get(|| async { "ok" }))
        .route(
            "/static/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/static/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/api/openapi.json",
            get(|| async { asset("application/json", OPENAPI) }),
        )
        .route("/api/whoami", get(whoami))
        .route("/api/alerts", get(list_alerts))
        // Priorisation par les verdicts (lot 12b) : chemin fixe, prioritaire sur {id}
        .route("/api/alerts/priority", get(crate::priority::list))
        .route("/api/alerts/counts", get(crate::report::counts))
        .route("/api/live", get(crate::live::live))
        .route("/api/assets", get(crate::assets::list))
        .route("/api/reports/soc", get(crate::report::soc))
        .route("/api/alerts/{id}", get(get_alert))
        .route("/api/alerts/{id}/transition", post(transition))
        .route("/api/alerts/{id}/assign", post(assign))
        // Assistant SOC (lot 12) : analyse tracée, jamais suivie d'effet
        .route("/api/alerts/{id}/assist", post(crate::assist::alert))
        .route("/api/incidents/{id}/assist", post(crate::assist::incident))
        .route("/api/ai/analyses", get(crate::assist::list))
        .route("/api/search/assist", post(crate::assist::search))
        .route("/api/search", get(search))
        .route("/api/audit/verify", get(audit_verify))
        .route(
            "/api/incidents",
            get(crate::incident_web::list).post(crate::incident_web::create),
        )
        .route("/api/incidents/metrics", get(crate::incident_web::metrics))
        .route("/api/incidents/{id}", get(crate::incident_web::show))
        .route(
            "/api/incidents/{id}/report",
            get(crate::incident_web::report),
        )
        .route(
            "/api/incidents/{id}/transition",
            post(crate::incident_web::transition),
        )
        .route(
            "/api/incidents/{id}/assign",
            post(crate::incident_web::assign),
        )
        .route(
            "/api/incidents/{id}/alerts",
            post(crate::incident_web::attach),
        )
        .route(
            "/api/incidents/{id}/alerts/{alert_id}/detach",
            post(crate::incident_web::detach),
        )
        .route(
            "/api/incidents/{id}/comments",
            post(crate::incident_web::comment),
        )
        .route(
            "/api/incidents/{id}/tasks",
            post(crate::incident_web::add_task),
        )
        .route(
            "/api/incidents/{id}/tasks/{task_id}/done",
            post(crate::incident_web::task_done),
        )
        .route(
            "/api/incidents/{id}/evidence",
            post(crate::incident_web::add_evidence),
        )
        .route(
            "/api/incidents/{id}/evidence/{evidence_id}",
            get(crate::incident_web::get_evidence),
        )
        .route("/api/actions", get(crate::soar::list))
        .route("/api/actions/{id}", get(crate::soar::show))
        .route("/api/actions/{id}/{verb}", post(crate::soar::decide))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::{TestDb, alert};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use siem_auth::users::{Directory, hash_password, new_api_token};
    use tower::ServiceExt;

    const PW: &str = "mot-de-passe-de-test";

    fn gate() -> (Arc<Gate>, std::collections::HashMap<&'static str, String>) {
        let hash = hash_password(PW).unwrap();
        let mut tokens = std::collections::HashMap::new();
        let mut yaml = String::from("users:\n");
        for (name, role) in [("victor", "viewer"), ("ana", "analyst"), ("ada", "admin")] {
            let (t, sha) = new_api_token().unwrap();
            tokens.insert(name, t);
            yaml.push_str(&format!(
                "  - name: {name}\n    role: {role}\n    password_hash: \"{hash}\"\n    api_token_sha256: \"{sha}\"\n"
            ));
        }
        (
            Arc::new(Gate::new(Directory::parse(&yaml).unwrap())),
            tokens,
        )
    }

    /// OpenSearch injoignable : les routes doivent fonctionner « au mieux » sans lui
    fn os() -> Arc<OpenSearch> {
        Arc::new(OpenSearch::new("http://127.0.0.1:9", "u", "p", None).unwrap())
    }

    fn soar_client() -> Arc<crate::soar::SoarClient> {
        Arc::new(crate::soar::SoarClient::new(
            reqwest::Client::new(),
            "http://127.0.0.1:9",
        ))
    }

    async fn send(st: &AppState, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let mut req = req;
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>(
            "127.0.0.1:40000".parse().unwrap(),
        ));
        let resp = router(st.clone()).oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&body).unwrap_or(Value::Null),
        )
    }

    fn req(method: &str, uri: &str, token: Option<&str>, body: Option<Value>) -> Request<Body> {
        let mut r = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-siem-request", "1");
        if let Some(t) = token {
            r = r.header("authorization", format!("Bearer {t}"));
        }
        match body {
            Some(b) => r
                .header("content-type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => r.body(Body::empty()).unwrap(),
        }
    }

    /// Chaque route décrite dans openapi.json existe et exige une identité ; une
    /// route inventée n'existe pas. Aucune base n'est nécessaire.
    #[tokio::test]
    async fn openapi_contract_matches_the_router() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@127.0.0.1:9/x")
            .unwrap();
        let st = AppState {
            db: pool,
            gate: gate().0,
            os: os(),
            soar: soar_client(),
            assist: None,
            assets: Default::default(),
        };
        let spec: Value = serde_json::from_str(OPENAPI).unwrap();
        let mut checked = 0;
        for (path, ops) in spec["paths"].as_object().unwrap() {
            for method in ops.as_object().unwrap().keys() {
                let mut uri = path
                    .replace("{id}", "6f1c7c3e-0000-5000-8000-000000000009")
                    .replace("{verb}", "approve")
                    .replace("{alert_id}", "6f1c7c3e-0000-5000-8000-000000000010")
                    .replace("{task_id}", "6f1c7c3e-0000-5000-8000-000000000011")
                    .replace("{evidence_id}", "6f1c7c3e-0000-5000-8000-000000000012");
                // paramètres obligatoires : sinon la requête est refusée (400) avant
                // même le contrôle d'identité
                if path == "/api/ai/analyses" {
                    uri.push_str("?target=6f1c7c3e-0000-5000-8000-000000000013");
                }
                if path == "/api/search" {
                    uri.push_str("?q=x");
                }
                let body = (method == "post").then(|| json!({}));
                let (s, _, _) = send(&st, req(&method.to_uppercase(), &uri, None, body)).await;
                assert!(
                    s == StatusCode::UNAUTHORIZED || s == StatusCode::UNPROCESSABLE_ENTITY,
                    "{method} {path} : {s} (route absente ou non protégée ?)"
                );
                checked += 1;
            }
        }
        assert!(checked >= 24, "{checked} opérations");
        let (s, _, _) = send(&st, req("GET", "/api/inexistant", None, None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn pages_have_a_strict_csp_and_no_inline_script() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@127.0.0.1:9/x")
            .unwrap();
        let st = AppState {
            db: pool,
            gate: gate().0,
            os: os(),
            soar: soar_client(),
            assist: None,
            assets: Default::default(),
        };
        let (s, h, _) = send(&st, req("GET", "/", None, None)).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
            "{csp}"
        );
        for page in [INDEX_HTML, LOGIN_HTML] {
            assert!(
                !page.contains("<script>") && !page.contains("onclick="),
                "script en ligne"
            );
        }
        assert!(
            !APP_JS.contains("innerHTML"),
            "données affichées par textContent seulement"
        );
    }

    #[tokio::test]
    async fn roles_csrf_versions_and_audit_end_to_end() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (gate, t) = gate();
        let st = AppState {
            db: db.pool.clone(),
            gate,
            os: os(),
            soar: soar_client(),
            assist: None,
            assets: Default::default(),
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000010");
        db::insert_alert(&db.pool, &a).await.unwrap();
        let path = format!("/api/alerts/{}/transition", a.event.id);
        let ack = json!({"to": "acknowledged", "version": 1});

        // viewer : lecture oui, triage non (403 journalisé)
        let (s, _, list) = send(
            &st,
            req("GET", "/api/alerts?status=new", Some(&t["victor"]), None),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        let (s, _, _) = send(
            &st,
            req("POST", &path, Some(&t["victor"]), Some(ack.clone())),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // sans en-tête anti-CSRF
        let mut r = req("POST", &path, Some(&t["ana"]), Some(ack.clone()));
        r.headers_mut().remove("x-siem-request");
        assert_eq!(send(&st, r).await.0, StatusCode::FORBIDDEN);
        // analyst : transition acceptée ; même version rejouée -> 409
        let (s, _, b) = send(&st, req("POST", &path, Some(&t["ana"]), Some(ack.clone()))).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(b["status"], "acknowledged");
        assert_eq!(
            send(&st, req("POST", &path, Some(&t["ana"]), Some(ack)))
                .await
                .0,
            StatusCode::CONFLICT
        );
        // clore sans verdict -> 422
        let close = json!({"to": "closed", "version": 2});
        assert_eq!(
            send(&st, req("POST", &path, Some(&t["ana"]), Some(close)))
                .await
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        // assignation à un compte inconnu -> 422 ; à un compte existant -> 200
        let apath = format!("/api/alerts/{}/assign", a.event.id);
        let (s, _, _) = send(
            &st,
            req(
                "POST",
                &apath,
                Some(&t["ana"]),
                Some(json!({"assignee": "inconnu", "version": 2})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        let (s, _, b) = send(
            &st,
            req(
                "POST",
                &apath,
                Some(&t["ana"]),
                Some(json!({"assignee": "victor", "version": 2})),
            ),
        )
        .await;
        assert_eq!(
            (s, b["assignee"].as_str()),
            (StatusCode::OK, Some("victor"))
        );
        // détail : état présent même si OpenSearch est injoignable
        let (s, _, b) = send(
            &st,
            req(
                "GET",
                &format!("/api/alerts/{}", a.event.id),
                Some(&t["victor"]),
                None,
            ),
        )
        .await;
        assert_eq!(
            (s, b["state"]["version"].as_i64()),
            (StatusCode::OK, Some(3))
        );
        // vérification du journal : admin seulement ; refus et décisions journalisés
        assert_eq!(
            send(&st, req("GET", "/api/audit/verify", Some(&t["ana"]), None))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let (s, _, v) = send(&st, req("GET", "/api/audit/verify", Some(&t["ada"]), None)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["intact"], true);
        let docs = db::audit_docs(&db.pool).await.unwrap();
        let actions: Vec<String> = docs
            .iter()
            .map(|d| {
                format!(
                    "{}:{}",
                    d["actor"].as_str().unwrap(),
                    d["action"].as_str().unwrap()
                )
            })
            .collect();
        for need in [
            "victor:authz.denied",
            "ana:alert.transition",
            "ana:alert.assign",
            "ana:authz.denied",
        ] {
            assert!(
                actions.iter().any(|a| a == need),
                "{need} absent : {actions:?}"
            );
        }
        // recherche : paramètres hors bornes refusés avant tout appel à OpenSearch
        let (s, _, _) = send(
            &st,
            req(
                "GET",
                "/api/search?q=x&target=siem-audit",
                Some(&t["victor"]),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        db.drop().await;
    }

    /// Décision SOAR : 403 pour un analyste ; pour un responder, la DEMANDE est
    /// journalisée avant l'appel, l'identité transmise au SOAR est celle du compte,
    /// et le refus du SOAR (409) est relayé et journalisé.
    #[tokio::test]
    async fn soar_decisions_are_audited_and_carry_the_account_name() {
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let Some(db) = TestDb::new().await else {
            return;
        };
        let soar = MockServer::start().await;
        let id = "2f1c9e2a-0b7e-4c1e-9b1a-1f2e3d4c5b6a";
        Mock::given(method("POST"))
            .and(path(format!("/v1/actions/{id}/approve")))
            .and(body_json(json!({"actor": "ada"})))
            .respond_with(
                ResponseTemplate::new(409)
                    .set_body_json(json!({"error": "ada a déjà approuvé cette action"})),
            )
            .expect(1)
            .mount(&soar)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/actions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": id}])))
            .mount(&soar)
            .await;
        let (gate, t) = gate();
        let st = AppState {
            db: db.pool.clone(),
            gate,
            os: os(),
            soar: Arc::new(crate::soar::SoarClient::new(
                reqwest::Client::new(),
                &soar.uri(),
            )),
            assist: None,
            assets: Default::default(),
        };
        let uri = format!("/api/actions/{id}/approve");
        // lecture : viewer suffit
        let (s, _, list) = send(&st, req("GET", "/api/actions", Some(&t["victor"]), None)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list[0]["id"], id);
        // analyst : rôle insuffisant, rien n'est transmis au SOAR
        let (s, _, _) = send(&st, req("POST", &uri, Some(&t["ana"]), None)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // identifiant piégé : refusé avant tout appel
        let (s, _, _) = send(
            &st,
            req(
                "POST",
                "/api/actions/..%2F_cluster/approve",
                Some(&t["ada"]),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        // admin (>= responder) : transmis avec son nom, refus du SOAR relayé
        let (s, _, b) = send(&st, req("POST", &uri, Some(&t["ada"]), None)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        let docs = db::audit_docs(&db.pool).await.unwrap();
        let actions: Vec<(&str, &str, &str)> = docs
            .iter()
            .map(|d| {
                (
                    d["actor"].as_str().unwrap(),
                    d["action"].as_str().unwrap(),
                    d["outcome"].as_str().unwrap(),
                )
            })
            .collect();
        assert!(actions.contains(&("ana", "authz.denied", "denied")));
        let req_pos = actions
            .iter()
            .position(|a| *a == ("ada", "soar.approve.request", "success"))
            .expect("demande journalisée");
        let res_pos = actions
            .iter()
            .position(|a| *a == ("ada", "soar.approve", "failure"))
            .expect("résultat journalisé");
        assert!(req_pos < res_pos);
        assert!(siem_audit::verify(&docs).first_break.is_none());
        db.drop().await;
    }

    /// Écoute interne : un fait du SOAR est chaîné sous l'acteur siem-soar
    #[tokio::test]
    async fn internal_audit_endpoint_chains_soar_facts() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let app = crate::internal::router(db.pool.clone());
        let post = |v: Value| {
            Request::post("/internal/audit")
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap()
        };
        let ok = app
            .clone()
            .oneshot(post(json!({"action": "soar.proposed", "outcome": "success", "object_type": "soar_action", "object_id": "a1"})))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::CREATED);
        let refused = app
            .oneshot(post(json!({"action": "alert.transition", "outcome": "success", "object_type": "soar_action", "object_id": "a1"})))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let docs = db::audit_docs(&db.pool).await.unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0]["actor"], "siem-soar");
        assert_eq!(docs[0]["actor_type"], "service");
        db.drop().await;
    }

    /// Incidents par l'API : rôles, preuve rendue en pièce jointe avec son
    /// empreinte, rapport Markdown, transition interdite refusée.
    #[tokio::test]
    async fn incidents_end_to_end_over_http() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let (gate, t) = gate();
        let st = AppState {
            db: db.pool.clone(),
            gate,
            os: os(),
            soar: soar_client(),
            assist: None,
            assets: Default::default(),
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000301");
        db::insert_alert(&db.pool, &a).await.unwrap();
        let body =
            json!({"title": "Bruteforce <SSH>", "severity": "high", "alert_ids": [a.event.id]});
        // viewer : lecture seulement
        let (s, _, _) = send(
            &st,
            req(
                "POST",
                "/api/incidents",
                Some(&t["victor"]),
                Some(body.clone()),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _, inc) = send(
            &st,
            req("POST", "/api/incidents", Some(&t["ana"]), Some(body)),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{inc}");
        let id = inc["id"].as_str().unwrap().to_owned();
        // transition interdite : 422
        let (s, _, _) = send(
            &st,
            req(
                "POST",
                &format!("/api/incidents/{id}/transition"),
                Some(&t["ana"]),
                Some(json!({"to": "eradication", "version": 1})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        // preuve : fichier de 3 octets
        let (s, _, ev) = send(
            &st,
            req(
                "POST",
                &format!("/api/incidents/{id}/evidence"),
                Some(&t["ana"]),
                Some(json!({"kind": "file", "name": "../notes <1>.txt", "content_base64": "YWJj"})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{ev}");
        assert_eq!(
            ev["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let resp = router(st.clone())
            .oneshot({
                let mut r = req(
                    "GET",
                    &format!(
                        "/api/incidents/{id}/evidence/{}",
                        ev["id"].as_str().unwrap()
                    ),
                    Some(&t["victor"]),
                    None,
                );
                r.extensions_mut().insert(ConnectInfo::<SocketAddr>(
                    "127.0.0.1:40000".parse().unwrap(),
                ));
                r
            })
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers();
        assert_eq!(h["content-type"], "application/octet-stream");
        assert_eq!(
            h["content-disposition"],
            "attachment; filename=\"_notes__1_.txt\""
        );
        assert_eq!(h["x-evidence-sha256"], ev["sha256"].as_str().unwrap());
        // rapport : Markdown en pièce jointe, titre échappé
        let resp = router(st.clone())
            .oneshot({
                let mut r = req(
                    "GET",
                    &format!("/api/incidents/{id}/report"),
                    Some(&t["victor"]),
                    None,
                );
                r.extensions_mut().insert(ConnectInfo::<SocketAddr>(
                    "127.0.0.1:40000".parse().unwrap(),
                ));
                r
            })
            .await
            .unwrap();
        assert_eq!(
            resp.headers()["content-type"],
            "text/markdown; charset=utf-8"
        );
        let md = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(md.contains("Bruteforce \\<SSH\\>"), "{md}");
        assert!(md.contains("## Alertes rattachées (1)"));
        // détail : alertes, timeline, preuves (sans contenu)
        let (s, _, d) = send(
            &st,
            req(
                "GET",
                &format!("/api/incidents/{id}"),
                Some(&t["victor"]),
                None,
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(d["alerts"].as_array().unwrap().len(), 1);
        assert!(d["evidence"][0].get("content").is_none());
        db.drop().await;
    }
}
