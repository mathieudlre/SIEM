//! API de validation (port 9102), page de connexion et page des actions.
//!
//! Identité (lot 4, ADR-0006) : comptes NOMINATIFS du fichier d'utilisateurs.
//! - navigateur : formulaire de connexion (mot de passe Argon2id), puis cookie de
//!   session `HttpOnly`, `SameSite=Strict`, à durée limitée ;
//! - `siemctl` : jeton d'API personnel (`Authorization: Bearer`).
//!
//! Rôles : lecture pour `viewer` et plus ; approuver, refuser, défaire pour
//! `responder` et plus. Action sensible (isolate_host) : deux personnes
//! distinctes (voir `soar::record_approval`).
//!
//! Anti-CSRF : toute requête POST de l'API doit porter l'en-tête X-SIEM-Request,
//! qu'une page web étrangère ne peut pas ajouter sans autorisation (CORS).
//!
//! Audit (ADR-0008) : connexions, refus, décisions. Une décision n'est exécutée
//! que si sa DEMANDE a pu être écrite dans le journal d'audit (sinon 503).

use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use siem_audit::{ActorType, Entry, Outcome};
use siem_auth::users::{Directory, LoginLimiter, Role, Sessions, User};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::soar::Soar;

pub const COOKIE: &str = "siem_session";

/// Identités, sessions et limitation des essais
pub struct Auth {
    pub directory: RwLock<Arc<Directory>>,
    pub sessions: Sessions,
    pub limiter: LoginLimiter,
}

impl Auth {
    pub fn new(directory: Directory) -> Self {
        Auth {
            directory: RwLock::new(Arc::new(directory)),
            // 8 h : une journée de travail
            sessions: Sessions::new(Duration::from_secs(8 * 3600)),
            // 5 échecs en 15 min -> 15 min de verrouillage (par compte et par adresse)
            limiter: LoginLimiter::new(5, Duration::from_secs(900), Duration::from_secs(900)),
        }
    }

    pub fn directory(&self) -> Arc<Directory> {
        self.directory
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn replace_directory(&self, d: Directory) {
        *self.directory.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(d);
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub soar: Arc<Soar>,
    pub auth: Arc<Auth>,
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            c.trim()
                .strip_prefix(&format!("{COOKIE}="))
                .map(str::to_owned)
        })
        .filter(|t| !t.is_empty())
}

/// Utilisateur de la requête : jeton d'API (Bearer) ou cookie de session
fn identify(st: &ApiState, headers: &HeaderMap) -> Option<User> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Some(token) = auth.strip_prefix("Bearer ") {
        return st.auth.directory().verify_token(token.trim());
    }
    // Session : le compte doit toujours exister ; son rôle est relu (révocation immédiate)
    let user = session_token(headers).and_then(|t| st.auth.sessions.get(&t, Instant::now()))?;
    st.auth.directory().find(&user.name)
}

fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

/// Utilisateur authentifié ayant au moins `role` ; sinon 401, ou 403 journalisé.
async fn require(
    st: &ApiState,
    headers: &HeaderMap,
    role: Role,
    what: &str,
) -> Result<User, Response> {
    let Some(user) = identify(st, headers) else {
        return Err(error(StatusCode::UNAUTHORIZED, "authentification requise"));
    };
    if !user.role.allows(role) {
        let _ = st
            .soar
            .audit
            .write(
                Entry::new(
                    &user.name,
                    ActorType::Human,
                    "authz.denied",
                    Outcome::Denied,
                    ("route", what),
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
fn csrf(headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key("x-siem-request") {
        Ok(())
    } else {
        Err(error(
            StatusCode::FORBIDDEN,
            "en-tête X-SIEM-Request manquant (protection CSRF)",
        ))
    }
}

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
}

async fn list(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/actions").await {
        return r;
    }
    match st.soar.store.list(q.status.as_deref(), 100).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn show(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/actions/{id}").await {
        return r;
    }
    match st.soar.store.get(&id).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "action inconnue"),
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
    }
}

async fn whoami(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    match require(&st, &headers, Role::Viewer, "GET /api/whoami").await {
        Ok(u) => Json(json!({"name": u.name, "role": u.role.as_str()})).into_response(),
        Err(r) => r,
    }
}

async fn decide(
    State(st): State<ApiState>,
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
    if st.soar.audit.write(request).await.is_err() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "journal d'audit indisponible : décision non prise",
        );
    }
    let result = match verb.as_str() {
        "approve" => st.soar.approve(&id, &user.name).await,
        "reject" => st.soar.reject(&id, &user.name).await,
        _ => st.soar.rollback(&id, &user.name).await,
    };
    let (outcome, details, response) = match result {
        Ok(r) => {
            let last = r
                .history
                .last()
                .map(|s| s.detail.clone())
                .unwrap_or_default();
            (
                Outcome::Success,
                json!({"status": r.status.as_str(), "detail": last, "approvals": r.approvals.len(), "required_approvals": r.required_approvals}),
                Json(r).into_response(),
            )
        }
        Err(e) => {
            let msg = format!("{e:#}");
            (
                Outcome::Failure,
                json!({"error": msg}),
                error(StatusCode::CONFLICT, &msg),
            )
        }
    };
    let _ = st
        .soar
        .audit
        .write(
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
    response
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

fn login_page(code: StatusCode, message: &str) -> Response {
    // message : texte fixe choisi ici, jamais une donnée du client
    let body = LOGIN_PAGE.replace("{{message}}", message);
    (code, Html(body)).into_response()
}

async fn login_form(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    if identify(&st, &headers).is_some() {
        return Redirect::to("/").into_response();
    }
    login_page(StatusCode::OK, "")
}

async fn login(
    State(st): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(f): Form<LoginForm>,
) -> Response {
    let now = Instant::now();
    // nom journalisé tel que tenté, mais borné et nettoyé
    let name: String = f
        .username
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    let (user_key, ip_key) = (format!("user:{name}"), format!("ip:{}", peer.ip()));
    let audit = |action: &str, outcome: Outcome| {
        Entry::new(&name, ActorType::Human, action, outcome, ("session", &name))
            .details(json!({"source_ip": peer.ip().to_string()}))
    };
    if st.auth.limiter.check(&user_key, now).is_err()
        || st.auth.limiter.check(&ip_key, now).is_err()
    {
        let _ = st
            .soar
            .audit
            .write(audit("login.locked", Outcome::Denied))
            .await;
        return login_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Trop d'essais : compte ou adresse verrouillé temporairement.",
        );
    }
    // Argon2id est volontairement coûteux : hors du fil asynchrone
    let directory = st.auth.directory();
    let (n, p) = (name.clone(), f.password);
    let user = tokio::task::spawn_blocking(move || directory.verify_password(&n, &p))
        .await
        .ok()
        .flatten();
    let Some(user) = user else {
        let locked =
            st.auth.limiter.failure(&user_key, now) | st.auth.limiter.failure(&ip_key, now);
        let _ = st
            .soar
            .audit
            .write(audit("login.failure", Outcome::Failure))
            .await;
        if locked {
            warn!(user = %name, ip = %peer.ip(), "connexion : verrouillage après des échecs répétés");
        }
        return login_page(StatusCode::UNAUTHORIZED, "Identifiants incorrects.");
    };
    st.auth.limiter.success(&user_key);
    let token = match st.auth.sessions.create(user.clone(), now) {
        Ok(t) => t,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    };
    let _ = st
        .soar
        .audit
        .write(audit("login.success", Outcome::Success))
        .await;
    info!(user = %user.name, role = user.role.as_str(), "connexion");
    let cookie = format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        st.auth.sessions.ttl().as_secs()
    );
    let mut resp = Redirect::to("/").into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn logout(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = csrf(&headers) {
        return r;
    }
    if let Some(t) = session_token(&headers) {
        if let Some(u) = st.auth.sessions.get(&t, Instant::now()) {
            let _ = st
                .soar
                .audit
                .write(Entry::new(
                    &u.name,
                    ActorType::Human,
                    "logout",
                    Outcome::Success,
                    ("session", &u.name),
                ))
                .await;
        }
        st.auth.sessions.remove(&t);
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("siem_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

async fn page(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    if identify(&st, &headers).is_none() {
        return Redirect::to("/login").into_response();
    }
    Html(PAGE).into_response()
}

/// En-têtes de sécurité de toutes les réponses : pas de cadre, pas de script tiers
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/health", get(|| async { "ok" }))
        .route("/api/whoami", get(whoami))
        .route("/api/actions", get(list))
        .route("/api/actions/{id}", get(show))
        .route("/api/actions/{id}/{verb}", post(decide))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

const LOGIN_PAGE: &str = r#"<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><title>SIEM lab — Connexion (SOAR)</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330;display:grid;place-items:center;min-height:100vh}
form{background:#fff;padding:2rem;border:1px solid #dde1e6;border-radius:8px;min-width:18rem}
h1{font-size:1.2rem;margin-top:0}label{display:block;margin:.8rem 0 .3rem}input{width:100%;padding:.45rem;box-sizing:border-box}
button{margin-top:1.2rem;padding:.5rem 1rem;cursor:pointer}p.m{color:#b91c1c;min-height:1.2em}
</style></head><body>
<form method="post" action="/login">
<h1>Réponse automatisée (SOAR)</h1>
<p class="m">{{message}}</p>
<label for="u">Compte</label><input id="u" name="username" autocomplete="username" required autofocus>
<label for="p">Mot de passe</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Se connecter</button>
</form></body></html>"#;

/// Page des actions. Les données affichées viennent en partie de l'attaquant :
/// elles sont insérées avec textContent, JAMAIS avec innerHTML (pas de XSS).
const PAGE: &str = r#"<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><title>SIEM lab — Réponse (SOAR)</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#f6f7f9;color:#1d2330}
h1{font-size:1.3rem}table{border-collapse:collapse;width:100%;background:#fff}
th,td{border-bottom:1px solid #dde1e6;padding:.45rem .6rem;text-align:left;font-size:.9rem;vertical-align:top}
th{background:#eef1f5}.s{font-weight:600}.pending_approval{color:#b45309}.executed{color:#047857}
.failed,.rollback_failed{color:#b91c1c}.rolled_back,.rejected,.expired{color:#6b7280}.simulated{color:#2563eb}
button{margin-right:.3rem;cursor:pointer}small{color:#6b7280}#me{float:right;font-size:.9rem}
</style></head><body>
<div id="me"><span id="who"></span> <button id="out">Se déconnecter</button></div>
<h1>Réponse automatisée (SOAR) — actions proposées</h1>
<p><small>Chaque décision est signée par votre compte et inscrite au journal d'audit. Une action sensible (isolement) exige deux personnes distinctes.</small></p>
<table><thead><tr><th>Créée</th><th>Statut</th><th>Mode</th><th>Action</th><th>Cible</th><th>Playbook / alerte</th><th>Décision</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
let me = {role: 'viewer'};
const canDecide = () => me.role === 'responder' || me.role === 'admin';
function cell(tr, text, cls){const td=document.createElement('td');td.textContent=text;if(cls)td.className=cls;tr.appendChild(td);return td;}
async function act(id, verb){
  const r = await fetch('/api/actions/'+encodeURIComponent(id)+'/'+verb, {method:'POST', headers:{'X-SIEM-Request':'1'}, credentials:'same-origin'});
  if(!r.ok){const e=await r.json().catch(()=>({error:r.statusText}));alert(e.error||r.statusText);}
  load();
}
async function load(){
  const r = await fetch('/api/actions', {credentials:'same-origin'});
  if (r.status === 401) { location.href = '/login'; return; }
  const rows = document.getElementById('rows'); rows.replaceChildren();
  for (const a of await r.json()) {
    const tr = document.createElement('tr');
    cell(tr, new Date(a['@timestamp']).toLocaleString());
    const need = a.required_approvals || 1, got = (a.approvals || []).length;
    const showCount = need > 1 && (a.status === 'pending_approval' || got > 0);
    cell(tr, a.status + (showCount ? ' (' + got + '/' + need + ' approbations)' : ''), 's '+a.status);
    cell(tr, a.mode);
    cell(tr, a.action.type);
    cell(tr, a.action.target);
    const pb = cell(tr, a.playbook.name + ' — ' + a.alert.rule);
    const sm = document.createElement('small'); sm.textContent = ' ' + (a.history.at(-1)||{}).detail; pb.appendChild(document.createElement('br')); pb.appendChild(sm);
    const td = cell(tr, '');
    const btn = (label, verb) => {const b=document.createElement('button');b.textContent=label;b.onclick=()=>act(a.id, verb);td.appendChild(b);};
    if (canDecide() && a.status === 'pending_approval') { btn('Approuver','approve'); btn('Refuser','reject'); }
    if (canDecide() && (a.status === 'executed' || a.status === 'rollback_failed')) { btn('Retour arrière','rollback'); }
    rows.appendChild(tr);
  }
}
document.getElementById('out').onclick = async () => {
  await fetch('/logout', {method:'POST', headers:{'X-SIEM-Request':'1'}, credentials:'same-origin'});
  location.href = '/login';
};
(async () => {
  const r = await fetch('/api/whoami', {credentials:'same-origin'});
  if (r.ok) { me = await r.json(); document.getElementById('who').textContent = me.name + ' (' + me.role + ')'; }
  load(); setInterval(load, 10000);
})();
</script></body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditSink;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use siem_auth::users::{hash_password, new_api_token};
    use tower::ServiceExt;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PW: &str = "mot-de-passe-de-test";

    struct Lab {
        st: ApiState,
        tokens: std::collections::HashMap<&'static str, String>,
        _os: MockServer,
    }

    /// API complète devant un faux OpenSearch (journal des actions vide)
    async fn lab() -> Lab {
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
        let hash = hash_password(PW).unwrap();
        let mut tokens = std::collections::HashMap::new();
        let mut yaml = String::from("users:\n");
        for (name, role) in [
            ("victor", "viewer"),
            ("rita", "responder"),
            ("ada", "admin"),
        ] {
            let (t, sha) = new_api_token().unwrap();
            tokens.insert(name, t);
            yaml.push_str(&format!(
                "  - name: {name}\n    role: {role}\n    password_hash: \"{hash}\"\n    api_token_sha256: \"{sha}\"\n"
            ));
        }
        let soar = Arc::new(Soar {
            playbooks: vec![],
            max_mode: crate::playbook::Mode::Approval,
            approval_ttl: chrono::Duration::hours(1),
            store: crate::backends::Store::new(&os.uri(), "u", "p", None, false).unwrap(),
            agents: Default::default(),
            lock: tokio::sync::Mutex::new(()),
            audit: Arc::new(AuditSink::memory()),
        });
        Lab {
            st: ApiState {
                soar,
                auth: Arc::new(Auth::new(Directory::parse(&yaml).unwrap())),
            },
            tokens,
            _os: os,
        }
    }

    async fn send(st: &ApiState, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let mut req = req;
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>(
            "172.19.0.3:40000".parse().unwrap(),
        ));
        let resp = router(st.clone()).oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn bearer(method: &str, uri: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("x-siem-request", "1")
            .body(Body::empty())
            .unwrap()
    }

    fn login_req(user: &str, pw: &str) -> Request<Body> {
        Request::post("/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("username={user}&password={pw}")))
            .unwrap()
    }

    #[tokio::test]
    async fn routes_require_an_identity_and_the_right_role() {
        let lab = lab().await;
        let st = &lab.st;
        // sans identité
        let (s, _, _) = send(
            st,
            Request::get("/api/actions").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        // l'ancien jeton partagé ou un jeton inventé ne valent rien
        let (s, _, _) = send(st, bearer("GET", "/api/actions", "siem_faux")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        // viewer : lecture oui, décision non (403, journalisé)
        let (s, _, _) = send(st, bearer("GET", "/api/actions", &lab.tokens["victor"])).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, body) = send(
            st,
            bearer("POST", "/api/actions/x/approve", &lab.tokens["victor"]),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        let denied = st.soar.audit.entries();
        assert!(
            denied
                .iter()
                .any(|e| e.action == "authz.denied" && e.actor == "victor")
        );
        // responder : la décision est autorisée (action inconnue -> 409), et journalisée
        let (s, _, body) = send(
            st,
            bearer("POST", "/api/actions/x/approve", &lab.tokens["rita"]),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{body}");
        let e = st.soar.audit.entries();
        assert!(
            e.iter()
                .any(|e| e.action == "soar.approve.request" && e.actor == "rita")
        );
        assert!(e.iter().any(|e| e.action == "soar.approve"
            && e.actor == "rita"
            && e.outcome == Outcome::Failure));
        // whoami : identité authentifiée
        let (s, _, body) = send(st, bearer("GET", "/api/whoami", &lab.tokens["ada"])).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("\"ada\"") && body.contains("admin"), "{body}");
    }

    #[tokio::test]
    async fn decisions_need_the_csrf_header() {
        let lab = lab().await;
        let req = Request::post("/api/actions/x/approve")
            .header("authorization", format!("Bearer {}", lab.tokens["rita"]))
            .body(Body::empty())
            .unwrap();
        let (s, _, _) = send(&lab.st, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn browser_login_sets_a_strict_session_cookie() {
        let lab = lab().await;
        let st = &lab.st;
        // page protégée : redirection vers la connexion
        let (s, h, _) = send(st, Request::get("/").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(h["location"], "/login");
        // mauvais mot de passe
        let (s, h, _) = send(st, login_req("rita", "faux")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(h.get("set-cookie").is_none());
        // bon mot de passe : cookie HttpOnly, SameSite=Strict
        let (s, h, _) = send(st, login_req("rita", PW)).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        let cookie = h["set-cookie"].to_str().unwrap().to_owned();
        assert!(
            cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
            "{cookie}"
        );
        let session = cookie.split(';').next().unwrap().to_owned();
        let req = Request::get("/api/whoami")
            .header("cookie", &session)
            .body(Body::empty())
            .unwrap();
        let (s, _, body) = send(st, req).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("rita"));
        // déconnexion : la session ne vaut plus rien
        let req = Request::post("/logout")
            .header("cookie", &session)
            .header("x-siem-request", "1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(st, req).await.0, StatusCode::NO_CONTENT);
        let req = Request::get("/api/whoami")
            .header("cookie", &session)
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(st, req).await.0, StatusCode::UNAUTHORIZED);
        // compte supprimé du fichier : sa session encore ouverte est refusée aussitôt
        let (_, h, _) = send(st, login_req("rita", PW)).await;
        let session = h["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let whoami = |s: &str| {
            Request::get("/api/whoami")
                .header("cookie", s)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(send(st, whoami(&session)).await.0, StatusCode::OK);
        st.auth
            .replace_directory(Directory::parse("users: []").unwrap());
        assert_eq!(send(st, whoami(&session)).await.0, StatusCode::UNAUTHORIZED);
        let actions: Vec<String> = st
            .soar
            .audit
            .entries()
            .into_iter()
            .map(|e| e.action)
            .collect();
        for a in ["login.failure", "login.success", "logout"] {
            assert!(actions.iter().any(|x| x == a), "{a} absent de {actions:?}");
        }
    }

    #[tokio::test]
    async fn repeated_failures_lock_the_account() {
        let lab = lab().await;
        for _ in 0..5 {
            assert_eq!(
                send(&lab.st, login_req("rita", "faux")).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        // même le bon mot de passe est refusé pendant le verrouillage
        assert_eq!(
            send(&lab.st, login_req("rita", PW)).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(
            lab.st
                .soar
                .audit
                .entries()
                .iter()
                .any(|e| e.action == "login.locked")
        );
    }

    #[test]
    fn pages_never_use_inner_html_and_escape_nothing_from_clients() {
        assert!(
            !PAGE.contains("innerHTML"),
            "données de l'alerte : textContent seulement"
        );
        assert!(!LOGIN_PAGE.contains("<script"));
    }
}
