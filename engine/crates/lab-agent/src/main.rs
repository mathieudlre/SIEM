//! lab-agent : agent de réponse installé sur victim-linux, comme un EDR.
//!
//! API HTTPS (port 7070), appelée uniquement par le SOAR :
//!   POST /v1/block-ip        {"ip": "...", "durationsecs": 3600}
//!   POST /v1/unblock-ip      {"ip": "..."}
//!   POST /v1/disable-account {"user": "..."}
//!   POST /v1/enable-account  {"user": "..."}
//!   POST /v1/isolate         {}
//!   POST /v1/release         {}
//!   GET  /v1/status
//!
//! Triple contrôle d'accès (ADR-0007) :
//!   1. HTTPS à certificat client OBLIGATOIRE, signé par la CA du lab et portant
//!      l'identité LAB_AGENT_CLIENT_NAME (siem-soar) dans son subjectAltName ;
//!   2. jeton (Authorization: Bearer) ;
//!   3. adresse source (seuls les hôtes de LAB_AGENT_ALLOWED_HOSTS, en pratique siem-soar).
//!
//! Cibles protégées : on ne bloque jamais l'infrastructure du SIEM, on ne verrouille
//! jamais root. Chaque action est écrite dans le syslog de l'hôte.

mod ops;

use anyhow::Context;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ops::Cmd;
use serde::Deserialize;
use serde_json::{Value, json};
use siem_auth::secret_eq;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_rustls::rustls;
use tower::ServiceExt;
use tracing::{info, warn};

/// Comptes jamais verrouillables
const PROTECTED_USERS: &[&str] = &["root"];
/// Durée de blocage maximale acceptée (7 jours)
const MAX_BLOCK_SECS: u64 = 7 * 24 * 3600;

pub struct AgentState {
    token: String,
    allowed_hosts: Vec<String>,
    protected_hosts: Vec<String>,
    log_collectors: Vec<String>,
    /// Exécute vraiment les commandes (false dans les tests)
    execute: bool,
    resolved: Mutex<Resolved>,
    /// Comptes du « directory » simulé du lab, en plus des comptes locaux
    directory: BTreeSet<String>,
    disabled: Mutex<BTreeSet<String>>,
    /// Commandes lancées (tests)
    pub journal: Mutex<Vec<Cmd>>,
}

#[derive(Default)]
struct Resolved {
    at: Option<Instant>,
    allowed: Vec<IpAddr>,
    protected: Vec<IpAddr>,
    collectors: Vec<IpAddr>,
}

type Shared = Arc<AgentState>;
type Reply = (StatusCode, Json<Value>);

fn resolve(hosts: &[String]) -> Vec<IpAddr> {
    hosts
        .iter()
        .filter_map(|h| (h.as_str(), 0).to_socket_addrs().ok())
        .flatten()
        .map(|a| a.ip())
        .collect()
}

impl AgentState {
    /// Adresses des hôtes autorisés / protégés, résolues par le DNS de Docker
    /// (cache de 30 s : une adresse peut changer si un conteneur est recréé).
    fn addresses(&self) -> (Vec<IpAddr>, Vec<IpAddr>, Vec<IpAddr>) {
        self.addresses_max_age(Duration::from_secs(30))
    }

    fn addresses_max_age(&self, max_age: Duration) -> (Vec<IpAddr>, Vec<IpAddr>, Vec<IpAddr>) {
        let mut r = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
        if r.at.is_none_or(|t| t.elapsed() > max_age) {
            r.allowed = resolve(&self.allowed_hosts);
            r.protected = resolve(&self.protected_hosts);
            r.collectors = resolve(&self.log_collectors);
            r.at = Some(Instant::now());
        }
        (r.allowed.clone(), r.protected.clone(), r.collectors.clone())
    }

    fn run(&self, cmd: &Cmd) -> Result<String, String> {
        self.journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(cmd.clone());
        if !self.execute {
            return Ok(String::new());
        }
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new(cmd.program)
            .args(&cmd.args)
            .stdin(if cmd.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{} : {e}", cmd.program))?;
        if let (Some(input), Some(mut stdin)) = (&cmd.stdin, child.stdin.take()) {
            stdin
                .write_all(input.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{} {:?} : {}",
                cmd.program,
                cmd.args,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    fn audit(&self, message: &str) {
        info!("{message}");
        let _ = self.run(&ops::syslog(message));
    }

    fn user_exists_locally(&self, user: &str) -> bool {
        !self.execute
            || std::process::Command::new("id")
                .args(["-u", "--", user])
                .output()
                .is_ok_and(|o| o.status.success())
    }
}

fn authorize(st: &AgentState, peer: SocketAddr, headers: &HeaderMap) -> Result<(), Reply> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if !token.is_some_and(|t| secret_eq(t, &st.token)) {
        warn!(%peer, "requête refusée : jeton absent ou invalide");
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "jeton invalide"})),
        ));
    }
    let (mut allowed, _, _) = st.addresses();
    if !allowed.contains(&peer.ip()) {
        // Jeton valide mais adresse inconnue : siem-soar a peut-être été recréé avec
        // une autre IP. On re-résout tout de suite (au plus toutes les 2 s) au lieu
        // d'attendre la fin du cache de 30 s.
        allowed = st.addresses_max_age(Duration::from_secs(2)).0;
    }
    if !allowed.contains(&peer.ip()) {
        warn!(%peer, "requête refusée : adresse source non autorisée");
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "adresse source non autorisée"})),
        ));
    }
    Ok(())
}

fn ok(detail: String, rollback: Value) -> Reply {
    (
        StatusCode::OK,
        Json(json!({"ok": true, "detail": detail, "rollback": rollback})),
    )
}

fn fail(code: StatusCode, msg: String) -> Reply {
    (code, Json(json!({"ok": false, "error": msg})))
}

#[derive(Deserialize)]
struct IpReq {
    ip: String,
    #[serde(default = "default_duration")]
    duration_secs: u64,
}
fn default_duration() -> u64 {
    3600
}

#[derive(Deserialize)]
struct UserReq {
    user: String,
}

async fn block_ip(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<IpReq>,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    let ip = match ops::validate_ip(&r.ip) {
        Ok(ip) => ip,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    let (allowed, protected, collectors) = st.addresses();
    if allowed.contains(&ip) || protected.contains(&ip) || collectors.contains(&ip) {
        return fail(
            StatusCode::FORBIDDEN,
            format!("{ip} est une adresse de l'infrastructure du SIEM : blocage refusé"),
        );
    }
    let secs = r.duration_secs.clamp(60, MAX_BLOCK_SECS);
    match st.run(&ops::block_ip(ip, secs)) {
        // déjà présente : idempotent
        Ok(_) => {}
        Err(e) if e.contains("File exists") => {}
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    st.audit(&format!(
        "SOAR : IP {ip} bloquée sur le firewall pour {secs} s"
    ));
    ok(
        format!("{ip} bloquée pour {secs} s"),
        json!({"endpoint": "/v1/unblock-ip", "body": {"ip": ip.to_string()}}),
    )
}

async fn unblock_ip(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<IpReq>,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    let ip = match ops::validate_ip(&r.ip) {
        Ok(ip) => ip,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    match st.run(&ops::unblock_ip(ip)) {
        Ok(_) => {}
        // déjà expirée ou absente : le résultat voulu est atteint
        Err(e) if e.contains("No such file") || e.contains("does not exist") => {}
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    st.audit(&format!("SOAR : IP {ip} débloquée (retour arrière)"));
    ok(format!("{ip} débloquée"), Value::Null)
}

async fn disable_account(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<UserReq>,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    if let Err(e) = ops::validate_user(&r.user) {
        return fail(StatusCode::BAD_REQUEST, e);
    }
    if PROTECTED_USERS.contains(&r.user.as_str()) {
        return fail(
            StatusCode::FORBIDDEN,
            format!("le compte {} est protégé", r.user),
        );
    }
    let local = st.user_exists_locally(&r.user);
    if !local && !st.directory.contains(&r.user) {
        return fail(
            StatusCode::NOT_FOUND,
            format!("compte inconnu : {}", r.user),
        );
    }
    if local {
        if let Err(e) = st.run(&ops::lock_user(&r.user)) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        // pkill renvoie 1 s'il n'y a aucune session : ce n'est pas une erreur
        let _ = st.run(&ops::kill_sessions(&r.user));
    }
    st.disabled
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(r.user.clone());
    let scope = if local {
        "compte local verrouillé et sessions fermées"
    } else {
        "compte désactivé dans le directory simulé"
    };
    st.audit(&format!("SOAR : compte {} désactivé ({scope})", r.user));
    ok(
        format!("{} : {scope}", r.user),
        json!({"endpoint": "/v1/enable-account", "body": {"user": r.user}}),
    )
}

async fn enable_account(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<UserReq>,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    if let Err(e) = ops::validate_user(&r.user) {
        return fail(StatusCode::BAD_REQUEST, e);
    }
    if st.user_exists_locally(&r.user)
        && let Err(e) = st.run(&ops::unlock_user(&r.user))
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    st.disabled
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&r.user);
    st.audit(&format!(
        "SOAR : compte {} réactivé (retour arrière)",
        r.user
    ));
    ok(format!("{} réactivé", r.user), Value::Null)
}

async fn isolate(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    let (allowed, _, collectors) = st.addresses();
    if allowed.is_empty() {
        // sans adresse de gestion, l'isolement serait irréversible à distance
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "aucune adresse de gestion résolue : isolement refusé".into(),
        );
    }
    if let Err(e) = st.run(&ops::isolate(&allowed, &collectors)) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    st.audit("SOAR : hôte isolé du réseau (quarantaine), seuls le SOAR et l'envoi des logs restent ouverts");
    ok(
        "hôte isolé".into(),
        json!({"endpoint": "/v1/release", "body": {}}),
    )
}

async fn release(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    match st.run(&ops::release()) {
        Ok(_) => {}
        Err(e) if e.contains("No such file") || e.contains("does not exist") => {}
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    st.audit("SOAR : isolement levé (retour arrière)");
    ok("isolement levé".into(), Value::Null)
}

async fn status(
    State(st): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Reply {
    if let Err(e) = authorize(&st, peer, &headers) {
        return e;
    }
    let blocklist = st
        .run(&ops::list_blocklist())
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let quarantined = st.execute
        && std::process::Command::new("nft")
            .args(["list", "table", "inet", ops::QUARANTINE_TABLE])
            .output()
            .is_ok_and(|o| o.status.success());
    let disabled: Vec<String> = st
        .disabled
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    (
        StatusCode::OK,
        Json(
            json!({"blocklist": blocklist, "quarantined": quarantined, "disabled_accounts": disabled}),
        ),
    )
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/v1/block-ip", post(block_ip))
        .route("/v1/unblock-ip", post(unblock_ip))
        .route("/v1/disable-account", post(disable_account))
        .route("/v1/enable-account", post(enable_account))
        .route("/v1/isolate", post(isolate))
        .route("/v1/release", post(release))
        .route("/v1/status", get(status))
        .with_state(state)
}

fn list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.into())
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let token_file = std::env::var("LAB_AGENT_TOKEN_FILE")
        .unwrap_or_else(|_| "/run/secrets/lab_agent_token".into());
    let token = std::fs::read_to_string(&token_file)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    anyhow::ensure!(
        token.len() >= 16,
        "jeton absent ou trop court ({token_file})"
    );
    let state = Arc::new(AgentState {
        token,
        allowed_hosts: list("LAB_AGENT_ALLOWED_HOSTS", "siem-soar"),
        protected_hosts: list("LAB_AGENT_PROTECTED_HOSTS", "vector,siem-soar"),
        log_collectors: list("LAB_AGENT_LOG_COLLECTORS", "vector"),
        execute: true,
        resolved: Mutex::new(Resolved::default()),
        directory: list(
            "LAB_AGENT_DIRECTORY",
            "administrator,bob,svc-backup2,dev-alice",
        )
        .into_iter()
        .collect(),
        disabled: Mutex::new(BTreeSet::new()),
        journal: Mutex::new(vec![]),
    });
    let tls_dir = std::env::var("LAB_AGENT_TLS_DIR").unwrap_or_else(|_| "/etc/siem/tls".into());
    let tls_dir = std::path::Path::new(&tls_dir);
    let tls = siem_auth::tls::server_config_from_files(
        &tls_dir.join("ca.crt"),
        &tls_dir.join("server.crt"),
        &tls_dir.join("server.key"),
    )
    .context("configuration TLS de l'agent")?;
    let client_name = std::env::var("LAB_AGENT_CLIENT_NAME").unwrap_or_else(|_| "siem-soar".into());
    let addr = SocketAddr::from(([0, 0, 0, 0], ops::AGENT_PORT));
    info!(%addr, client = %client_name, "lab-agent à l'écoute (HTTPS, certificat client obligatoire)");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    serve_mtls(listener, router(state), Arc::new(tls), client_name).await;
    Ok(())
}

/// Sert `app` en HTTPS : chaque connexion doit présenter un certificat client de
/// la CA du lab portant l'identité `client_name`, sinon elle est fermée avant
/// toute lecture de requête (le jeton n'est jamais exposé ni testé).
async fn serve_mtls(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: Arc<rustls::ServerConfig>,
    client_name: String,
) {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("accept : {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, app, client_name) = (acceptor.clone(), app.clone(), client_name.clone());
        tokio::spawn(async move {
            let stream =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        warn!(%peer, "connexion TLS refusée : {e}");
                        return;
                    }
                    Err(_) => {
                        warn!(%peer, "connexion TLS refusée : délai dépassé");
                        return;
                    }
                };
            if !siem_auth::tls::peer_is(stream.get_ref().1.peer_certificates(), &client_name) {
                warn!(%peer, expected = %client_name, "certificat client refusé : identité inattendue");
                return;
            }
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo(peer));
                    app.clone().oneshot(req)
                },
            );
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await
            {
                warn!(%peer, "connexion HTTP : {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;

    const TOKEN: &str = "jeton-de-test-suffisamment-long";

    fn state() -> Shared {
        state_allowing("172.19.0.9")
    }

    pub(super) fn state_allowing(source: &str) -> Shared {
        Arc::new(AgentState {
            token: TOKEN.into(),
            allowed_hosts: vec![],
            protected_hosts: vec![],
            log_collectors: vec![],
            execute: false,
            resolved: Mutex::new(Resolved {
                at: Some(Instant::now()),
                allowed: vec![source.parse().unwrap()],
                protected: vec!["172.19.0.4".parse().unwrap()],
                collectors: vec!["172.19.0.4".parse().unwrap()],
            }),
            directory: ["administrator".to_string()].into_iter().collect(),
            disabled: Mutex::new(BTreeSet::new()),
            journal: Mutex::new(vec![]),
        })
    }

    async fn call(
        st: &Shared,
        from: &str,
        token: Option<&str>,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::post(path).header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>(
            format!("{from}:40000").parse().unwrap(),
        ));
        let resp = router(st.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn requires_token_and_allowed_source() {
        let st = state();
        let body = json!({"ip": "203.0.113.77"});
        assert_eq!(
            call(&st, "172.19.0.9", None, "/v1/block-ip", body.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &st,
                "172.19.0.9",
                Some("mauvais"),
                "/v1/block-ip",
                body.clone()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        // bon jeton, mais depuis l'attaquant : refusé
        assert_eq!(
            call(&st, "172.19.0.2", Some(TOKEN), "/v1/block-ip", body.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(
            st.journal.lock().unwrap().is_empty(),
            "aucune commande lancée"
        );
        let (code, resp) = call(&st, "172.19.0.9", Some(TOKEN), "/v1/block-ip", body).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(resp["rollback"]["endpoint"], "/v1/unblock-ip");
    }

    #[tokio::test]
    async fn refuses_to_block_siem_infrastructure_or_bad_input() {
        let st = state();
        for ip in [
            "172.19.0.4",
            "172.19.0.9",
            "127.0.0.1",
            "1.2.3.4 } ; flush ruleset ; {",
        ] {
            let (code, _) = call(
                &st,
                "172.19.0.9",
                Some(TOKEN),
                "/v1/block-ip",
                json!({"ip": ip}),
            )
            .await;
            assert!(code.is_client_error(), "{ip} : {code}");
        }
    }

    #[tokio::test]
    async fn accounts_protected_unknown_and_simulated_directory() {
        let st = state();
        let root = call(
            &st,
            "172.19.0.9",
            Some(TOKEN),
            "/v1/disable-account",
            json!({"user": "root"}),
        )
        .await;
        assert_eq!(root.0, StatusCode::FORBIDDEN);
        let inject = call(
            &st,
            "172.19.0.9",
            Some(TOKEN),
            "/v1/disable-account",
            json!({"user": "-e;id"}),
        )
        .await;
        assert_eq!(inject.0, StatusCode::BAD_REQUEST);
        let (code, resp) = call(
            &st,
            "172.19.0.9",
            Some(TOKEN),
            "/v1/disable-account",
            json!({"user": "administrator"}),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(resp["rollback"]["body"]["user"], "administrator");
        let cmds = st.journal.lock().unwrap().clone();
        assert!(
            cmds.iter()
                .any(|c| c.program == "usermod" && c.args == ["-L", "--", "administrator"])
        );
    }

    #[tokio::test]
    async fn isolation_allows_management_and_logs_and_is_reversible() {
        let st = state();
        let (code, resp) = call(&st, "172.19.0.9", Some(TOKEN), "/v1/isolate", json!({})).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(resp["rollback"]["endpoint"], "/v1/release");
        let rules = st
            .journal
            .lock()
            .unwrap()
            .iter()
            .find_map(|c| c.stdin.clone())
            .unwrap();
        assert!(rules.contains("ip saddr { 172.19.0.9 } tcp dport 7070 accept"));
        assert_eq!(
            call(&st, "172.19.0.9", Some(TOKEN), "/v1/release", json!({}))
                .await
                .0,
            StatusCode::OK
        );
    }
}

#[cfg(test)]
mod mtls_tests {
    //! Bout en bout : vrai port TCP, vrai client HTTPS (reqwest), certificats
    //! générés pour le test par une CA jetable.
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };

    /// même jeton que l'état de test
    const TOKEN: &str = "jeton-de-test-suffisamment-long";

    struct Ca {
        pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    fn ca() -> Ca {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let key = KeyPair::generate().unwrap();
        let pem = p.self_signed(&key).unwrap().pem();
        Ca {
            pem,
            issuer: Issuer::new(p, key),
        }
    }

    fn leaf(ca: &Ca, dns: &str, eku: ExtendedKeyUsagePurpose) -> (String, String) {
        let mut p = CertificateParams::new(vec![dns.to_owned()]).unwrap();
        p.extended_key_usages = vec![eku];
        let key = KeyPair::generate().unwrap();
        (
            p.signed_by(&key, &ca.issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    }

    /// Agent HTTPS sur un port libre de 127.0.0.1 ; renvoie son URL
    async fn agent(lab: &Ca) -> String {
        let (crt, key) = leaf(lab, "localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let tls = siem_auth::tls::server_config(lab.pem.as_bytes(), crt.as_bytes(), key.as_bytes())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(serve_mtls(
            listener,
            router(super::tests::state_allowing("127.0.0.1")),
            Arc::new(tls),
            "siem-soar".into(),
        ));
        format!("https://localhost:{port}/v1/status")
    }

    fn client(lab: &Ca, identity: Option<(String, String)>) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(lab.pem.as_bytes()).unwrap()]);
        if let Some((crt, key)) = identity {
            b = b.identity(reqwest::Identity::from_pem(format!("{crt}{key}").as_bytes()).unwrap());
        }
        b.build().unwrap()
    }

    #[tokio::test]
    async fn only_the_soar_certificate_reaches_the_api() {
        let lab = ca();
        let url = agent(&lab).await;
        let soar = leaf(&lab, "siem-soar", ExtendedKeyUsagePurpose::ClientAuth);

        // certificat de siem-soar + jeton : accepté
        let r = client(&lab, Some(soar.clone()))
            .get(&url)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        // certificat de siem-soar sans jeton : refusé par l'application
        let r = client(&lab, Some(soar)).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 401);
        // sans certificat client : connexion refusée, aucune réponse HTTP
        assert!(
            client(&lab, None)
                .get(&url)
                .bearer_auth(TOKEN)
                .send()
                .await
                .is_err()
        );
        // certificat du lab, mais d'un autre service : connexion fermée
        let engine = leaf(&lab, "siem-engine", ExtendedKeyUsagePurpose::ClientAuth);
        assert!(
            client(&lab, Some(engine))
                .get(&url)
                .bearer_auth(TOKEN)
                .send()
                .await
                .is_err()
        );
        // certificat « siem-soar » d'une autre autorité : connexion refusée
        let other = ca();
        let forged = leaf(&other, "siem-soar", ExtendedKeyUsagePurpose::ClientAuth);
        assert!(
            client(&lab, Some(forged))
                .get(&url)
                .bearer_auth(TOKEN)
                .send()
                .await
                .is_err()
        );
    }
}
