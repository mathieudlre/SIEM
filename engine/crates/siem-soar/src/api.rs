//! API d'approbation (port 9102) et page HTML avec les boutons.
//!
//! Authentification : jeton SOAR_API_TOKEN, en « Bearer » (siemctl) ou en mot de
//! passe Basic (navigateur ; le nom d'utilisateur saisi sert de signature).
//! Anti-CSRF : toute requête POST doit porter l'en-tête X-SIEM-Request. Une page
//! web étrangère ne peut pas l'ajouter sans autorisation (CORS) : elle ne peut
//! donc pas déclencher une approbation à l'insu de l'analyste connecté.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

use crate::soar::Soar;

#[derive(Clone)]
pub struct ApiState {
    pub soar: Arc<Soar>,
    pub token: String,
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn decode_base64(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = vec![];
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        buf = (buf << 6) | ALPHABET.iter().position(|&a| a == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// "Basic <base64(utilisateur:mot de passe)>" -> (utilisateur, mot de passe)
fn basic_credentials(b64: &str) -> Option<(String, String)> {
    let text = String::from_utf8(decode_base64(b64)?).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// Renvoie le nom de l'auteur, ou la réponse 401.
#[allow(clippy::result_large_err)]
fn authenticate(headers: &HeaderMap, token: &str) -> Result<String, Response> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Some(t) = value.strip_prefix("Bearer ")
        && same(t, token)
    {
        return Ok("api".into());
    }
    if let Some((user, pass)) = value.strip_prefix("Basic ").and_then(basic_credentials)
        && same(&pass, token)
    {
        // Le nom saisi signe la décision dans le journal : on le nettoie
        let by: String = user
            .chars()
            .filter(|c| c.is_alphanumeric() || "-_.@".contains(*c))
            .take(64)
            .collect();
        return Ok(if by.is_empty() { "analyste".into() } else { by });
    }
    Err((
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"SIEM lab - SOAR\"")],
        "authentification requise",
    )
        .into_response())
}

#[allow(clippy::result_large_err)]
fn csrf(headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key("x-siem-request") {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "en-tête X-SIEM-Request manquant (protection CSRF)",
        )
            .into_response())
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
    if let Err(r) = authenticate(&headers, &st.token) {
        return r;
    }
    match st.soar.store.list(q.status.as_deref(), 100).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, format!("{e:#}")).into_response(),
    }
}

async fn show(State(st): State<ApiState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = authenticate(&headers, &st.token) {
        return r;
    }
    match st.soar.store.get(&id).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "action inconnue").into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, format!("{e:#}")).into_response(),
    }
}

async fn decide(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Path((id, verb)): Path<(String, String)>,
) -> Response {
    let by = match authenticate(&headers, &st.token) {
        Ok(by) => by,
        Err(r) => return r,
    };
    if let Err(r) = csrf(&headers) {
        return r;
    }
    let result = match verb.as_str() {
        "approve" => st.soar.approve(&id, &by).await,
        "reject" => st.soar.reject(&id, &by).await,
        "rollback" => st.soar.rollback(&id, &by).await,
        _ => return (StatusCode::NOT_FOUND, "action inconnue").into_response(),
    };
    match result {
        Ok(r) => Json(r).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

async fn page(State(st): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate(&headers, &st.token) {
        return r;
    }
    Html(PAGE).into_response()
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/health", get(|| async { "ok" }))
        .route("/api/actions", get(list))
        .route("/api/actions/{id}", get(show))
        .route("/api/actions/{id}/{verb}", post(decide))
        .with_state(state)
}

/// Page de validation. Les données affichées viennent en partie de l'attaquant :
/// elles sont insérées avec textContent, JAMAIS avec innerHTML (pas de XSS).
const PAGE: &str = r#"<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><title>SIEM lab — Réponse (SOAR)</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#f6f7f9;color:#1d2330}
h1{font-size:1.3rem}table{border-collapse:collapse;width:100%;background:#fff}
th,td{border-bottom:1px solid #dde1e6;padding:.45rem .6rem;text-align:left;font-size:.9rem;vertical-align:top}
th{background:#eef1f5}.s{font-weight:600}.pending_approval{color:#b45309}.executed{color:#047857}
.failed,.rollback_failed{color:#b91c1c}.rolled_back,.rejected,.expired{color:#6b7280}.simulated{color:#2563eb}
button{margin-right:.3rem;cursor:pointer}small{color:#6b7280}
</style></head><body>
<h1>Réponse automatisée (SOAR) — actions proposées</h1>
<p><small>Mode global : voir SOAR_MAX_MODE. Toute décision est signée du nom d'utilisateur saisi à la connexion et journalisée.</small></p>
<table><thead><tr><th>Créée</th><th>Statut</th><th>Mode</th><th>Action</th><th>Cible</th><th>Playbook / alerte</th><th>Décision</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
function cell(tr, text, cls){const td=document.createElement('td');td.textContent=text;if(cls)td.className=cls;tr.appendChild(td);return td;}
async function act(id, verb){
  const r = await fetch('/api/actions/'+encodeURIComponent(id)+'/'+verb, {method:'POST', headers:{'X-SIEM-Request':'1'}, credentials:'same-origin'});
  if(!r.ok){const e=await r.json().catch(()=>({error:r.statusText}));alert(e.error||r.statusText);}
  load();
}
async function load(){
  const r = await fetch('/api/actions', {credentials:'same-origin'});
  const rows = document.getElementById('rows'); rows.replaceChildren();
  for (const a of await r.json()) {
    const tr = document.createElement('tr');
    cell(tr, new Date(a['@timestamp']).toLocaleString());
    cell(tr, a.status, 's '+a.status);
    cell(tr, a.mode);
    cell(tr, a.action.type);
    cell(tr, a.action.target);
    const pb = cell(tr, a.playbook.name + ' — ' + a.alert.rule);
    const sm = document.createElement('small'); sm.textContent = ' ' + (a.history.at(-1)||{}).detail; pb.appendChild(document.createElement('br')); pb.appendChild(sm);
    const td = cell(tr, '');
    const btn = (label, verb) => {const b=document.createElement('button');b.textContent=label;b.onclick=()=>act(a.id, verb);td.appendChild(b);};
    if (a.status === 'pending_approval') { btn('Approuver','approve'); btn('Refuser','reject'); }
    if (a.status === 'executed' || a.status === 'rollback_failed') { btn('Retour arrière','rollback'); }
    rows.appendChild(tr);
  }
}
load(); setInterval(load, 10000);
</script></body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_decoding_and_signature_sanitizing() {
        // "alice:secret" en base64
        assert_eq!(decode_base64("YWxpY2U6c2VjcmV0").unwrap(), b"alice:secret");
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            "Basic YWxpY2U6c2VjcmV0".parse().unwrap(),
        );
        assert_eq!(authenticate(&h, "secret").unwrap(), "alice");
        assert!(authenticate(&h, "autre").is_err());
        // nom d'utilisateur hostile : nettoyé avant d'entrer dans le journal
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            "Basic PHNjcmlwdD46c2VjcmV0".parse().unwrap(),
        ); // "<script>:secret"
        assert_eq!(authenticate(&h, "secret").unwrap(), "script");
    }

    #[test]
    fn csrf_header_is_required() {
        assert!(csrf(&HeaderMap::new()).is_err());
        let mut h = HeaderMap::new();
        h.insert("x-siem-request", "1".parse().unwrap());
        assert!(csrf(&h).is_ok());
    }

    #[test]
    fn page_never_uses_inner_html() {
        assert!(
            !PAGE.contains("innerHTML"),
            "les données de l'alerte doivent passer par textContent"
        );
    }
}
