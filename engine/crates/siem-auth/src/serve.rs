//! Serveur HTTPS à TLS mutuel pour une application axum (ADR-0007).
//!
//! Utilisé par `lab-agent` (client attendu : `siem-soar`), `siem-soar` (client
//! attendu : `siem-api`) et l'écoute interne de `siem-api` (client attendu :
//! `siem-soar`). Chaque connexion doit présenter un certificat client de la CA
//! du lab portant l'identité attendue ; sinon elle est fermée avant toute
//! lecture de requête.

use axum::Router;
use axum::extract::ConnectInfo;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use tracing::warn;

/// Sert `app` en HTTPS sur `listener` ; ne rend la main qu'à l'arrêt du processus.
pub async fn serve_mtls(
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
            if !crate::tls::peer_is(stream.get_ref().1.peer_certificates(), &client_name) {
                warn!(%peer, expected = %client_name, "certificat client refusé : identité inattendue");
                return;
            }
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo::<SocketAddr>(peer));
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

/// Client HTTPS présentant le certificat `cert_pem` + `key_pem` et ne faisant
/// confiance qu'à la CA `ca_pem` (appels de service à service en mTLS).
pub fn mtls_client(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> anyhow::Result<reqwest::Client> {
    use anyhow::Context;
    let mut identity = cert_pem.to_vec();
    identity.extend_from_slice(b"\n");
    identity.extend_from_slice(key_pem);
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(ca_pem).context("CA")?])
        .identity(reqwest::Identity::from_pem(&identity).context("identité TLS")?)
        .timeout(Duration::from_secs(15))
        .build()
        .context("client HTTPS")
}

/// [`mtls_client`] à partir des fichiers `ca.crt`, `client.crt`, `client.key` de `dir`.
pub fn mtls_client_from_dir(dir: &std::path::Path) -> anyhow::Result<reqwest::Client> {
    use anyhow::Context;
    let read = |n: &str| {
        let p = dir.join(n);
        std::fs::read(&p).with_context(|| format!("lecture de {}", p.display()))
    };
    mtls_client(&read("ca.crt")?, &read("client.crt")?, &read("client.key")?)
}
