//! siem-api : plan de contrôle (lot 6, ADR-0004 et ADR-0005).
//!
//!   siem-api            service : API, interface de triage, alimentation depuis NATS
//!   siem-api migrate    applique les migrations (compte de migration, one-shot)
//!   siem-api healthcheck
//!
//! Le service tourne avec un compte PostgreSQL SANS droit de modifier le schéma ;
//! seul le conteneur de migration utilise le compte propriétaire des tables.

mod assets;
#[macro_use]
mod db;
mod assist;
mod incident;
mod incident_db;
mod incident_web;
mod ingest;
mod internal;
mod live;
mod priority;
mod report;
mod search;
mod soar;
mod web;
mod workflow;

use anyhow::{Context, Result};
use metrics_exporter_prometheus::PrometheusBuilder;
use sqlx::postgres::PgConnectOptions;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// Secret lu dans le fichier `<NOM>_FILE` (secret Docker), sinon dans `<NOM>`
fn secret(name: &str) -> Result<String> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        return Ok(std::fs::read_to_string(&path)
            .with_context(|| format!("lecture de {path}"))?
            .trim()
            .to_owned());
    }
    std::env::var(name).with_context(|| format!("{name} ou {name}_FILE manquant"))
}

fn pg_options(user_var: &str, default_user: &str, password_var: &str) -> Result<PgConnectOptions> {
    Ok(PgConnectOptions::new()
        .host(&env_or("PG_HOST", "postgres"))
        .port(env_or("PG_PORT", "5432").parse()?)
        .database(&env_or("PG_DATABASE", "siem"))
        .username(&env_or(user_var, default_user))
        .password(&secret(password_var)?)
        .application_name("siem-api"))
}

fn healthcheck() -> bool {
    use std::io::{Read, Write};
    let addr: SocketAddr = ([127, 0, 0, 1], 9104).into();
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /health HTTP/1.0\r\n\r\n").is_err() {
        return false;
    }
    let mut buf = [0u8; 12];
    s.read(&mut buf).is_ok_and(|n| buf[..n].ends_with(b" 200"))
}

#[tokio::main]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("healthcheck") => std::process::exit(if healthcheck() { 0 } else { 1 }),
        Some("migrate") => {
            tracing_subscriber::fmt().with_target(false).init();
            let opts = pg_options("PG_MIGRATE_USER", "siem_migrate", "PG_MIGRATE_PASSWORD")?;
            let pool = db::connect_with(opts).await?;
            db::MIGRATOR.run(&pool).await.context("migrations")?;
            info!("migrations appliquées");
            return Ok(());
        }
        _ => {}
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();

    let pool = db::connect_with(pg_options("PG_USER", "siem_api", "PG_PASSWORD")?).await?;
    let ca_pem = match std::env::var("OPENSEARCH_CA_FILE")
        .ok()
        .filter(|s| !s.is_empty())
    {
        Some(p) => Some(std::fs::read(&p).with_context(|| format!("lecture de {p}"))?),
        None => None,
    };
    let os = Arc::new(search::OpenSearch::new(
        &env_or("OPENSEARCH_URL", "https://opensearch:9200"),
        &env_or("OPENSEARCH_USER", "siem-api"),
        &secret("OPENSEARCH_PASSWORD")?,
        ca_pem.as_deref(),
    )?);
    let users_file = PathBuf::from(env_or("SIEM_USERS_FILE", "/run/secrets/siem_users"));
    let gate = Arc::new(siem_auth::gate::Gate::new(siem_auth::gate::load_users(
        &users_file,
    )));
    tokio::spawn(siem_auth::gate::watch_users(users_file, gate.clone()));

    PrometheusBuilder::new()
        .with_http_listener(env_or("METRICS_ADDR", "0.0.0.0:9105").parse::<SocketAddr>()?)
        .install()?;

    // Alertes depuis NATS (TLS mutuel)
    let (nats_opts, nats_tls) = siem_auth::nats::connect_options(
        "siem-api",
        env_or("NATS_USER", "api"),
        secret("NATS_PASSWORD")?,
    )?;
    info!(tls = nats_tls, "connexion à NATS");
    let client = nats_opts
        .connect(env_or("NATS_URL", "nats://nats:4222"))
        .await
        .context("connexion à NATS")?;
    let consumer = ingest::consumer(&async_nats::jetstream::new(client)).await?;
    // Regroupement automatique en incidents (lot 7) : règles relues au démarrage
    let rules_file = env_or("INCIDENT_RULES_FILE", "/etc/siem/incidents/grouping.yml");
    let rules = match std::fs::read_to_string(&rules_file) {
        Ok(y) => incident::parse_rules(&y).context("règles de regroupement")?,
        Err(e) => {
            warn!("{rules_file} illisible ({e}) : pas de regroupement automatique");
            vec![]
        }
    };
    tokio::spawn(ingest::run(consumer, pool.clone(), Arc::new(rules)));

    // Recopies du statut en échec : reprises chaque minute (lot 6b)
    tokio::spawn(web::resync(
        os.clone(),
        pool.clone(),
        Duration::from_secs(60),
    ));

    // TLS mutuel interne (ADR-0007) : client vers siem-soar, écoute pour siem-soar
    let tls_dir = PathBuf::from(env_or("API_TLS_DIR", "/etc/siem/tls"));
    let soar = Arc::new(soar::SoarClient::new(
        siem_auth::serve::mtls_client_from_dir(&tls_dir).context("client mTLS vers siem-soar")?,
        &env_or("SOAR_URL", "https://siem-soar:9102"),
    ));
    let internal_tls = siem_auth::tls::server_config_from_files(
        &tls_dir.join("ca.crt"),
        &tls_dir.join("server.crt"),
        &tls_dir.join("server.key"),
    )
    .context("configuration TLS de l'écoute interne")?;
    let internal_client = env_or("INTERNAL_CLIENT", "siem-soar");
    let internal = tokio::net::TcpListener::bind(env_or("INTERNAL_ADDR", "0.0.0.0:9106")).await?;
    info!(client = %internal_client, "écoute interne (HTTPS, certificat client obligatoire)");
    tokio::spawn(siem_auth::serve::serve_mtls(
        internal,
        internal::router(pool.clone()),
        Arc::new(internal_tls),
        internal_client,
    ));

    // Assistant SOC (lot 12, profil « ai ») : client mTLS vers siem-ai, même
    // certificat client que vers le SOAR (CN siem-api) ; désactivé si AI_URL vide
    let assist = match std::env::var("AI_URL").ok().filter(|u| !u.is_empty()) {
        Some(url) => {
            info!(%url, "assistant SOC activé");
            Some(Arc::new(assist::AssistClient::new(
                siem_auth::serve::mtls_client_from_dir(&tls_dir)
                    .context("client mTLS vers siem-ai")?,
                &url,
                env_or("AI_MAX_PER_MINUTE", "6").parse()?,
            )))
        }
        None => None,
    };

    // Inventaire des actifs (lot 13b) : une erreur de syntaxe arrête le démarrage
    let assets_file = env_or("ASSETS_FILE", "/etc/siem/assets/assets.yml");
    let assets = Arc::new(assets::Inventory::load(&assets_file)?);
    info!(
        "{} actif(s) inventorié(s) ({assets_file})",
        assets.assets.len()
    );

    let state = web::AppState {
        db: pool,
        gate,
        os,
        soar,
        assist,
        assets,
    };
    let listener = tokio::net::TcpListener::bind(env_or("API_ADDR", "0.0.0.0:9104")).await?;
    info!("siem-api à l'écoute");
    let app = web::router(state).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, app).await {
        error!("API : {e}");
    }
    Ok(())
}
