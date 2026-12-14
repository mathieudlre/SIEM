//! Configuration par variables d'environnement.
//!
//! Les secrets se lisent soit dans `X` soit dans le fichier indiqué par `X_FILE`
//! (convention Docker secrets : /run/secrets/<nom>). `X_FILE` est prioritaire.

use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    pub nats_url: String,
    pub nats_user: String,
    pub nats_password: String,
    pub events_stream: String,
    pub consumer_name: String,
    pub batch_size: usize,
    pub batch_wait: Duration,
    pub opensearch_url: String,
    pub opensearch_user: String,
    pub opensearch_password: String,
    pub opensearch_tls_insecure: bool,
    pub rules_dir: PathBuf,
    pub pipeline_file: PathBuf,
    pub logsources_file: PathBuf,
    pub metrics_addr: SocketAddr,
    pub log_json: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let rules_root = PathBuf::from(var_or("SIEM_RULES_ROOT", "/etc/siem/rules"));
        Ok(Config {
            nats_url: var_or("NATS_URL", "nats://nats:4222"),
            nats_user: var_or("NATS_USER", "engine"),
            nats_password: secret("NATS_PASSWORD")?,
            events_stream: var_or("EVENTS_STREAM", "EVENTS"),
            consumer_name: var_or("CONSUMER_NAME", "siem-engine"),
            batch_size: parse("BATCH_SIZE", 256)?,
            batch_wait: Duration::from_millis(parse("BATCH_WAIT_MS", 1000)?),
            opensearch_url: var_or("OPENSEARCH_URL", "https://opensearch:9200"),
            opensearch_user: var_or("OPENSEARCH_USER", "admin"),
            opensearch_password: secret("OPENSEARCH_PASSWORD")?,
            opensearch_tls_insecure: parse("OPENSEARCH_TLS_INSECURE", true)?,
            rules_dir: rules_root.join("sigma"),
            pipeline_file: rules_root.join("mappings/ecs.yml"),
            logsources_file: rules_root.join("mappings/logsources.yml"),
            metrics_addr: parse("METRICS_ADDR", "0.0.0.0:9100".parse::<SocketAddr>()?)?,
            log_json: var_or("LOG_FORMAT", "json") == "json",
        })
    }
}

fn var_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn parse<T: std::str::FromStr>(name: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match std::env::var(name) {
        Ok(v) => v.parse().map_err(|e| anyhow::anyhow!("{name}={v} : {e}")),
        Err(_) => Ok(default),
    }
}

/// Secret lu dans `NAME_FILE` (fichier) ou, à défaut, dans `NAME`.
fn secret(name: &str) -> Result<String> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        let v =
            std::fs::read_to_string(&path).with_context(|| format!("lecture du secret {path}"))?;
        return Ok(v.trim_end_matches(['\r', '\n']).to_owned());
    }
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => bail!("secret manquant : définir {name} ou {name}_FILE"),
    }
}
