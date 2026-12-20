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
    /// Autorité de certification du lab (OPENSEARCH_CA_FILE)
    pub opensearch_ca_file: Option<PathBuf>,
    pub rules_dir: PathBuf,
    pub pipeline_file: PathBuf,
    pub logsources_file: PathBuf,
    pub attack_catalog: PathBuf,
    pub risk_model: PathBuf,
    pub local_iocs: PathBuf,
    /// Règles statistiques (lot 10) : rules/statistical
    pub statistical_dir: PathBuf,
    pub correlation_max_groups: usize,
    /// Bucket NATS KV de l'état (lot 8, ADR-0012)
    pub state_bucket: String,
    pub state_save_interval: Duration,
    /// Délai de consultation des fournisseurs de TI externes, par lot d'alertes
    pub intel_budget: Duration,
    /// Période de vérification des fichiers de règles (rechargement à chaud)
    pub rules_reload_interval: Duration,
    pub intel: IntelConfig,
    pub metrics_addr: SocketAddr,
    pub log_json: bool,
}

/// Fournisseurs de threat intel : chacun est désactivé si sa clé est vide.
#[derive(Debug, Clone)]
pub struct IntelConfig {
    pub abuseipdb_key: Option<String>,
    pub abuseipdb_min_score: u64,
    /// Offre gratuite d'AbuseIPDB : 1 000 requêtes par jour
    pub abuseipdb_daily_quota: u32,
    pub otx_key: Option<String>,
    pub otx_min_pulses: u64,
    pub misp_url: Option<String>,
    pub misp_key: Option<String>,
    pub misp_tls_insecure: bool,
    pub positive_ttl: Duration,
    pub negative_ttl: Duration,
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
            opensearch_user: var_or("OPENSEARCH_USER", "siem-engine"),
            opensearch_password: secret("OPENSEARCH_PASSWORD")?,
            opensearch_tls_insecure: parse("OPENSEARCH_TLS_INSECURE", false)?,
            opensearch_ca_file: std::env::var("OPENSEARCH_CA_FILE")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            rules_dir: rules_root.join("sigma"),
            pipeline_file: rules_root.join("mappings/ecs.yml"),
            logsources_file: rules_root.join("mappings/logsources.yml"),
            attack_catalog: rules_root.join("attack/enterprise-attack.json"),
            risk_model: rules_root.join("attack/risk.yml"),
            local_iocs: rules_root.join("intel/local_iocs.yml"),
            statistical_dir: rules_root.join("statistical"),
            correlation_max_groups: parse("CORRELATION_MAX_GROUPS", 100_000)?,
            state_bucket: var_or("STATE_BUCKET", "CORRELATION"),
            state_save_interval: Duration::from_secs(parse("STATE_SAVE_INTERVAL_SECS", 30)?),
            intel_budget: Duration::from_millis(parse("INTEL_BUDGET_MS", 2000)?),
            rules_reload_interval: Duration::from_secs(parse("RULES_RELOAD_INTERVAL_SECS", 30)?),
            intel: IntelConfig {
                abuseipdb_key: optional_secret("ABUSEIPDB_API_KEY")?,
                abuseipdb_min_score: parse("ABUSEIPDB_MIN_SCORE", 50)?,
                abuseipdb_daily_quota: parse("ABUSEIPDB_DAILY_QUOTA", 1000)?,
                otx_key: optional_secret("OTX_API_KEY")?,
                otx_min_pulses: parse("OTX_MIN_PULSES", 1)?,
                misp_url: std::env::var("MISP_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
                misp_key: optional_secret("MISP_API_KEY")?,
                misp_tls_insecure: parse("MISP_TLS_INSECURE", true)?,
                positive_ttl: Duration::from_secs(3600 * parse("INTEL_POSITIVE_TTL_HOURS", 24)?),
                negative_ttl: Duration::from_secs(3600 * parse("INTEL_NEGATIVE_TTL_HOURS", 6)?),
            },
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

/// Secret facultatif : absent ou vide = fonctionnalité désactivée.
fn optional_secret(name: &str) -> Result<Option<String>> {
    if let Ok(path) = std::env::var(format!("{name}_FILE")) {
        // Un secret Docker non renseigné dans .env donne un fichier vide
        return match std::fs::read_to_string(&path) {
            Ok(v) => Ok(Some(v.trim().to_owned()).filter(|s| !s.is_empty())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("lecture du secret {path}")),
        };
    }
    Ok(std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
