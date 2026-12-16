//! siemctl : outil en ligne de commande du SIEM de lab.
//!
//!   siemctl replay --source windows datasets/windows/*.json
//!   siemctl replay --source cloudtrail tests/samples/cloudtrail/stop_logging.json
//!   siemctl attack-update --version 20.1
//!   siemctl soar list --status pending_approval
//!   siemctl soar approve <id>
//!
//! Les secrets (REPLAY_PASSWORD, SOAR_API_TOKEN) sont lus dans l'environnement,
//! ou à défaut dans le fichier .env du dépôt.

mod attack_update;
mod replay;
mod soar;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "siemctl", version, about = "Outil du SIEM de lab")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Rejoue des fichiers d'événements vers Vector (entrée HTTP).
    Replay {
        /// Type de source : choisit la normalisation appliquée par Vector.
        #[arg(long, value_enum)]
        source: Source,
        /// Fichiers à rejouer (NDJSON, export CloudTrail, tableau JSON M365).
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Adresse de l'entrée de rejeu de Vector.
        #[arg(long, env = "REPLAY_URL", default_value = "https://127.0.0.1:8080")]
        url: String,
        /// Certificat de la CA du lab (par défaut : lab-ca.crt dans le dossier
        /// courant ou un dossier parent ; voir scripts/export_ca.ps1).
        #[arg(long, env = "SIEM_CA_FILE")]
        ca_file: Option<PathBuf>,
        #[arg(long, env = "REPLAY_USER", default_value = "replay")]
        user: String,
        /// Nom du dataset (par défaut : nom du fichier).
        #[arg(long)]
        dataset: Option<String>,
        /// Événements par lot HTTP.
        #[arg(long, default_value_t = 200)]
        batch: usize,
        /// Débit maximal en événements par seconde (0 = sans limite).
        #[arg(long, default_value_t = 500)]
        rate: u32,
    },
    /// Régénère le catalogue ATT&CK compact depuis le bundle STIX officiel de MITRE.
    AttackUpdate {
        /// Version d'ATT&CK Enterprise (voir https://attack.mitre.org/resources/versions/).
        #[arg(long, default_value = "20.1")]
        version: String,
        #[arg(long, default_value = "../rules/attack/enterprise-attack.json")]
        output: PathBuf,
    },
    /// Actions de réponse (SOAR) : lister, approuver, refuser, défaire.
    Soar {
        #[command(subcommand)]
        action: SoarCommand,
        /// Adresse de l'API de siem-soar.
        #[arg(
            long,
            env = "SOAR_URL",
            default_value = "http://127.0.0.1:9102",
            global = true
        )]
        url: String,
        /// Nom qui signe la décision dans le journal (par défaut : l'utilisateur courant).
        #[arg(long, global = true)]
        by: Option<String>,
    },
}

#[derive(Subcommand)]
enum SoarCommand {
    /// Liste les actions (filtre facultatif : pending_approval, executed, simulated...).
    List {
        #[arg(long)]
        status: Option<String>,
    },
    /// Affiche une action et son historique.
    Show { id: String },
    /// Approuve une action en attente : elle est exécutée.
    Approve { id: String },
    /// Refuse une action en attente.
    Reject { id: String },
    /// Défait une action exécutée.
    Rollback { id: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Source {
    Windows,
    Cloudtrail,
    M365,
}

impl Source {
    fn path(self) -> &'static str {
        match self {
            Source::Windows => "windows",
            Source::Cloudtrail => "cloudtrail",
            Source::M365 => "m365",
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Replay {
            source,
            files,
            url,
            ca_file,
            user,
            dataset,
            batch,
            rate,
        } => {
            let password = env_value("REPLAY_PASSWORD")?;
            let ca_pem = if url.starts_with("https://") {
                let path = match ca_file {
                    Some(p) => p,
                    None => find_upwards("lab-ca.crt").context(
                        "CA du lab introuvable : lancer ./scripts/export_ca.ps1 (crée lab-ca.crt) ou passer --ca-file",
                    )?,
                };
                Some(
                    std::fs::read(&path)
                        .with_context(|| format!("lecture de {}", path.display()))?,
                )
            } else {
                None
            };
            let opts = replay::ReplayOptions {
                url: &url,
                source: source.path(),
                user: &user,
                password: &password,
                ca_pem: ca_pem.as_deref(),
                batch,
                rate,
            };
            let mut total = 0;
            for file in &files {
                let events = replay::read_events(file)?;
                let name = dataset.clone().unwrap_or_else(|| {
                    file.file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default()
                });
                let n = replay::send(events, &name, &opts).await?;
                println!(
                    "{n:>6} événement(s) rejoué(s) depuis {} -> /{}",
                    file.display(),
                    source.path()
                );
                total += n;
            }
            println!("total : {total}");
        }
        Command::AttackUpdate { version, output } => attack_update::run(&version, &output).await?,
        Command::Soar { action, url, by } => {
            let by = by
                .or_else(|| std::env::var("USERNAME").ok())
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(|| "siemctl".into());
            let client = soar::Client::new(url, by, env_value("SOAR_API_TOKEN")?)?;
            match action {
                SoarCommand::List { status } => client.list(status.as_deref()).await?,
                SoarCommand::Show { id } => client.show(&id).await?,
                SoarCommand::Approve { id } => client.decide(&id, "approve").await?,
                SoarCommand::Reject { id } => client.decide(&id, "reject").await?,
                SoarCommand::Rollback { id } => client.decide(&id, "rollback").await?,
            }
        }
    }
    Ok(())
}

/// Variable d'environnement ou, à défaut, la ligne correspondante de .env
/// (dossier courant ou parents).
fn env_value(name: &str) -> Result<String> {
    if let Ok(p) = std::env::var(name) {
        return Ok(p);
    }
    let mut dir = std::env::current_dir()?;
    loop {
        let candidate = dir.join(".env");
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate)
                .with_context(|| format!("lecture de {}", candidate.display()))?;
            if let Some(v) = text
                .lines()
                .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix('=')))
            {
                return Ok(v.trim().to_owned());
            }
        }
        if !dir.pop() {
            bail!("{name} introuvable (ni dans l'environnement, ni dans un .env)");
        }
    }
}

/// Premier fichier `name` trouvé dans le dossier courant ou un dossier parent.
fn find_upwards(name: &str) -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}
