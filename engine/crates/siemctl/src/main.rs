//! siemctl : outil en ligne de commande du SIEM de lab.
//!
//!   siemctl replay --source windows datasets/windows/*.json
//!   siemctl replay --source cloudtrail tests/samples/cloudtrail/stop_logging.json
//!   siemctl attack-update --version 20.1
//!
//! Le mot de passe de l'entrée de rejeu est lu dans REPLAY_PASSWORD, ou à
//! défaut dans le fichier .env du dépôt (clé REPLAY_PASSWORD).

mod attack_update;
mod replay;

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
        #[arg(long, env = "REPLAY_URL", default_value = "http://127.0.0.1:8080")]
        url: String,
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
            user,
            dataset,
            batch,
            rate,
        } => {
            let password = replay_password()?;
            let opts = replay::ReplayOptions {
                url: &url,
                source: source.path(),
                user: &user,
                password: &password,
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
    }
    Ok(())
}

/// REPLAY_PASSWORD (environnement) ou, à défaut, la ligne correspondante de .env
/// (dossier courant ou parents).
fn replay_password() -> Result<String> {
    if let Ok(p) = std::env::var("REPLAY_PASSWORD") {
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
                .find_map(|l| l.strip_prefix("REPLAY_PASSWORD="))
            {
                return Ok(v.trim().to_owned());
            }
        }
        if !dir.pop() {
            bail!("REPLAY_PASSWORD introuvable (ni dans l'environnement, ni dans un .env)");
        }
    }
}
