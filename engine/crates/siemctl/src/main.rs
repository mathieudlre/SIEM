//! siemctl : outil en ligne de commande du SIEM de lab.
//!
//!   siemctl replay --source windows datasets/windows/*.json
//!   siemctl replay --source cloudtrail tests/samples/cloudtrail/stop_logging.json
//!   siemctl attack-update --version 20.1
//!   siemctl soar list --status pending_approval
//!   siemctl soar approve <id>
//!   siemctl user add alice --role responder
//!   siemctl audit verify
//!
//! Les secrets (REPLAY_PASSWORD, OPENSEARCH_ADMIN_PASSWORD) sont lus dans
//! l'environnement, ou à défaut dans le fichier .env du dépôt. Le jeton d'API
//! personnel (SIEM_API_TOKEN) est lu dans l'environnement.

mod attack_update;
mod audit;
mod replay;
mod soar;
mod user;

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
        /// Adresse de siem-api (les décisions passent par lui depuis le lot 6b).
        #[arg(
            long,
            env = "SIEM_API_URL",
            default_value = "http://127.0.0.1:9104",
            global = true
        )]
        url: String,
        /// Jeton d'API personnel (« siemctl user add ») : il signe la décision.
        #[arg(long, env = "SIEM_API_TOKEN", hide_env_values = true, global = true)]
        token: Option<String>,
    },
    /// Comptes nominatifs du SIEM (fichier d'utilisateurs, hors git).
    User {
        #[command(subcommand)]
        action: UserCommand,
        /// Fichier d'utilisateurs (par défaut : secrets/siem-users.yml du dépôt).
        #[arg(long, env = "SIEM_USERS_FILE", global = true)]
        file: Option<PathBuf>,
    },
    /// Journal d'audit chaîné (index siem-audit).
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
        /// Adresse d'OpenSearch.
        #[arg(
            long,
            env = "OPENSEARCH_URL",
            default_value = "https://127.0.0.1:9200",
            global = true
        )]
        url: String,
        /// Certificat de la CA du lab (par défaut : lab-ca.crt, voir scripts/export_ca.ps1).
        #[arg(long, env = "SIEM_CA_FILE", global = true)]
        ca_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Crée un compte, ou le remplace (mot de passe, rôle et jeton renouvelés).
    Add {
        name: String,
        /// viewer, analyst, responder ou admin.
        #[arg(long)]
        role: String,
        /// Ne pas créer de jeton d'API (connexion par le navigateur seulement).
        #[arg(long)]
        no_token: bool,
    },
    /// Supprime un compte (ses sessions et son jeton sont refusés sous 10 s).
    Remove { name: String },
    /// Liste les comptes (sans aucun secret).
    List,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Recalcule la chaîne d'empreintes et signale la première rupture.
    Verify {
        /// Empreinte (ou début d'empreinte) attendue en tête de chaîne : ancre notée ailleurs.
        #[arg(long)]
        expect_head: Option<String>,
        /// Index à vérifier (une copie de contrôle, par exemple).
        #[arg(long, default_value = "siem-audit")]
        index: String,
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
                Some(lab_ca(ca_file)?)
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
        Command::User { action, file } => {
            let path = match file {
                Some(p) => p,
                None => find_upwards("secrets/siem-users.yml").context(
                    "secrets/siem-users.yml introuvable : lancer ./scripts/init_env.ps1 ou passer --file",
                )?,
            };
            match action {
                UserCommand::Add {
                    name,
                    role,
                    no_token,
                } => user::add(&path, &name, &role, !no_token)?,
                UserCommand::Remove { name } => user::remove(&path, &name)?,
                UserCommand::List => user::list(&path)?,
            }
        }
        Command::Audit {
            action: AuditCommand::Verify { expect_head, index },
            url,
            ca_file,
        } => {
            let ca = lab_ca(ca_file)?;
            audit::verify(
                &url,
                &env_value("OPENSEARCH_ADMIN_PASSWORD")?,
                &ca,
                &index,
                expect_head.as_deref(),
            )
            .await?
        }
        Command::Soar { action, url, token } => {
            let token = token.context(
                "jeton d'API personnel absent : définir SIEM_API_TOKEN (créé par « siemctl user add »)",
            )?;
            let client = soar::Client::new(url, token)?;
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

/// Certificat de la CA du lab : `--ca-file`, sinon lab-ca.crt (dossier courant ou parent)
fn lab_ca(ca_file: Option<PathBuf>) -> Result<Vec<u8>> {
    let path = match ca_file {
        Some(p) => p,
        None => find_upwards("lab-ca.crt").context(
            "CA du lab introuvable : lancer ./scripts/export_ca.ps1 (crée lab-ca.crt) ou passer --ca-file",
        )?,
    };
    std::fs::read(&path).with_context(|| format!("lecture de {}", path.display()))
}
