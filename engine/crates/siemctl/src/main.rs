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
mod bench;
mod coverage;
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
    /// Mesures reproductibles : qualité de détection hors ligne, charge réelle.
    Bench {
        #[command(subcommand)]
        action: BenchCommand,
    },
    /// Couverture MITRE ATT&CK des règles (synthèse, JSON, Markdown, ATT&CK Navigator).
    Coverage {
        #[arg(long, default_value = "../rules/sigma")]
        rules: PathBuf,
        /// Règles statistiques (lot 10).
        #[arg(long, default_value = "../rules/statistical")]
        statistical: PathBuf,
        #[arg(long, default_value = "../rules/attack/enterprise-attack.json")]
        catalog: PathBuf,
        /// Rapport complet en JSON sur la sortie standard.
        #[arg(long)]
        json: bool,
        /// Écrit le tableau Markdown (ex. ../docs/COVERAGE.md).
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Écrit la couche ATT&CK Navigator (ex. ../docs/coverage/attack-navigator-layer.json).
        #[arg(long)]
        navigator: Option<PathBuf>,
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

#[derive(Subcommand)]
enum BenchCommand {
    /// Précision, rappel et faux positifs sur le jeu étiqueté (graine fixe).
    Evaluate {
        /// Racine du dépôt (règles, tests, gabarits).
        #[arg(long, default_value = "..")]
        repo: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Nombre d'événements bénins synthétiques.
        #[arg(long, default_value_t = 5000)]
        benign: u64,
        /// Écrit le rapport JSON (ex. ../benchmarks/results/<date>/evaluation.json).
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Charge réelle vers l'entrée HTTPS de Vector (événements Windows synthétiques).
    Load {
        #[arg(long, env = "REPLAY_URL", default_value = "https://127.0.0.1:8080")]
        url: String,
        #[arg(long, env = "SIEM_CA_FILE")]
        ca_file: Option<PathBuf>,
        #[arg(long, env = "REPLAY_USER", default_value = "replay")]
        user: String,
        #[arg(long, default_value = "../benchmarks/templates/windows")]
        templates: PathBuf,
        /// Événements bénins par seconde.
        #[arg(long, default_value_t = 100)]
        rate: u32,
        #[arg(long, default_value_t = 60)]
        duration: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Une rafale de bruteforce étiquetée toutes les N secondes (0 : aucune).
        #[arg(long, default_value_t = 20)]
        burst_every: u64,
        /// Identifiant du passage (préfixe des hôtes : BENCH-<run>).
        #[arg(long)]
        run: String,
        /// Manifeste JSON écrit à la fin.
        #[arg(long)]
        manifest: PathBuf,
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
        Command::Bench { action } => match action {
            BenchCommand::Evaluate {
                repo,
                seed,
                benign,
                json,
            } => {
                let e = bench::evaluate(&repo, seed, benign)?;
                if let Some(p) = json {
                    if let Some(dir) = p.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    std::fs::write(&p, serde_json::to_string_pretty(&e)?)?;
                    eprintln!("écrit : {}", p.display());
                }
                print!("{}", e.markdown());
            }
            BenchCommand::Load {
                url,
                ca_file,
                user,
                templates,
                rate,
                duration,
                seed,
                burst_every,
                run,
                manifest,
            } => {
                if !run.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    bail!("--run : lettres, chiffres et tirets seulement");
                }
                let password = env_value("REPLAY_PASSWORD")?;
                let mut builder =
                    reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
                if url.starts_with("https://") {
                    let pem = lab_ca(ca_file)?;
                    builder =
                        builder
                            .tls_certs_only([reqwest::Certificate::from_pem(&pem)
                                .context("CA du lab illisible")?]);
                }
                let m = bench::load(&bench::LoadParams {
                    url,
                    client: builder.build()?,
                    user,
                    password,
                    templates,
                    rate,
                    duration_secs: duration,
                    seed,
                    burst_every_secs: burst_every,
                    run,
                })
                .await?;
                if let Some(dir) = manifest.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&manifest, serde_json::to_string_pretty(&m)?)?;
                println!(
                    "{} événement(s) acceptés par Vector ({} bénins, {} malveillants en {} rafale(s)), {} erreur(s) HTTP -> {}",
                    m.sent,
                    m.sent_benign,
                    m.sent_malicious,
                    m.bursts.len(),
                    m.http_errors,
                    manifest.display()
                );
            }
        },
        Command::Coverage {
            rules,
            statistical,
            catalog,
            json,
            markdown,
            navigator,
        } => {
            let cat = siem_attack::AttackCatalog::from_file(&catalog)
                .with_context(|| format!("catalogue {}", catalog.display()))?;
            let report = coverage::analyze(&[&rules, &statistical], &cat)?;
            if let Some(p) = markdown {
                std::fs::write(&p, report.markdown())?;
                eprintln!("écrit : {}", p.display());
            }
            if let Some(p) = navigator {
                if let Some(dir) = p.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&p, serde_json::to_string_pretty(&report.navigator())?)?;
                eprintln!("écrit : {}", p.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.summary());
            }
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
