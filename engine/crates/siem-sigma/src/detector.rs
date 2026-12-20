//! Chargement des règles et évaluation (façade autour de rsigma).

use crate::{LogsourceMapper, SigmaError};
use rsigma_eval::event::JsonEvent;
use rsigma_eval::{Engine, parse_pipeline};
use rsigma_parser::{DiagnosticSeverity, Status, parse_sigma_yaml};
use serde_json::Value;
use siem_core::{Level, RuleMatch};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    /// Dossier des règles Sigma (parcouru récursivement, *.yml / *.yaml).
    pub rules_dir: PathBuf,
    /// Pipeline de mapping Sigma -> ECS (format pySigma).
    pub pipeline_file: PathBuf,
    /// Table événement ECS -> logsource Sigma.
    pub logsources_file: PathBuf,
}

/// Métadonnées d'une règle, absentes du résultat d'évaluation de rsigma.
#[derive(Debug, Clone)]
struct RuleMeta {
    title: String,
    description: Option<String>,
    level: Level,
    tags: Vec<String>,
    author: Option<String>,
    references: Vec<String>,
    path: PathBuf,
}

pub struct Detector {
    engine: Engine,
    mapper: LogsourceMapper,
    rules: HashMap<String, RuleMeta>,
}

impl Detector {
    pub fn load(cfg: &DetectorConfig) -> Result<Self, SigmaError> {
        let mapper = LogsourceMapper::from_file(&cfg.logsources_file)?;
        let pipeline_text = read(&cfg.pipeline_file)?;
        let pipeline = parse_pipeline(&pipeline_text).map_err(|e| SigmaError::Pipeline {
            path: cfg.pipeline_file.clone(),
            message: e.to_string(),
        })?;
        let mut engine = Engine::new_with_pipeline(pipeline);
        let mut rules: HashMap<String, RuleMeta> = HashMap::new();

        let mut files = vec![];
        collect_rule_files(&cfg.rules_dir, &mut files)?;
        files.sort();
        for path in files {
            let text = read(&path)?;
            let mut collection = parse_sigma_yaml(&text).map_err(|e| SigmaError::Rule {
                path: path.clone(),
                message: e.to_string(),
            })?;
            // Cycle de vie Sigma (lot 9) : une règle « deprecated » ou « unsupported »
            // n'est pas chargée (journalisé) ; experimental, test et stable le sont.
            collection.rules.retain(|r| {
                let retired = matches!(r.status, Some(Status::Deprecated | Status::Unsupported));
                if retired {
                    info!(path = %path.display(), title = %r.title, "règle retirée (status deprecated ou unsupported) : non chargée");
                }
                !retired
            });
            // Une erreur de diagnostic = document ignoré par le parseur : on refuse
            // de démarrer plutôt que de perdre une règle sans le savoir.
            for d in &collection.diagnostics {
                if d.severity == DiagnosticSeverity::Error {
                    return Err(SigmaError::Rule {
                        path: path.clone(),
                        message: d.message.clone(),
                    });
                }
                warn!(path = %path.display(), "règle Sigma : {}", d.message);
            }
            for rule in &collection.rules {
                let id = rule.id.clone().ok_or_else(|| SigmaError::MissingId {
                    path: path.clone(),
                    title: rule.title.clone(),
                })?;
                if let Some(first) = rules.get(&id) {
                    return Err(SigmaError::DuplicateId {
                        id,
                        first: first.path.clone(),
                        second: path.clone(),
                    });
                }
                rules.insert(
                    id,
                    RuleMeta {
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        level: rule.level.map_or(Level::Medium, convert_level),
                        tags: rule.tags.clone(),
                        author: rule.author.clone(),
                        references: rule.references.clone(),
                        path: path.clone(),
                    },
                );
            }
            engine
                .add_collection(&collection)
                .map_err(|e| SigmaError::Rule {
                    path: path.clone(),
                    message: e.to_string(),
                })?;
        }
        if rules.is_empty() {
            return Err(SigmaError::NoRules(cfg.rules_dir.clone()));
        }
        info!(rules = rules.len(), dir = %cfg.rules_dir.display(), "règles Sigma chargées");
        Ok(Detector {
            engine,
            mapper,
            rules,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// (id, titre) de chaque règle chargée.
    pub fn rules(&self) -> impl Iterator<Item = (&str, &str)> {
        self.rules
            .iter()
            .map(|(id, m)| (id.as_str(), m.title.as_str()))
    }

    /// Fichier de chaque règle chargée (identifiant, chemin)
    pub fn rule_paths(&self) -> impl Iterator<Item = (&str, &Path)> {
        self.rules
            .iter()
            .map(|(id, m)| (id.as_str(), m.path.as_path()))
    }

    /// Évalue un événement ECS ; renvoie les règles déclenchées.
    pub fn detect(&self, event: &Value) -> Vec<RuleMatch> {
        // Un événement peut relever de plusieurs logsources (principal + supplémentaires) :
        // chaque règle n'est retenue qu'une fois.
        let json = JsonEvent::borrow(event);
        let mut seen = std::collections::HashSet::new();
        self.mapper
            .logsources_for(event)
            .iter()
            .flat_map(|ls| self.engine.evaluate_with_logsource(&json, ls))
            .filter(|r| {
                r.header
                    .rule_id
                    .as_ref()
                    .is_some_and(|id| seen.insert(id.clone()))
            })
            .filter_map(|result| {
                let id = result.header.rule_id.clone()?;
                let meta = self.rules.get(&id)?;
                let selections = result
                    .as_detection()
                    .map(|d| d.matched_selections.clone())
                    .unwrap_or_default();
                Some(RuleMatch {
                    rule_id: id,
                    title: meta.title.clone(),
                    description: meta.description.clone(),
                    level: meta.level,
                    tags: meta.tags.clone(),
                    author: meta.author.clone(),
                    references: meta.references.clone(),
                    matched_selections: selections,
                })
            })
            .collect()
    }
}

fn convert_level(l: rsigma_parser::Level) -> Level {
    match l {
        rsigma_parser::Level::Informational => Level::Informational,
        rsigma_parser::Level::Low => Level::Low,
        rsigma_parser::Level::Medium => Level::Medium,
        rsigma_parser::Level::High => Level::High,
        rsigma_parser::Level::Critical => Level::Critical,
    }
}

fn read(path: &Path) -> Result<String, SigmaError> {
    std::fs::read_to_string(path).map_err(|source| SigmaError::Io {
        path: path.to_owned(),
        source,
    })
}

fn collect_rule_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), SigmaError> {
    let entries = std::fs::read_dir(dir).map_err(|source| SigmaError::Io {
        path: dir.to_owned(),
        source,
    })?;
    for entry in entries {
        let path = entry
            .map_err(|source| SigmaError::Io {
                path: dir.to_owned(),
                source,
            })?
            .path();
        if path.is_dir() {
            collect_rule_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        ) {
            out.push(path);
        }
    }
    Ok(())
}
