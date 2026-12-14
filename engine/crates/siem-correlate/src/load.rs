//! Chargement des règles de corrélation (parsing par rsigma-parser).
//!
//! Une corrélation référence ses règles d'entrée par `id` ou par `name`, qu'il
//! s'agisse de détections ou d'autres corrélations. Tout ce que ce moteur ne
//! sait pas évaluer est REFUSÉ au chargement : une règle silencieusement
//! ignorée serait un angle mort.

use crate::{CorrelationDef, CorrelationError, Kind};
use rsigma_parser::{
    CorrelationCondition, CorrelationType, DiagnosticSeverity, WindowMode, parse_sigma_yaml,
};
use siem_core::Level;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub fn load_correlations(rules_dir: &Path) -> Result<Vec<CorrelationDef>, CorrelationError> {
    let mut files = vec![];
    collect(rules_dir, &mut files)?;
    files.sort();

    // Passe 1 : noms et identifiants de toutes les règles (détections et corrélations)
    let mut alias: HashMap<String, String> = HashMap::new();
    let mut raw = vec![];
    for path in &files {
        let text = std::fs::read_to_string(path).map_err(|source| CorrelationError::Io {
            path: path.clone(),
            source,
        })?;
        let col = parse_sigma_yaml(&text).map_err(|e| err(path, e.to_string()))?;
        if let Some(d) = col
            .diagnostics
            .iter()
            .find(|d| d.severity == DiagnosticSeverity::Error)
        {
            return Err(err(path, d.message.clone()));
        }
        for r in &col.rules {
            if let Some(id) = &r.id {
                alias.insert(id.clone(), id.clone());
                if let Some(name) = &r.name {
                    alias.insert(name.clone(), id.clone());
                }
            }
        }
        for c in col.correlations {
            let id =
                c.id.clone()
                    .ok_or_else(|| err(path, format!("corrélation sans id : {}", c.title)))?;
            alias.insert(id.clone(), id.clone());
            if let Some(name) = &c.name {
                alias.insert(name.clone(), id.clone());
            }
            raw.push((path.clone(), c));
        }
    }

    // Passe 2 : conversion et résolution des références
    let mut defs = vec![];
    for (path, c) in raw {
        let kind = match c.correlation_type {
            CorrelationType::EventCount => Kind::EventCount,
            CorrelationType::ValueCount => Kind::ValueCount,
            CorrelationType::Temporal => Kind::Temporal,
            CorrelationType::TemporalOrdered => Kind::TemporalOrdered,
            other => {
                return Err(err(
                    &path,
                    format!(
                        "type de corrélation non pris en charge : {}",
                        other.as_str()
                    ),
                ));
            }
        };
        if !c.aliases.is_empty() {
            return Err(err(
                &path,
                "`aliases` non pris en charge par ce moteur".into(),
            ));
        }
        if c.window != WindowMode::Sliding {
            return Err(err(
                &path,
                "seule la fenêtre glissante (`sliding`) est prise en charge".into(),
            ));
        }
        let (predicates, field) = match &c.condition {
            CorrelationCondition::Threshold {
                predicates, field, ..
            } => (
                predicates.clone(),
                field.as_ref().and_then(|f| f.first().cloned()),
            ),
            CorrelationCondition::Extended(_) => {
                return Err(err(
                    &path,
                    "condition étendue (expression) non prise en charge".into(),
                ));
            }
        };
        if kind == Kind::ValueCount && field.is_none() {
            return Err(err(&path, "value_count exige `condition.field`".into()));
        }
        if matches!(kind, Kind::EventCount | Kind::ValueCount) && predicates.is_empty() {
            return Err(err(&path, "un seuil (gte, gt...) est obligatoire".into()));
        }
        let inputs = c
            .rules
            .iter()
            .map(|r| {
                alias
                    .get(r)
                    .cloned()
                    .ok_or_else(|| err(&path, format!("règle référencée introuvable : {r}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        defs.push(CorrelationDef {
            id: c.id.clone().unwrap_or_default(),
            name: c.name.clone(),
            title: c.title.clone(),
            description: c.description.clone(),
            level: c.level.map_or(Level::Medium, convert_level),
            tags: c.tags.clone(),
            author: c.author.clone(),
            references: c.references.clone(),
            kind,
            inputs,
            group_by: c.group_by.clone(),
            window_ms: i64::try_from(c.timespan.seconds).unwrap_or(i64::MAX / 1000) * 1000,
            timespan: c.timespan.original.clone(),
            predicates,
            field,
            generate: c.generate,
        });
    }
    Ok(defs)
}

fn err(path: &Path, message: String) -> CorrelationError {
    CorrelationError::Rule {
        path: path.to_owned(),
        message,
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

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CorrelationError> {
    let entries = std::fs::read_dir(dir).map_err(|source| CorrelationError::Io {
        path: dir.to_owned(),
        source,
    })?;
    for e in entries {
        let p = e
            .map_err(|source| CorrelationError::Io {
                path: dir.to_owned(),
                source,
            })?
            .path();
        if p.is_dir() {
            collect(&p, out)?;
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")) {
            out.push(p);
        }
    }
    Ok(())
}
