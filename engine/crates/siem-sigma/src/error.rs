use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum SigmaError {
    #[error("lecture de {path} : {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML invalide dans {path} : {message}")]
    Yaml { path: PathBuf, message: String },
    #[error("règle Sigma invalide dans {path} : {message}")]
    Rule { path: PathBuf, message: String },
    #[error("règle sans identifiant dans {path} (titre : {title}) : `id` est obligatoire")]
    MissingId { path: PathBuf, title: String },
    #[error("identifiant de règle en double : {id} ({first} et {second})")]
    DuplicateId {
        id: String,
        first: PathBuf,
        second: PathBuf,
    },
    #[error("pipeline de mapping invalide ({path}) : {message}")]
    Pipeline { path: PathBuf, message: String },
    #[error("aucune règle trouvée dans {0}")]
    NoRules(PathBuf),
}
