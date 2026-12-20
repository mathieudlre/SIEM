//! MITRE ATT&CK et score de risque.
//!
//! - [`AttackCatalog`] : complète `threat.*` d'une alerte avec les identifiants,
//!   noms et URL officiels (catalogue rules/attack/enterprise-attack.json, généré
//!   par `siemctl attack-update`). Les tags d'anciennes versions d'ATT&CK sont
//!   traduits : technique révoquée -> remplaçante, tactique renommée -> nouveau nom.
//! - [`RiskModel`] : calcule `event.risk_score` et en explique les facteurs.

mod catalog;
mod risk;

pub use catalog::{AttackCatalog, Resolution};
pub use risk::RiskModel;

#[derive(Debug, thiserror::Error)]
pub enum AttackError {
    #[error("lecture de {path} : {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("format invalide dans {path} : {message}")]
    Format {
        path: std::path::PathBuf,
        message: String,
    },
}
