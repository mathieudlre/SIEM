//! Détection Sigma sur des événements ECS.
//!
//! Cette crate est une **façade** autour de `rsigma` : le reste du moteur ne
//! manipule que nos propres types ([`Detector`], [`siem_core::RuleMatch`]).
//! Changer de bibliothèque Sigma ne toucherait que ce fichier et `detector.rs`.
//!
//! Chaîne de traitement d'un événement :
//! 1. [`LogsourceMapper`] calcule son logsource Sigma à partir des champs ECS ;
//! 2. seules les règles au logsource compatible sont évaluées ;
//! 3. les règles ont été réécrites au chargement par le pipeline de mapping
//!    (`CommandLine` -> `process.command_line`...) : l'évaluation se fait
//!    directement sur l'événement ECS.

mod detector;
mod error;
mod logsource;

pub use detector::{Detector, DetectorConfig};
pub use error::SigmaError;
pub use logsource::LogsourceMapper;
