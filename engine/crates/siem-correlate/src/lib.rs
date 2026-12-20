//! Corrélation avec état, au format des règles de corrélation Sigma.
//!
//! Le PARSING des règles est délégué à rsigma-parser (format standard) ; le
//! MOTEUR à état est écrit ici :
//!
//! - `event_count` : N déclenchements d'une règle dans la fenêtre
//!   (ex. 5 échecs de connexion en 5 minutes par source.ip) ;
//! - `value_count` : N valeurs DISTINCTES d'un champ dans la fenêtre
//!   (ex. 20 ports de destination différents en 1 minute : scan) ;
//! - `temporal` : toutes les règles vues dans la fenêtre, dans n'importe quel ordre ;
//! - `temporal_ordered` : toutes les règles vues dans la fenêtre, DANS L'ORDRE
//!   (ex. un bruteforce PUIS une connexion réussie).
//!
//! L'état est tenu par (corrélation, groupe), le groupe étant les valeurs des
//! champs `group-by` (agrégation par entité : IP, utilisateur, hôte...).
//!
//! Choix de conception (documentés dans le README) :
//! - temps = horodatage de l'ÉVÉNEMENT (rejeu et retard de traitement corrects) ;
//! - après un déclenchement, le groupe est remis à zéro et réduit au silence
//!   pendant une fenêtre (pas une alerte tous les 5 échecs pendant une attaque) ;
//! - une règle de détection référencée par une corrélation avec `generate: false`
//!   (défaut) ne produit pas d'alerte seule ; une corrélation produit toujours la
//!   sienne, même si une autre corrélation la référence (chaînage) ;
//! - mémoire bornée : nombre maximal de groupes, fenêtres expirées purgées.

mod engine;
mod load;
mod state;

pub use engine::{Checkpoint, CorrelationDef, CorrelationSnapshot, Correlator, Kind, SavedGroup};
pub use state::GroupState;
pub mod risk;
pub mod stats;
pub use load::load_correlations;

#[derive(Debug, thiserror::Error)]
pub enum CorrelationError {
    #[error("lecture de {path} : {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} : {message}")]
    Rule {
        path: std::path::PathBuf,
        message: String,
    },
}
