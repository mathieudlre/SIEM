//! Types partagés par toutes les crates du moteur.
//!
//! - [`EcsEvent`] : vue typée (serde) des champs ECS dont le moteur a besoin.
//!   L'événement complet reste disponible en `serde_json::Value` pour Sigma.
//! - [`RuleMatch`] : une règle qui s'est déclenchée sur un événement.
//! - [`Alert`] : le document d'alerte indexé dans OpenSearch et publié sur NATS.

pub mod alert;
pub mod event;
pub mod level;

pub use alert::{
    Alert, AttackRefs, CorrelationInfo, CorrelationMatch, Enrichment, Indicator, Matched,
    RuleMatch, TechniqueRefs, Threat,
};
pub use event::EcsEvent;
pub use level::Level;
