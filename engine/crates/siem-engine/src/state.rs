//! Persistance de l'état du moteur dans NATS KV (lot 8, ADR-0012).
//!
//! Un instantané (groupes de corrélation, risque cumulé par entité, séquence du
//! dernier événement traité) est écrit dans le bucket `CORRELATION`, clé
//! `engine`, APRÈS l'acquittement d'un lot, au plus toutes les
//! `STATE_SAVE_INTERVAL_SECS` secondes, et à l'arrêt propre. Au démarrage, il est
//! rechargé : un redémarrage pendant une attaque ne fait plus oublier les
//! fenêtres en cours. Format versionné : un instantané d'une autre version est
//! ignoré (démarrage à vide, journalisé), jamais une cause d'échec.

use anyhow::{Context, Result};
use async_nats::jetstream::{self, kv};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use siem_correlate::CorrelationSnapshot;
use siem_correlate::risk::RiskSnapshot;
use siem_correlate::stats::StatSnapshot;
use tracing::{info, warn};

/// Version du format de l'instantané
pub const SCHEMA_VERSION: u32 = 1;
const KEY: &str = "engine";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EngineSnapshot {
    pub schema_version: u32,
    /// Séquence (stream EVENTS) du dernier événement pris en compte
    pub last_seq: u64,
    pub saved_at: Option<DateTime<Utc>>,
    pub correlation: CorrelationSnapshot,
    pub risk: RiskSnapshot,
    /// Détections statistiques (lot 10) ; absent d'un instantané plus ancien : vide
    #[serde(default)]
    pub statistics: StatSnapshot,
}

pub struct StateStore {
    kv: kv::Store,
}

impl StateStore {
    pub async fn open(js: &jetstream::Context, bucket: &str) -> Result<Self> {
        let kv = js
            .get_key_value(bucket)
            .await
            .with_context(|| format!("bucket NATS KV {bucket} (siem-init a-t-il tourné ?)"))?;
        Ok(StateStore { kv })
    }

    /// Instantané précédent ; `None` s'il n'existe pas ou n'est pas lisible
    pub async fn load(&self) -> Option<EngineSnapshot> {
        let bytes = match self.kv.get(KEY).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                info!("pas d'état de corrélation sauvegardé : démarrage à vide");
                return None;
            }
            Err(e) => {
                warn!("lecture de l'état de corrélation : {e} ; démarrage à vide");
                return None;
            }
        };
        decode(&bytes)
    }

    pub async fn save(&self, snap: &EngineSnapshot) -> Result<usize> {
        let bytes = serde_json::to_vec(snap)?;
        let n = bytes.len();
        self.kv
            .put(KEY, bytes.into())
            .await
            .map_err(|e| anyhow::anyhow!("écriture de l'état : {e}"))?;
        Ok(n)
    }
}

/// Décodage tolérant : version inconnue ou JSON invalide -> `None` (journalisé)
pub fn decode(bytes: &[u8]) -> Option<EngineSnapshot> {
    match serde_json::from_slice::<EngineSnapshot>(bytes) {
        Ok(s) if s.schema_version == SCHEMA_VERSION => Some(s),
        Ok(s) => {
            warn!(
                found = s.schema_version,
                expected = SCHEMA_VERSION,
                "état de corrélation d'une autre version : ignoré, démarrage à vide"
            );
            None
        }
        Err(e) => {
            warn!("état de corrélation illisible ({e}) : ignoré, démarrage à vide");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_versions_and_garbage_are_ignored() {
        let ok = EngineSnapshot {
            schema_version: SCHEMA_VERSION,
            last_seq: 42,
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&ok).unwrap();
        assert_eq!(decode(&bytes), Some(ok.clone()));
        let other = EngineSnapshot {
            schema_version: SCHEMA_VERSION + 1,
            ..ok
        };
        assert_eq!(decode(&serde_json::to_vec(&other).unwrap()), None);
        assert_eq!(decode(b"{pas du json"), None);
    }
}
