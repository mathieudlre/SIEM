//! Écriture dans le journal d'audit chaîné (ADR-0008) : index `siem-audit` en
//! service, mémoire dans les tests.

use anyhow::Result;
use metrics::counter;
use serde_json::Value;
use siem_audit::{ActorType, Entry, Outcome};
use tracing::error;

pub enum AuditSink {
    Store(siem_audit::Store),
    /// Tests : enregistrements gardés en mémoire
    #[allow(dead_code)]
    Memory(std::sync::Mutex<Vec<Entry>>),
}

impl AuditSink {
    pub async fn write(&self, entry: Entry) -> Result<()> {
        let res = match self {
            AuditSink::Store(s) => s.append(entry).await.map(|_| ()),
            AuditSink::Memory(m) => {
                m.lock().unwrap_or_else(|e| e.into_inner()).push(entry);
                Ok(())
            }
        };
        if let Err(e) = &res {
            counter!("siem_audit_write_errors_total").increment(1);
            error!("journal d'audit : {e:#}");
        }
        res
    }

    /// Fait d'un service (proposition, exécution automatique, expiration) : un
    /// échec d'écriture est compté et journalisé, sans bloquer la réponse.
    pub async fn service(&self, action: &str, outcome: Outcome, object_id: &str, details: Value) {
        let _ = self
            .write(
                Entry::new(
                    "siem-soar",
                    ActorType::Service,
                    action,
                    outcome,
                    ("soar_action", object_id),
                )
                .details(details),
            )
            .await;
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        AuditSink::Memory(std::sync::Mutex::new(vec![]))
    }

    #[cfg(test)]
    pub fn entries(&self) -> Vec<Entry> {
        match self {
            AuditSink::Memory(m) => m.lock().unwrap().clone(),
            AuditSink::Store(_) => vec![],
        }
    }
}
