//! Journal d'une action de réponse : un document par action (index
//! siem-soar-actions), avec tout son historique. C'est la SOURCE DE VÉRITÉ :
//! une approbation en attente survit au redémarrage du service.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::playbook::{ActionKind, Mode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// dry-run : rien n'a été exécuté
    Simulated,
    PendingApproval,
    Rejected,
    /// Pas de décision dans le délai imparti
    Expired,
    Executed,
    Failed,
    RolledBack,
    RollbackFailed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Simulated => "simulated",
            Status::PendingApproval => "pending_approval",
            Status::Rejected => "rejected",
            Status::Expired => "expired",
            Status::Executed => "executed",
            Status::Failed => "failed",
            Status::RolledBack => "rolled_back",
            Status::RollbackFailed => "rollback_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    #[serde(rename = "@timestamp")]
    pub at: DateTime<Utc>,
    pub status: Status,
    /// Auteur : « siem-soar » (automatique) ou la personne qui a approuvé
    pub by: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id: String,
    #[serde(rename = "@timestamp")]
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    pub playbook: PlaybookRef,
    pub alert: AlertRef,
    pub action: ActionDetails,
    /// Mode effectif : le plus prudent entre le playbook et SOAR_MAX_MODE
    pub mode: Mode,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Réponse de l'agent à l'exécution
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// De quoi défaire l'action (fourni par l'agent)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback: Option<Value>,
    pub history: Vec<Step>,
    /// Approbations reçues (quatre yeux : deux personnes distinctes pour une action sensible)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<Approval>,
    /// Nombre d'approbations distinctes exigées (1 ; 2 pour une action sensible)
    #[serde(default = "one")]
    pub required_approvals: u8,
}

fn one() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    #[serde(rename = "@timestamp")]
    pub at: DateTime<Utc>,
    /// Identité authentifiée (jamais un nom saisi)
    pub by: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybookRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRef {
    pub id: String,
    pub rule: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionDetails {
    #[serde(rename = "type")]
    pub kind: ActionKind,
    pub agent: String,
    /// IP, compte ou hôte visé
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
}

impl ActionRecord {
    pub fn push(&mut self, status: Status, by: &str, detail: impl Into<String>) {
        let now = Utc::now();
        self.status = status;
        self.updated = now;
        self.history.push(Step {
            at: now,
            status,
            by: by.to_owned(),
            detail: detail.into(),
        });
    }

    pub fn describe(&self) -> String {
        match self.action.kind {
            ActionKind::BlockIp => format!(
                "bloquer {} sur {} pendant {} s",
                self.action.target,
                self.action.agent,
                self.action.duration_secs.unwrap_or(3600)
            ),
            ActionKind::DisableAccount => format!(
                "désactiver le compte {} via {}",
                self.action.target, self.action.agent
            ),
            ActionKind::IsolateHost => format!("isoler l'hôte {} du réseau", self.action.target),
        }
    }
}
