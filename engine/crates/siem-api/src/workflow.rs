//! Cycle de vie d'une alerte (lot 6) : transitions autorisées et verdicts.
//! Fonctions pures : testables sans base.
//!
//! ```text
//! new ──> acknowledged ──> in_progress ──> closed (verdict obligatoire)
//!  │            └──────────────────────────────^
//!  └───────────────────────────────────────────^
//! closed ──> in_progress (réouverture)
//! ```

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    New,
    Acknowledged,
    InProgress,
    Closed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::New => "new",
            Status::Acknowledged => "acknowledged",
            Status::InProgress => "in_progress",
            Status::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "new" => Status::New,
            "acknowledged" => Status::Acknowledged,
            "in_progress" => Status::InProgress,
            "closed" => Status::Closed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    FalsePositive,
    /// Activité réelle mais légitime (test autorisé, administration)
    Benign,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::TruePositive => "true_positive",
            Verdict::FalsePositive => "false_positive",
            Verdict::Benign => "benign",
        }
    }
}

/// Vérifie une transition demandée. Le verdict est exigé pour clore, et
/// refusé sinon.
pub fn check_transition(from: Status, to: Status, verdict: Option<Verdict>) -> Result<(), String> {
    use Status::*;
    let allowed = matches!(
        (from, to),
        (New, Acknowledged)
            | (New, InProgress)
            | (New, Closed)
            | (Acknowledged, InProgress)
            | (Acknowledged, Closed)
            | (InProgress, Closed)
            | (Closed, InProgress)
    );
    if !allowed {
        return Err(format!(
            "transition {} -> {} non autorisée",
            from.as_str(),
            to.as_str()
        ));
    }
    match (to, verdict) {
        (Closed, None) => Err("un verdict est obligatoire pour clore une alerte".into()),
        (Closed, Some(_)) => Ok(()),
        (_, Some(_)) => Err("un verdict ne se donne qu'en closant l'alerte".into()),
        (_, None) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::*;

    #[test]
    fn nominal_path_and_reopening() {
        assert!(check_transition(New, Acknowledged, None).is_ok());
        assert!(check_transition(Acknowledged, InProgress, None).is_ok());
        assert!(check_transition(InProgress, Closed, Some(Verdict::TruePositive)).is_ok());
        assert!(check_transition(Closed, InProgress, None).is_ok());
        // tri rapide : faux positif clos directement
        assert!(check_transition(New, Closed, Some(Verdict::FalsePositive)).is_ok());
    }

    #[test]
    fn forbidden_transitions() {
        for (from, to) in [
            (New, New),
            (Closed, Closed),
            (InProgress, New),
            (Acknowledged, New),
            (Closed, Acknowledged),
            (Closed, New),
            (InProgress, Acknowledged),
        ] {
            assert!(
                check_transition(from, to, None).is_err(),
                "{from:?} -> {to:?}"
            );
        }
    }

    #[test]
    fn verdict_only_when_closing() {
        let e = check_transition(InProgress, Closed, None).unwrap_err();
        assert!(e.contains("verdict"), "{e}");
        assert!(check_transition(New, InProgress, Some(Verdict::Benign)).is_err());
    }

    #[test]
    fn statuses_round_trip() {
        for s in [New, Acknowledged, InProgress, Closed] {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
        assert_eq!(Status::parse("open"), None);
    }
}
