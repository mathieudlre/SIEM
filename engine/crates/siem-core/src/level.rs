use serde::{Deserialize, Serialize};
use std::fmt;

/// Niveau d'une règle Sigma, repris tel quel sur l'alerte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    /// Valeur numérique pour `event.severity` (ECS) : 1 (informational) à 5 (critical).
    pub fn severity(self) -> u8 {
        match self {
            Level::Informational => 1,
            Level::Low => 2,
            Level::Medium => 3,
            Level::High => 4,
            Level::Critical => 5,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Informational => "informational",
            Level::Low => "low",
            Level::Medium => "medium",
            Level::High => "high",
            Level::Critical => "critical",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered_like_levels() {
        assert!(Level::Critical > Level::High);
        assert_eq!(Level::Low.severity(), 2);
        assert_eq!(serde_json::to_string(&Level::High).unwrap(), "\"high\"");
    }
}
