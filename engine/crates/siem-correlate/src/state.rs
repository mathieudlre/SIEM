//! État d'un groupe (une corrélation × une entité) et logique de fenêtre.

use crate::engine::{CorrelationDef, Kind};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Résultat d'un déclenchement : valeur agrégée et bornes temporelles (ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fired {
    pub value: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// Sérialisable : instantané de l'état dans NATS KV (lot 8, ADR-0012).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct GroupState {
    /// event_count : horodatages des déclenchements, du plus ancien au plus récent
    events: VecDeque<i64>,
    /// value_count : (horodatage, valeur) + compteur par valeur distincte
    values: VecDeque<(i64, String)>,
    counts: HashMap<String, usize>,
    /// temporal(_ordered) : dernier passage par chaque règle d'entrée
    steps: Vec<Option<i64>>,
    /// Dernier événement vu (pour la purge des groupes inactifs)
    pub last_seen_ms: i64,
    /// Silence après un déclenchement, jusqu'à cet instant (exclu)
    suppressed_until_ms: i64,
}

impl GroupState {
    pub fn new(def: &CorrelationDef) -> Self {
        GroupState {
            steps: vec![None; def.inputs.len()],
            ..Default::default()
        }
    }

    /// Le groupe peut-il être oublié ? (plus rien dans la fenêtre, plus en silence)
    pub fn is_expired(&self, def: &CorrelationDef, now_ms: i64) -> bool {
        now_ms - self.last_seen_ms > def.window_ms && now_ms >= self.suppressed_until_ms
    }

    /// Prend en compte un déclenchement de la règle d'entrée n°`input_pos`.
    pub fn observe(
        &mut self,
        def: &CorrelationDef,
        ts: i64,
        input_pos: usize,
        value: Option<String>,
    ) -> Option<Fired> {
        self.last_seen_ms = self.last_seen_ms.max(ts);
        if ts < self.suppressed_until_ms {
            return None;
        }
        let horizon = ts - def.window_ms; // tout ce qui est plus ancien sort de la fenêtre
        let fired = match def.kind {
            Kind::EventCount => {
                self.events.push_back(ts);
                while self.events.front().is_some_and(|&t| t < horizon) {
                    self.events.pop_front();
                }
                let n = self.events.len() as u64;
                def.condition_met(n).then(|| Fired {
                    value: n,
                    first_ms: *self.events.front().unwrap_or(&ts),
                    last_ms: ts,
                })
            }
            Kind::ValueCount => {
                let v = value?;
                *self.counts.entry(v.clone()).or_default() += 1;
                self.values.push_back((ts, v));
                while self.values.front().is_some_and(|(t, _)| *t < horizon) {
                    if let Some((_, old)) = self.values.pop_front()
                        && let Some(c) = self.counts.get_mut(&old)
                    {
                        *c -= 1;
                        if *c == 0 {
                            self.counts.remove(&old);
                        }
                    }
                }
                let n = self.counts.len() as u64;
                def.condition_met(n).then(|| Fired {
                    value: n,
                    first_ms: self.values.front().map_or(ts, |(t, _)| *t),
                    last_ms: ts,
                })
            }
            Kind::Temporal => {
                self.steps[input_pos] = Some(ts);
                for s in &mut self.steps {
                    if s.is_some_and(|t| t < horizon) {
                        *s = None;
                    }
                }
                let seen = self.steps.iter().flatten().count() as u64;
                let done = if def.predicates.is_empty() {
                    seen == self.steps.len() as u64
                } else {
                    def.condition_met(seen)
                };
                done.then(|| Fired {
                    value: seen,
                    first_ms: self.steps.iter().flatten().copied().min().unwrap_or(ts),
                    last_ms: ts,
                })
            }
            Kind::TemporalOrdered => {
                // Une séquence trop vieille est abandonnée
                if self.steps[0].is_some_and(|t| t < horizon) {
                    self.steps.iter_mut().for_each(|s| *s = None);
                }
                if input_pos == 0 {
                    // (Re)départ de la séquence
                    self.steps.iter_mut().for_each(|s| *s = None);
                    self.steps[0] = Some(ts);
                } else if self.steps[input_pos - 1].is_some() {
                    // Étape suivante seulement si la précédente a eu lieu
                    self.steps[input_pos] = Some(ts);
                }
                let complete = self.steps.iter().all(Option::is_some);
                complete.then(|| Fired {
                    value: self.steps.len() as u64,
                    first_ms: self.steps[0].unwrap_or(ts),
                    last_ms: ts,
                })
            }
        };
        if fired.is_some() {
            // Remise à zéro + silence pendant une fenêtre : une attaque qui dure ne
            // produit pas une alerte à chaque nouvel événement.
            self.events.clear();
            self.values.clear();
            self.counts.clear();
            self.steps.iter_mut().for_each(|s| *s = None);
            self.suppressed_until_ms = ts + def.window_ms;
        }
        fired
    }
}
