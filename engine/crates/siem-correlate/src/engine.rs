//! Moteur de corrélation : aiguillage des déclenchements vers les corrélations
//! concernées, calcul de la clé de groupe, chaînage.

use crate::state::GroupState;
use chrono::{DateTime, TimeZone, Utc};
use rsigma_parser::ConditionOperator;
use serde_json::Value;
use siem_core::{CorrelationMatch, Level};
use std::collections::{BTreeMap, HashMap, HashSet};
use tracing::warn;

/// Profondeur maximale de chaînage (corrélation qui référence une corrélation...).
const MAX_CHAIN_DEPTH: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    EventCount,
    ValueCount,
    Temporal,
    TemporalOrdered,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::EventCount => "event_count",
            Kind::ValueCount => "value_count",
            Kind::Temporal => "temporal",
            Kind::TemporalOrdered => "temporal_ordered",
        }
    }
}

/// Une règle de corrélation prête à l'emploi (références résolues en identifiants).
#[derive(Debug, Clone)]
pub struct CorrelationDef {
    pub id: String,
    /// Nom court optionnel (`name:` de la règle), utilisable comme référence
    pub name: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub level: Level,
    pub tags: Vec<String>,
    pub author: Option<String>,
    pub references: Vec<String>,
    pub kind: Kind,
    /// Identifiants des règles (détections ou corrélations) agrégées, dans l'ordre
    pub inputs: Vec<String>,
    pub group_by: Vec<String>,
    pub window_ms: i64,
    pub timespan: String,
    pub predicates: Vec<(ConditionOperator, u64)>,
    /// value_count : champ dont on compte les valeurs distinctes
    pub field: Option<String>,
    pub generate: bool,
}

impl CorrelationDef {
    /// Empreinte de ce qui détermine l'état d'un groupe (type, entrées, groupement,
    /// fenêtre, condition, champ) : au rechargement des règles ou au redémarrage, les
    /// groupes d'une règle dont l'empreinte a changé sont abandonnés.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let canonical = format!(
            "{}\n{:?}\n{:?}\n{}\n{:?}\n{:?}\n{}",
            self.kind.as_str(),
            self.inputs,
            self.group_by,
            self.window_ms,
            self.predicates
                .iter()
                .map(|(op, v)| format!("{op:?}{v}"))
                .collect::<Vec<_>>(),
            self.field,
            self.generate
        );
        Sha256::digest(canonical.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn condition_met(&self, n: u64) -> bool {
        !self.predicates.is_empty()
            && self.predicates.iter().all(|(op, v)| match op {
                ConditionOperator::Lt => n < *v,
                ConditionOperator::Lte => n <= *v,
                ConditionOperator::Gt => n > *v,
                ConditionOperator::Gte => n >= *v,
                ConditionOperator::Eq => n == *v,
                ConditionOperator::Neq => n != *v,
            })
    }
}

/// Groupe sauvegardé : règle (identifiant et empreinte), clé de groupe, état
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct SavedGroup {
    pub rule_id: String,
    pub fingerprint: String,
    pub group: Vec<String>,
    pub state: GroupState,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct CorrelationSnapshot {
    pub groups: Vec<SavedGroup>,
}

pub struct Checkpoint {
    state: HashMap<(usize, Vec<String>), GroupState>,
    dropped_groups: u64,
}

pub struct Correlator {
    defs: Vec<CorrelationDef>,
    /// règle d'entrée -> corrélations qui l'utilisent
    by_input: HashMap<String, Vec<usize>>,
    /// détections qui ne doivent pas produire d'alerte seules
    silent: HashSet<String>,
    state: HashMap<(usize, Vec<String>), GroupState>,
    max_groups: usize,
    dropped_groups: u64,
}

impl Correlator {
    pub fn new(defs: Vec<CorrelationDef>, max_groups: usize) -> Self {
        let mut by_input: HashMap<String, Vec<usize>> = HashMap::new();
        let ids: HashSet<&str> = defs.iter().map(|d| d.id.as_str()).collect();
        let mut silent = HashSet::new();
        for (i, d) in defs.iter().enumerate() {
            for input in &d.inputs {
                by_input.entry(input.clone()).or_default().push(i);
                // Seules les DÉTECTIONS sont réduites au silence (voir lib.rs)
                if !d.generate && !ids.contains(input.as_str()) {
                    silent.insert(input.clone());
                }
            }
        }
        Correlator {
            defs,
            by_input,
            silent,
            state: HashMap::new(),
            max_groups,
            dropped_groups: 0,
        }
    }

    pub fn definitions(&self) -> &[CorrelationDef] {
        &self.defs
    }

    /// Cette détection ne doit-elle produire aucune alerte seule ?
    pub fn is_silent(&self, rule_id: &str) -> bool {
        self.silent.contains(rule_id)
    }

    pub fn state_size(&self) -> usize {
        self.state.len()
    }

    /// Groupes refusés depuis le démarrage faute de place (max_groups atteint).
    pub fn dropped_groups(&self) -> u64 {
        self.dropped_groups
    }

    /// Prend en compte les règles déclenchées par un événement ; renvoie les
    /// corrélations déclenchées (y compris en chaîne).
    pub fn process(
        &mut self,
        ts: DateTime<Utc>,
        event: &Value,
        matched_rule_ids: &[String],
    ) -> Vec<CorrelationMatch> {
        let ts_ms = ts.timestamp_millis();
        let mut out = vec![];
        let mut queue: Vec<(String, usize)> =
            matched_rule_ids.iter().map(|id| (id.clone(), 0)).collect();
        while let Some((input, depth)) = queue.pop() {
            if depth > MAX_CHAIN_DEPTH {
                warn!(rule = %input, "chaînage de corrélations trop profond : ignoré");
                continue;
            }
            let Some(targets) = self.by_input.get(&input).cloned() else {
                continue;
            };
            for ci in targets {
                let def = &self.defs[ci];
                // Un champ group-by absent : l'événement n'appartient à aucun groupe
                let Some(group) = group_key(event, &def.group_by) else {
                    continue;
                };
                let value = match &def.field {
                    Some(f) if def.kind == Kind::ValueCount => match lookup_string(event, f) {
                        Some(v) => Some(v),
                        None => continue,
                    },
                    _ => None,
                };
                let input_pos = def.inputs.iter().position(|i| *i == input).unwrap_or(0);
                let key = (ci, group.clone());
                if !self.state.contains_key(&key) && self.state.len() >= self.max_groups {
                    self.dropped_groups += 1;
                    continue;
                }
                let st = self
                    .state
                    .entry(key)
                    .or_insert_with(|| GroupState::new(def));
                if let Some(f) = st.observe(def, ts_ms, input_pos, value) {
                    out.push(CorrelationMatch {
                        rule_id: def.id.clone(),
                        title: def.title.clone(),
                        description: def.description.clone(),
                        level: def.level,
                        tags: def.tags.clone(),
                        author: def.author.clone(),
                        references: def.references.clone(),
                        kind: def.kind.as_str().into(),
                        group: def
                            .group_by
                            .iter()
                            .cloned()
                            .zip(group)
                            .collect::<BTreeMap<_, _>>(),
                        value: f.value,
                        timespan: def.timespan.clone(),
                        first_seen: to_utc(f.first_ms),
                        last_seen: to_utc(f.last_ms),
                        input_rules: def.inputs.clone(),
                    });
                    // Chaînage : ce déclenchement nourrit les corrélations qui le référencent
                    queue.push((def.id.clone(), depth + 1));
                }
            }
        }
        out
    }

    /// Instantané de tous les groupes (persistance, ADR-0012)
    pub fn snapshot(&self) -> CorrelationSnapshot {
        CorrelationSnapshot {
            groups: self
                .state
                .iter()
                .map(|((ci, group), st)| SavedGroup {
                    rule_id: self.defs[*ci].id.clone(),
                    fingerprint: self.defs[*ci].fingerprint(),
                    group: group.clone(),
                    state: st.clone(),
                })
                .collect(),
        }
    }

    /// Recharge un instantané : seuls les groupes des règles présentes ET inchangées
    /// (même empreinte) sont repris. Renvoie (repris, abandonnés).
    pub fn restore(&mut self, snap: CorrelationSnapshot) -> (usize, usize) {
        let index: HashMap<(String, String), usize> = self
            .defs
            .iter()
            .enumerate()
            .map(|(i, d)| ((d.id.clone(), d.fingerprint()), i))
            .collect();
        let (mut kept, mut dropped) = (0, 0);
        for g in snap.groups {
            match index.get(&(g.rule_id, g.fingerprint)) {
                Some(ci) if self.state.len() < self.max_groups => {
                    self.state.insert((*ci, g.group), g.state);
                    kept += 1;
                }
                _ => dropped += 1,
            }
        }
        (kept, dropped)
    }

    /// Rechargement à chaud des règles : nouvelles définitions, groupes des règles
    /// inchangées conservés. Renvoie (conservés, abandonnés).
    pub fn replace_definitions(&mut self, defs: Vec<CorrelationDef>) -> (usize, usize) {
        let snap = self.snapshot();
        let (max_groups, dropped_groups) = (self.max_groups, self.dropped_groups);
        *self = Correlator::new(defs, max_groups);
        self.dropped_groups = dropped_groups;
        self.restore(snap)
    }

    /// Point de reprise avant un lot : si les alertes du lot ne peuvent pas être
    /// livrées (lot renvoyé en file), l'état revient au point de reprise et les
    /// événements ne seront pas comptés deux fois.
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            state: self.state.clone(),
            dropped_groups: self.dropped_groups,
        }
    }

    pub fn rollback(&mut self, cp: Checkpoint) {
        self.state = cp.state;
        self.dropped_groups = cp.dropped_groups;
    }

    /// Oublie les groupes inactifs depuis plus d'une fenêtre. Renvoie le nombre purgé.
    pub fn evict_expired(&mut self, now: DateTime<Utc>) -> usize {
        let now_ms = now.timestamp_millis();
        let before = self.state.len();
        let defs = &self.defs;
        self.state
            .retain(|(ci, _), st| !st.is_expired(&defs[*ci], now_ms));
        before - self.state.len()
    }
}

fn to_utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

/// Valeurs des champs group-by ; None si l'un d'eux est absent.
fn group_key(event: &Value, fields: &[String]) -> Option<Vec<String>> {
    fields.iter().map(|f| lookup_string(event, f)).collect()
}

/// Valeur scalaire d'un champ en notation pointée, sous forme de chaîne.
fn lookup_string(event: &Value, dotted: &str) -> Option<String> {
    let v = event
        .get(dotted)
        .or_else(|| dotted.split('.').try_fold(event, |cur, p| cur.get(p)))?;
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;

    fn def(id: &str, kind: Kind, inputs: &[&str], window_s: i64, gte: u64) -> CorrelationDef {
        CorrelationDef {
            id: id.into(),
            name: None,
            title: id.into(),
            description: None,
            level: Level::Medium,
            tags: vec![],
            author: None,
            references: vec![],
            kind,
            inputs: inputs.iter().map(|s| (*s).into()).collect(),
            group_by: vec!["source.ip".into()],
            window_ms: window_s * 1000,
            timespan: format!("{window_s}s"),
            predicates: if gte > 0 {
                vec![(ConditionOperator::Gte, gte)]
            } else {
                vec![]
            },
            field: None,
            generate: false,
        }
    }

    fn ev(ip: &str) -> Value {
        json!({"source": {"ip": ip}, "destination": {"port": 0}})
    }

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 14, 10, 0, 0).unwrap()
    }

    #[test]
    fn event_count_fires_at_threshold_per_entity() {
        let mut c = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 300, 5)], 100);
        let fail = vec!["fail".to_string()];
        for i in 0..4 {
            assert!(
                c.process(t0() + Duration::seconds(i), &ev("1.1.1.1"), &fail)
                    .is_empty()
            );
            // une autre IP ne s'additionne pas à la première
            assert!(
                c.process(t0() + Duration::seconds(i), &ev("2.2.2.2"), &fail)
                    .is_empty()
            );
        }
        let hit = c.process(t0() + Duration::seconds(10), &ev("1.1.1.1"), &fail);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].value, 5);
        assert_eq!(hit[0].group["source.ip"], "1.1.1.1");
        assert_eq!(hit[0].first_seen, t0());
    }

    #[test]
    fn event_count_window_slides() {
        let mut c = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 60, 3)], 100);
        let fail = vec!["fail".to_string()];
        c.process(t0(), &ev("1.1.1.1"), &fail);
        c.process(t0() + Duration::seconds(50), &ev("1.1.1.1"), &fail);
        // t+100 : l'horizon est t+40, l'événement de t0 est sorti -> {50, 100} = 2
        assert!(
            c.process(t0() + Duration::seconds(100), &ev("1.1.1.1"), &fail)
                .is_empty()
        );
        // t+105 : horizon t+45 -> {50, 100, 105} = 3 : seuil atteint
        assert_eq!(
            c.process(t0() + Duration::seconds(105), &ev("1.1.1.1"), &fail)
                .len(),
            1
        );
    }

    #[test]
    fn group_is_silenced_for_one_window_after_firing() {
        let mut c = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 60, 2)], 100);
        let fail = vec!["fail".to_string()];
        c.process(t0(), &ev("1.1.1.1"), &fail);
        assert_eq!(
            c.process(t0() + Duration::seconds(1), &ev("1.1.1.1"), &fail)
                .len(),
            1
        );
        for i in 2..30 {
            assert!(
                c.process(t0() + Duration::seconds(i), &ev("1.1.1.1"), &fail)
                    .is_empty(),
                "silence à t+{i}s"
            );
        }
        // après la fenêtre de silence, l'attaque qui continue est de nouveau signalée
        c.process(t0() + Duration::seconds(70), &ev("1.1.1.1"), &fail);
        assert_eq!(
            c.process(t0() + Duration::seconds(71), &ev("1.1.1.1"), &fail)
                .len(),
            1
        );
    }

    #[test]
    fn value_count_counts_distinct_values_only() {
        let mut d = def("scan", Kind::ValueCount, &["drop"], 60, 3);
        d.field = Some("destination.port".into());
        let mut c = Correlator::new(vec![d], 100);
        let drop = vec!["drop".to_string()];
        let port = |p: u16| json!({"source": {"ip": "1.1.1.1"}, "destination": {"port": p}});
        // le même port répété ne compte qu'une fois
        for i in 0..10 {
            assert!(
                c.process(t0() + Duration::seconds(i), &port(22), &drop)
                    .is_empty()
            );
        }
        assert!(
            c.process(t0() + Duration::seconds(11), &port(23), &drop)
                .is_empty()
        );
        let hit = c.process(t0() + Duration::seconds(12), &port(25), &drop);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].value, 3);
    }

    #[test]
    fn temporal_ordered_requires_the_order() {
        let mut c = Correlator::new(
            vec![def("seq", Kind::TemporalOrdered, &["a", "b"], 600, 0)],
            100,
        );
        let (a, b) = (vec!["a".to_string()], vec!["b".to_string()]);
        // b avant a : pas de séquence
        assert!(c.process(t0(), &ev("1.1.1.1"), &b).is_empty());
        assert!(
            c.process(t0() + Duration::seconds(1), &ev("1.1.1.1"), &a)
                .is_empty()
        );
        let hit = c.process(t0() + Duration::seconds(2), &ev("1.1.1.1"), &b);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].kind, "temporal_ordered");
    }

    #[test]
    fn temporal_ordered_expires_outside_window() {
        let mut c = Correlator::new(
            vec![def("seq", Kind::TemporalOrdered, &["a", "b"], 60, 0)],
            100,
        );
        c.process(t0(), &ev("1.1.1.1"), &["a".to_string()]);
        assert!(
            c.process(
                t0() + Duration::seconds(120),
                &ev("1.1.1.1"),
                &["b".to_string()]
            )
            .is_empty()
        );
    }

    #[test]
    fn temporal_unordered_accepts_any_order() {
        let mut c = Correlator::new(vec![def("tmp", Kind::Temporal, &["a", "b"], 600, 0)], 100);
        c.process(t0(), &ev("1.1.1.1"), &["b".to_string()]);
        assert_eq!(
            c.process(
                t0() + Duration::seconds(1),
                &ev("1.1.1.1"),
                &["a".to_string()]
            )
            .len(),
            1
        );
    }

    #[test]
    fn chaining_feeds_parent_correlation_and_both_fire() {
        let child = def("bf", Kind::EventCount, &["fail"], 300, 3);
        let parent = def(
            "bf_then_success",
            Kind::TemporalOrdered,
            &["bf", "success"],
            600,
            0,
        );
        let mut c = Correlator::new(vec![child, parent], 100);
        let fail = vec!["fail".to_string()];
        c.process(t0(), &ev("1.1.1.1"), &fail);
        c.process(t0() + Duration::seconds(1), &ev("1.1.1.1"), &fail);
        let hits = c.process(t0() + Duration::seconds(2), &ev("1.1.1.1"), &fail);
        assert_eq!(hits.len(), 1, "le bruteforce seul");
        let hits = c.process(
            t0() + Duration::seconds(30),
            &ev("1.1.1.1"),
            &["success".to_string()],
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "bf_then_success");
        // fail et success sont silencieuses, la corrélation enfant ne l'est pas
        assert!(c.is_silent("fail") && c.is_silent("success") && !c.is_silent("bf"));
    }

    #[test]
    fn missing_group_field_is_ignored_and_memory_is_bounded() {
        let mut c = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 60, 100)], 2);
        let fail = vec!["fail".to_string()];
        assert!(
            c.process(t0(), &json!({"user": {"name": "x"}}), &fail)
                .is_empty()
        );
        assert_eq!(c.state_size(), 0, "pas de source.ip : aucun groupe créé");
        for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"] {
            c.process(t0(), &ev(ip), &fail);
        }
        assert_eq!(c.state_size(), 2);
        assert_eq!(c.dropped_groups(), 2);
        assert_eq!(c.evict_expired(t0() + Duration::seconds(120)), 2);
        assert_eq!(c.state_size(), 0);
    }

    /// ADR-0012 : 3 échecs, redémarrage (instantané JSON), 2 échecs -> alerte
    #[test]
    fn state_survives_a_restart_through_a_snapshot() {
        let d = def("bf", Kind::EventCount, &["fail"], 300, 5);
        let ids = vec!["fail".to_string()];
        let mut before = Correlator::new(vec![d.clone()], 100);
        for i in 0..3 {
            assert!(
                before
                    .process(t0() + Duration::seconds(i), &ev("10.0.0.1"), &ids)
                    .is_empty()
            );
        }
        let json = serde_json::to_string(&before.snapshot()).unwrap();
        let mut after = Correlator::new(vec![d], 100);
        assert_eq!(after.restore(serde_json::from_str(&json).unwrap()), (1, 0));
        assert!(
            after
                .process(t0() + Duration::seconds(3), &ev("10.0.0.1"), &ids)
                .is_empty()
        );
        let fired = after.process(t0() + Duration::seconds(4), &ev("10.0.0.1"), &ids);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].value, 5);
        // sans instantané, aucun déclenchement (le comportement d'avant le lot 8)
        let mut cold = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 300, 5)], 100);
        for i in 3..5 {
            assert!(
                cold.process(t0() + Duration::seconds(i), &ev("10.0.0.1"), &ids)
                    .is_empty()
            );
        }
    }

    #[test]
    fn groups_of_a_changed_rule_are_dropped_on_reload() {
        let ids = vec!["fail".to_string()];
        let mut c = Correlator::new(
            vec![
                def("bf", Kind::EventCount, &["fail"], 300, 5),
                def("other", Kind::EventCount, &["fail"], 60, 3),
            ],
            100,
        );
        c.process(t0(), &ev("10.0.0.1"), &ids);
        assert_eq!(c.state_size(), 2);
        // « bf » inchangée, « other » avec un nouveau seuil
        let (kept, dropped) = c.replace_definitions(vec![
            def("bf", Kind::EventCount, &["fail"], 300, 5),
            def("other", Kind::EventCount, &["fail"], 60, 10),
        ]);
        assert_eq!((kept, dropped), (1, 1));
        assert_eq!(c.snapshot().groups[0].rule_id, "bf");
    }

    #[test]
    fn rollback_prevents_double_counting_of_a_redelivered_batch() {
        let ids = vec!["fail".to_string()];
        let mut c = Correlator::new(vec![def("bf", Kind::EventCount, &["fail"], 300, 3)], 100);
        c.process(t0(), &ev("10.0.0.1"), &ids);
        // lot de deux événements dont les alertes n'ont pas pu être livrées
        let cp = c.checkpoint();
        c.process(t0() + Duration::seconds(1), &ev("10.0.0.1"), &ids);
        c.rollback(cp);
        // le même lot redistribué : compté une seule fois -> pas encore 3
        assert!(
            c.process(t0() + Duration::seconds(1), &ev("10.0.0.1"), &ids)
                .is_empty()
        );
        assert_eq!(
            c.process(t0() + Duration::seconds(2), &ev("10.0.0.1"), &ids)
                .len(),
            1
        );
    }

    #[test]
    fn fingerprint_ignores_cosmetic_fields_only() {
        let a = def("bf", Kind::EventCount, &["fail"], 300, 5);
        let mut b = a.clone();
        b.title = "Autre titre".into();
        b.level = Level::Critical;
        assert_eq!(a.fingerprint(), b.fingerprint());
        b.window_ms += 1000;
        assert_ne!(a.fingerprint(), b.fingerprint());
    }
}
