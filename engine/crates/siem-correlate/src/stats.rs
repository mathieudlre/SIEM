//! Détections statistiques (lot 10) : « nouveau terme » et « pic ».
//!
//! Comme une corrélation, une règle statistique s'appuie sur une règle Sigma
//! d'ENTRÉE (le filtre : quels événements comptent) et sur des champs de
//! regroupement (l'entité : compte, hôte, adresse). Le moteur garde un état par
//! entité, en temps des événements, persisté avec le reste (NATS KV).
//!
//! - `new_term` : alerte quand une valeur de `field` n'a jamais été vue pour
//!   l'entité, après une période d'apprentissage (`learning_minutes`) pendant
//!   laquelle les valeurs sont apprises sans alerter. Une valeur non revue depuis
//!   `forget_days` est oubliée. Exemple : un compte qui se connecte depuis une
//!   adresse jamais vue.
//! - `spike` : les événements de l'entité sont comptés par tranche de
//!   `bucket_minutes` ; alerte quand la tranche courante dépasse à la fois
//!   `min_count` et la moyenne des `history_buckets` tranches précédentes plus
//!   `threshold_sigma` écarts types. Exemple : un pic d'échecs de connexion sur
//!   un compte, réparti sur de nombreuses adresses (échappe à la corrélation
//!   « bruteforce », qui compte par adresse).
//!
//! Choix : pas d'apprentissage automatique ici. Ces deux types sont déterministes,
//! explicables (la valeur nouvelle, la moyenne et l'écart type sont dans l'alerte)
//! et testés comme les règles Sigma. L'UEBA à base de modèles vient au lot 11.

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_core::{CorrelationMatch, Level};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatKind {
    NewTerm,
    Spike,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub kind: StatKind,
    pub level: Level,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub falsepositives: Vec<String>,
    /// Identifiant de la règle Sigma d'entrée
    pub input: String,
    /// Si vrai (défaut), la règle d'entrée ne produit pas d'alerte seule
    #[serde(default = "yes")]
    pub silence_input: bool,
    pub group_by: Vec<String>,
    // new_term
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub learning_minutes: Option<u32>,
    #[serde(default)]
    pub forget_days: Option<u32>,
    // spike
    #[serde(default)]
    pub bucket_minutes: Option<u32>,
    #[serde(default)]
    pub history_buckets: Option<usize>,
    #[serde(default)]
    pub threshold_sigma: Option<f64>,
    #[serde(default)]
    pub min_count: Option<u64>,
}

fn yes() -> bool {
    true
}

impl StatDef {
    fn validate(&self) -> Result<(), String> {
        if self.group_by.is_empty() {
            return Err("group_by vide".into());
        }
        match self.kind {
            StatKind::NewTerm => {
                if self.field.as_deref().is_none_or(str::is_empty) {
                    return Err("new_term : field obligatoire".into());
                }
                if self.learning_minutes.is_none() {
                    return Err("new_term : learning_minutes obligatoire".into());
                }
            }
            StatKind::Spike => {
                if self.bucket_minutes.unwrap_or(0) == 0 {
                    return Err("spike : bucket_minutes obligatoire (> 0)".into());
                }
                if self.history_buckets.unwrap_or(0) < 3 {
                    return Err("spike : history_buckets >= 3".into());
                }
                if self.threshold_sigma.is_none() || self.min_count.is_none() {
                    return Err("spike : threshold_sigma et min_count obligatoires".into());
                }
            }
        }
        Ok(())
    }

    /// Empreinte de ce qui détermine l'état (voir `CorrelationDef::fingerprint`)
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let canonical = format!(
            "{:?}\n{}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
            self.kind,
            self.input,
            self.group_by,
            self.field,
            self.bucket_minutes,
            self.history_buckets,
            self.learning_minutes
        );
        Sha256::digest(canonical.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Charge les règles statistiques d'un dossier (absent : aucune règle)
pub fn load_statistical(dir: &Path) -> Result<Vec<StatDef>, String> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{} : {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .collect();
    files.sort();
    let mut defs = vec![];
    let mut ids = HashSet::new();
    for p in files {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{} : {e}", p.display()))?;
        let d: StatDef =
            serde_saphyr::from_str(&text).map_err(|e| format!("{} : {e}", p.display()))?;
        d.validate().map_err(|e| format!("{} : {e}", p.display()))?;
        if !ids.insert(d.id.clone()) {
            return Err(format!("{} : identifiant en double {}", p.display(), d.id));
        }
        defs.push(d);
    }
    Ok(defs)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NewTermState {
    /// valeur -> dernière fois vue (ms)
    pub terms: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SpikeState {
    pub bucket: i64,
    pub count: u64,
    pub history: VecDeque<u64>,
    /// tranche pour laquelle une alerte est déjà partie
    pub fired_bucket: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SavedStat {
    pub rule_id: String,
    pub fingerprint: String,
    /// début de l'apprentissage (new_term), temps des événements
    pub started_ms: Option<i64>,
    pub new_terms: Vec<(Vec<String>, NewTermState)>,
    pub spikes: Vec<(Vec<String>, SpikeState)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StatSnapshot {
    pub rules: Vec<SavedStat>,
}

#[derive(Clone)]
struct RuleState {
    started_ms: Option<i64>,
    new_terms: HashMap<Vec<String>, NewTermState>,
    spikes: HashMap<Vec<String>, SpikeState>,
}

#[derive(Clone)]
pub struct StatEngine {
    defs: Vec<StatDef>,
    by_input: HashMap<String, Vec<usize>>,
    silent: HashSet<String>,
    states: Vec<RuleState>,
    max_groups: usize,
}

fn lookup(event: &Value, dotted: &str) -> Option<String> {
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

fn to_utc(ms: i64) -> DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

impl StatEngine {
    pub fn new(defs: Vec<StatDef>, max_groups: usize) -> Self {
        let mut by_input: HashMap<String, Vec<usize>> = HashMap::new();
        let mut silent = HashSet::new();
        for (i, d) in defs.iter().enumerate() {
            by_input.entry(d.input.clone()).or_default().push(i);
            if d.silence_input {
                silent.insert(d.input.clone());
            }
        }
        let states = defs
            .iter()
            .map(|_| RuleState {
                started_ms: None,
                new_terms: HashMap::new(),
                spikes: HashMap::new(),
            })
            .collect();
        StatEngine {
            defs,
            by_input,
            silent,
            states,
            max_groups,
        }
    }

    pub fn definitions(&self) -> &[StatDef] {
        &self.defs
    }

    /// Règles d'entrée inconnues du détecteur (refusées au chargement par le moteur)
    pub fn unknown_inputs<'a>(&'a self, known: &'a HashSet<String>) -> Vec<&'a str> {
        self.defs
            .iter()
            .map(|d| d.input.as_str())
            .filter(|i| !known.contains(*i))
            .collect()
    }

    pub fn is_silent(&self, rule_id: &str) -> bool {
        self.silent.contains(rule_id)
    }

    pub fn group_count(&self) -> usize {
        self.states
            .iter()
            .map(|s| s.new_terms.len() + s.spikes.len())
            .sum()
    }

    /// Prend en compte les détections d'un événement ; renvoie les déclenchements
    pub fn process(
        &mut self,
        ts: DateTime<Utc>,
        event: &Value,
        matched: &[String],
    ) -> Vec<CorrelationMatch> {
        let ts_ms = ts.timestamp_millis();
        let mut out = vec![];
        let total: usize = self.group_count();
        for input in matched {
            let Some(targets) = self.by_input.get(input).cloned() else {
                continue;
            };
            for i in targets {
                let def = &self.defs[i];
                let Some(group) = def
                    .group_by
                    .iter()
                    .map(|f| lookup(event, f))
                    .collect::<Option<Vec<String>>>()
                else {
                    continue;
                };
                let st = &mut self.states[i];
                match def.kind {
                    StatKind::NewTerm => {
                        let Some(value) = def.field.as_deref().and_then(|f| lookup(event, f))
                        else {
                            continue;
                        };
                        let started = *st.started_ms.get_or_insert(ts_ms);
                        if !st.new_terms.contains_key(&group) && total >= self.max_groups {
                            continue;
                        }
                        let entry = st.new_terms.entry(group.clone()).or_default();
                        let known = entry.terms.contains_key(&value);
                        entry.terms.insert(value.clone(), ts_ms);
                        let learning_ms = i64::from(def.learning_minutes.unwrap_or(0)) * 60_000;
                        if !known && ts_ms - started >= learning_ms {
                            let mut g: BTreeMap<String, String> =
                                def.group_by.iter().cloned().zip(group.clone()).collect();
                            let field = def.field.clone().unwrap_or_default();
                            g.insert(field.clone(), value.clone());
                            out.push(CorrelationMatch {
                                rule_id: def.id.clone(),
                                title: def.title.clone(),
                                description: Some(format!(
                                    "{} : valeur jamais vue pour {} (apprentissage de {} min ; {} valeur(s) connue(s) avant celle-ci).",
                                    field,
                                    group.join(", "),
                                    def.learning_minutes.unwrap_or(0),
                                    entry.terms.len() - 1
                                )),
                                level: def.level,
                                tags: def.tags.clone(),
                                author: def.author.clone(),
                                references: def.references.clone(),
                                kind: "new_term".into(),
                                group: g,
                                value: 1,
                                timespan: format!("apprentissage {} min", def.learning_minutes.unwrap_or(0)),
                                first_seen: ts,
                                last_seen: ts,
                                input_rules: vec![def.input.clone()],
                            });
                        }
                    }
                    StatKind::Spike => {
                        let bucket_ms = i64::from(def.bucket_minutes.unwrap_or(1)) * 60_000;
                        let history_len = def.history_buckets.unwrap_or(12);
                        let b = ts_ms.div_euclid(bucket_ms);
                        if !st.spikes.contains_key(&group) && total >= self.max_groups {
                            continue;
                        }
                        let s = st
                            .spikes
                            .entry(group.clone())
                            .or_insert_with(|| SpikeState {
                                bucket: b,
                                ..Default::default()
                            });
                        if b < s.bucket {
                            continue; // événement en retard sur une tranche close : ignoré
                        }
                        if b > s.bucket {
                            // tranches écoulées : la courante, puis des tranches vides
                            let gap = (b - s.bucket) as usize;
                            s.history.push_back(s.count);
                            for _ in 1..gap.min(history_len + 1) {
                                s.history.push_back(0);
                            }
                            while s.history.len() > history_len {
                                s.history.pop_front();
                            }
                            s.bucket = b;
                            s.count = 0;
                        }
                        s.count += 1;
                        // historique suffisant (au moins la moitié des tranches)
                        if s.history.len() * 2 < history_len || s.fired_bucket == Some(b) {
                            continue;
                        }
                        let n = s.history.len() as f64;
                        let mean = s.history.iter().sum::<u64>() as f64 / n;
                        let var = s
                            .history
                            .iter()
                            .map(|&c| (c as f64 - mean).powi(2))
                            .sum::<f64>()
                            / n;
                        let std = var.sqrt();
                        let threshold = (mean + def.threshold_sigma.unwrap_or(3.0) * std)
                            .max(def.min_count.unwrap_or(1) as f64);
                        if s.count as f64 >= threshold {
                            s.fired_bucket = Some(b);
                            out.push(CorrelationMatch {
                                rule_id: def.id.clone(),
                                title: def.title.clone(),
                                description: Some(format!(
                                    "{} événement(s) en {} min pour {} ; habituel : {:.1} ± {:.1} sur les {} tranches précédentes (seuil {:.1}).",
                                    s.count,
                                    def.bucket_minutes.unwrap_or(1),
                                    group.join(", "),
                                    mean,
                                    std,
                                    s.history.len(),
                                    threshold
                                )),
                                level: def.level,
                                tags: def.tags.clone(),
                                author: def.author.clone(),
                                references: def.references.clone(),
                                kind: "spike".into(),
                                group: def.group_by.iter().cloned().zip(group.clone()).collect(),
                                value: s.count,
                                timespan: format!("{}m", def.bucket_minutes.unwrap_or(1)),
                                first_seen: to_utc(b * bucket_ms),
                                last_seen: ts,
                                input_rules: vec![def.input.clone()],
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// Oublie les valeurs non revues depuis `forget_days` (new_term) et les
    /// entités sans activité depuis tout l'historique (spike).
    pub fn evict(&mut self, now: DateTime<Utc>) {
        let now_ms = now.timestamp_millis();
        for (d, st) in self.defs.iter().zip(self.states.iter_mut()) {
            match d.kind {
                StatKind::NewTerm => {
                    let keep_ms = i64::from(d.forget_days.unwrap_or(30)) * 86_400_000;
                    for e in st.new_terms.values_mut() {
                        e.terms.retain(|_, seen| now_ms - *seen <= keep_ms);
                    }
                    st.new_terms.retain(|_, e| !e.terms.is_empty());
                }
                StatKind::Spike => {
                    let bucket_ms = i64::from(d.bucket_minutes.unwrap_or(1)) * 60_000;
                    let span = bucket_ms * (d.history_buckets.unwrap_or(12) as i64 + 1);
                    st.spikes
                        .retain(|_, s| now_ms - s.bucket * bucket_ms <= span);
                }
            }
        }
    }

    pub fn snapshot(&self) -> StatSnapshot {
        StatSnapshot {
            rules: self
                .defs
                .iter()
                .zip(&self.states)
                .map(|(d, s)| SavedStat {
                    rule_id: d.id.clone(),
                    fingerprint: d.fingerprint(),
                    started_ms: s.started_ms,
                    new_terms: s
                        .new_terms
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    spikes: s
                        .spikes
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                })
                .collect(),
        }
    }

    /// Reprise : seules les règles présentes et inchangées. Renvoie (reprises, abandonnées)
    pub fn restore(&mut self, snap: StatSnapshot) -> (usize, usize) {
        let (mut kept, mut dropped) = (0, 0);
        for saved in snap.rules {
            match self
                .defs
                .iter()
                .position(|d| d.id == saved.rule_id && d.fingerprint() == saved.fingerprint)
            {
                Some(i) => {
                    let st = &mut self.states[i];
                    st.started_ms = saved.started_ms;
                    st.new_terms = saved.new_terms.into_iter().collect();
                    st.spikes = saved.spikes.into_iter().collect();
                    kept += 1;
                }
                None => dropped += 1,
            }
        }
        (kept, dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 8, 0, 0).unwrap()
    }

    fn new_term() -> StatDef {
        serde_saphyr::from_str(
            "id: nt\ntitle: Nouvelle adresse\ntype: new_term\nlevel: medium\ninput: login\ngroup_by: [user.name]\nfield: source.ip\nlearning_minutes: 60\n",
        )
        .unwrap()
    }

    fn spike() -> StatDef {
        serde_saphyr::from_str(
            "id: sp\ntitle: Pic\ntype: spike\nlevel: medium\ninput: fail\ngroup_by: [user.name]\nbucket_minutes: 5\nhistory_buckets: 6\nthreshold_sigma: 3\nmin_count: 10\n",
        )
        .unwrap()
    }

    fn ev(user: &str, ip: &str) -> Value {
        json!({"user": {"name": user}, "source": {"ip": ip}})
    }

    #[test]
    fn new_terms_alert_only_after_learning() {
        let mut e = StatEngine::new(vec![new_term()], 1000);
        let ids = vec!["login".to_string()];
        // apprentissage : rien, même pour une nouvelle adresse
        assert!(e.process(t0(), &ev("alice", "10.0.0.1"), &ids).is_empty());
        assert!(
            e.process(t0() + Duration::minutes(30), &ev("alice", "10.0.0.2"), &ids)
                .is_empty()
        );
        // après l'apprentissage : adresse connue, rien ; nouvelle, alerte
        assert!(
            e.process(t0() + Duration::minutes(61), &ev("alice", "10.0.0.1"), &ids)
                .is_empty()
        );
        let fired = e.process(
            t0() + Duration::minutes(62),
            &ev("alice", "198.51.100.7"),
            &ids,
        );
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].group["source.ip"], "198.51.100.7");
        assert!(
            fired[0]
                .description
                .as_ref()
                .unwrap()
                .contains("2 valeur(s) connue(s)")
        );
        // une seule fois
        assert!(
            e.process(
                t0() + Duration::minutes(63),
                &ev("alice", "198.51.100.7"),
                &ids
            )
            .is_empty()
        );
        // autre règle d'entrée : ignoré
        assert!(
            e.process(
                t0() + Duration::minutes(64),
                &ev("alice", "1.1.1.1"),
                &["x".into()]
            )
            .is_empty()
        );
        assert!(e.is_silent("login"));
    }

    #[test]
    fn spikes_need_history_and_a_large_deviation() {
        let mut e = StatEngine::new(vec![spike()], 1000);
        let ids = vec!["fail".to_string()];
        let mut fired = vec![];
        // 6 tranches de 5 min avec 2 échecs chacune : rythme habituel
        for b in 0..6 {
            for k in 0..2 {
                fired.extend(e.process(
                    t0() + Duration::minutes(b * 5) + Duration::seconds(k),
                    &ev("bob", "x"),
                    &ids,
                ));
            }
        }
        assert!(fired.is_empty());
        // tranche suivante : 9 échecs, sous min_count (10) -> rien
        for k in 0..9 {
            fired.extend(e.process(
                t0() + Duration::minutes(30) + Duration::seconds(k),
                &ev("bob", "x"),
                &ids,
            ));
        }
        assert!(fired.is_empty());
        // le 10e : alerte, une seule pour la tranche
        for k in 9..15 {
            fired.extend(e.process(
                t0() + Duration::minutes(30) + Duration::seconds(k),
                &ev("bob", "x"),
                &ids,
            ));
        }
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].value, 10);
        assert!(
            fired[0]
                .description
                .as_ref()
                .unwrap()
                .contains("habituel : 2.0")
        );
    }

    #[test]
    fn snapshot_roundtrip_and_changed_rules_dropped() {
        let mut e = StatEngine::new(vec![new_term()], 1000);
        e.process(t0(), &ev("alice", "10.0.0.1"), &["login".into()]);
        let snap = serde_json::to_string(&e.snapshot()).unwrap();
        let mut e2 = StatEngine::new(vec![new_term()], 1000);
        assert_eq!(e2.restore(serde_json::from_str(&snap).unwrap()), (1, 0));
        // reprise : apprentissage déjà commencé, adresse connue
        assert!(
            e2.process(
                t0() + Duration::minutes(90),
                &ev("alice", "10.0.0.1"),
                &["login".into()]
            )
            .is_empty()
        );
        assert_eq!(
            e2.process(
                t0() + Duration::minutes(91),
                &ev("alice", "10.0.0.9"),
                &["login".into()]
            )
            .len(),
            1
        );
        let mut changed = new_term();
        changed.field = Some("host.name".into());
        let mut e3 = StatEngine::new(vec![changed], 1000);
        assert_eq!(e3.restore(serde_json::from_str(&snap).unwrap()), (0, 1));
    }

    #[test]
    fn invalid_definitions_are_refused() {
        for bad in [
            "id: a\ntitle: a\ntype: new_term\nlevel: low\ninput: x\ngroup_by: [user.name]\nlearning_minutes: 5\n",
            "id: a\ntitle: a\ntype: spike\nlevel: low\ninput: x\ngroup_by: [user.name]\nbucket_minutes: 5\nhistory_buckets: 2\nthreshold_sigma: 3\nmin_count: 1\n",
            "id: a\ntitle: a\ntype: spike\nlevel: low\ninput: x\ngroup_by: []\nbucket_minutes: 5\nhistory_buckets: 6\nthreshold_sigma: 3\nmin_count: 1\n",
        ] {
            let d: StatDef = serde_saphyr::from_str(bad).unwrap();
            assert!(d.validate().is_err(), "{bad}");
        }
        assert!(
            serde_saphyr::from_str::<StatDef>(
                "id: a\ntitle: a\ntype: autre\nlevel: low\ninput: x\ngroup_by: [a]\n"
            )
            .is_err()
        );
    }
}
