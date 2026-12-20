//! `siemctl bench` : mesures reproductibles (lot 9, docs/BENCHMARKS.md).
//!
//! - `bench evaluate` : qualité de détection HORS LIGNE, avec le vrai détecteur
//!   Sigma et le vrai corrélateur : cas étiquetés de tests/detection, scénarios
//!   de tests/correlation, bruit de fond bénin synthétique (graine fixe). Mêmes
//!   règles + même graine = mêmes chiffres de qualité. Mesure aussi le débit du
//!   détecteur seul sur un cœur (chiffre de machine, pas de qualité).
//! - `bench load` : charge RÉELLE envoyée à l'entrée HTTPS de Vector (événements
//!   Windows bruts synthétiques, rafales de bruteforce étiquetées), à débit
//!   constant ; écrit un manifeste. Les mesures de bout en bout (perte, latence
//!   de détection, débit du moteur) sont faites par scripts/run_bench.ps1.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_correlate::stats::{StatEngine, load_statistical};
use siem_correlate::{Correlator, load_correlations};
use siem_sigma::{Detector, DetectorConfig};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Générateur pseudo-aléatoire déterministe (xorshift64*) : pas de dépendance,
/// même suite pour la même graine sur toutes les plateformes.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

const USERS: &[&str] = &["alice", "bob", "carol", "dave", "erin", "svc-backup"];
const HOSTS: &[&str] = &["WKS-LAB01", "WKS-LAB02", "WKS-LAB03", "SRV-FILES"];

pub struct Template {
    pub name: String,
    pub text: String,
    pub weight: u64,
}

pub fn load_templates(dir: &Path) -> Result<Vec<Template>> {
    let mut out = vec![];
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("gabarits : {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort();
    for p in entries {
        let name = p
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        // fautes de frappe : rares, comme dans la réalité
        let weight = if name.contains("typo") { 1 } else { 10 };
        out.push(Template {
            text: std::fs::read_to_string(&p)?.trim().to_owned(),
            name,
            weight,
        });
    }
    if out.is_empty() {
        bail!("aucun gabarit dans {}", dir.display());
    }
    Ok(out)
}

pub struct Fill<'a> {
    pub ts: DateTime<Utc>,
    pub n: u64,
    pub host: &'a str,
    pub attacker: &'a str,
}

/// Remplit un gabarit ; le résultat doit être du JSON valide
pub fn fill(t: &str, rng: &mut Rng, f: &Fill) -> Result<Value> {
    // pool d'adresses stable : un utilisateur garde à peu près la même machine
    let ip = format!("10.10.{}.{}", rng.below(2), 10 + rng.below(40));
    let s = t
        .replace(
            "{{ts}}",
            &f.ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        )
        .replace(
            "{{ts_win}}",
            &f.ts.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        )
        .replace("{{ip}}", &ip)
        .replace("{{user}}", USERS[rng.below(USERS.len() as u64) as usize])
        .replace("{{host}}", f.host)
        .replace("{{port}}", &(49152 + rng.below(16383)).to_string())
        .replace("{{attacker}}", f.attacker)
        .replace("{{n}}", &f.n.to_string());
    serde_json::from_str(&s).with_context(|| format!("gabarit invalide après remplissage : {s}"))
}

fn pick<'a>(ts: &'a [Template], rng: &mut Rng) -> &'a Template {
    let total: u64 = ts.iter().map(|t| t.weight).sum();
    let mut r = rng.below(total);
    for t in ts {
        if r < t.weight {
            return t;
        }
        r -= t.weight;
    }
    &ts[0]
}

// --- Évaluation hors ligne -------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct RuleScore {
    pub title: String,
    pub tp: u64,
    pub fp: u64,
    #[serde(rename = "fn")]
    pub fn_: u64,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub seed: u64,
    pub benign_events: u64,
    pub benign_alerts: u64,
    /// Alertes par millier d'événements bénins
    pub benign_alerts_per_1000: f64,
    pub benign_alerts_by_rule: BTreeMap<String, u64>,
    pub detection_cases: u64,
    pub correlation_scenarios: u64,
    pub rules: BTreeMap<String, RuleScore>,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    /// Débit du détecteur Sigma seul, un cœur (dépend de la machine)
    pub detector_events_per_second: f64,
}

fn ratio(a: u64, b: u64) -> Option<f64> {
    (b > 0).then(|| a as f64 / b as f64)
}

fn repo_detector(repo: &Path) -> Result<(Detector, Correlator, StatEngine)> {
    let detector = Detector::load(&DetectorConfig {
        rules_dir: repo.join("rules/sigma"),
        pipeline_file: repo.join("rules/mappings/ecs.yml"),
        logsources_file: repo.join("rules/mappings/logsources.yml"),
    })?;
    let defs = load_correlations(&repo.join("rules/sigma"))?;
    let stats = load_statistical(&repo.join("rules/statistical")).map_err(anyhow::Error::msg)?;
    Ok((
        detector,
        Correlator::new(defs, 100_000),
        StatEngine::new(stats, 100_000),
    ))
}

/// Règles déclenchées en alerte par un événement (détections non silencieuses,
/// corrélations, détections statistiques), comme dans le moteur
fn alerts_for(
    det: &Detector,
    corr: &mut Correlator,
    stats: &mut StatEngine,
    ev: &Value,
    ts: DateTime<Utc>,
) -> Vec<String> {
    let matches = det.detect(ev);
    let ids: Vec<String> = matches.iter().map(|m| m.rule_id.clone()).collect();
    let mut out: Vec<String> = matches
        .iter()
        .filter(|m| !corr.is_silent(&m.rule_id) && !stats.is_silent(&m.rule_id))
        .map(|m| m.rule_id.clone())
        .collect();
    out.extend(corr.process(ts, ev, &ids).into_iter().map(|c| c.rule_id));
    out.extend(stats.process(ts, ev, &ids).into_iter().map(|c| c.rule_id));
    out
}

#[derive(Deserialize)]
struct Expect {
    expect: BTreeMap<String, usize>,
}

fn read_json(p: &Path) -> Result<Value> {
    serde_json::from_str(&std::fs::read_to_string(p)?).with_context(|| format!("{}", p.display()))
}

pub fn evaluate(repo: &Path, seed: u64, benign: u64) -> Result<Evaluation> {
    let (det, corr, stat_engine) = repo_detector(repo)?;
    let titles: BTreeMap<String, String> = det
        .rules()
        .map(|(id, t)| (id.to_owned(), t.to_owned()))
        .chain(
            corr.definitions()
                .iter()
                .map(|d| (d.id.clone(), d.title.clone())),
        )
        .chain(
            stat_engine
                .definitions()
                .iter()
                .map(|d| (d.id.clone(), d.title.clone())),
        )
        .collect();
    let name_to_id: BTreeMap<String, String> = corr
        .definitions()
        .iter()
        .flat_map(|d| {
            let mut v = vec![(d.id.clone(), d.id.clone())];
            if let Some(n) = &d.name {
                v.push((n.clone(), d.id.clone()));
            }
            v
        })
        .collect();
    let mut rules: BTreeMap<String, RuleScore> = BTreeMap::new();
    let bump = |rules: &mut BTreeMap<String, RuleScore>, id: &str, tp: u64, fp: u64, fnn: u64| {
        let s = rules.entry(id.to_owned()).or_insert_with(|| RuleScore {
            title: titles.get(id).cloned().unwrap_or_else(|| id.to_owned()),
            ..Default::default()
        });
        s.tp += tp;
        s.fp += fp;
        s.fn_ += fnn;
    };

    // 1. Cas de détection étiquetés : tests/detection/<règle>/{match,nomatch}_*.json
    let mut cases = 0;
    let stem_to_id: BTreeMap<String, String> = det
        .rule_paths()
        .map(|(id, p)| {
            (
                p.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                id.to_owned(),
            )
        })
        .collect();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(repo.join("tests/detection"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let stem = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let Some(id) = stem_to_id.get(&stem) else {
            continue;
        };
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        files.sort();
        for f in files {
            let name = f
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let fired = det.detect(&read_json(&f)?).iter().any(|m| &m.rule_id == id);
            cases += 1;
            match (name.starts_with("match_"), fired) {
                (true, true) => bump(&mut rules, id, 1, 0, 0),
                (true, false) => bump(&mut rules, id, 0, 0, 1),
                (false, true) => bump(&mut rules, id, 0, 1, 0),
                (false, false) => {}
            }
        }
    }

    // 2. Scénarios de corrélation et statistiques (lot 10) : nombre d'alertes
    //    attendu par corrélation ou règle statistique
    let mut scenarios = 0;
    let mut sdirs: Vec<PathBuf> = vec![];
    for root in ["tests/correlation", "tests/statistical"] {
        if let Ok(rd) = std::fs::read_dir(repo.join(root)) {
            sdirs.extend(
                rd.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_dir()),
            );
        }
    }
    sdirs.sort();
    for dir in sdirs {
        let (_, mut c, mut s) = repo_detector(repo)?;
        let expect: Expect =
            serde_saphyr::from_str(&std::fs::read_to_string(dir.join("expect.yml"))?)?;
        let mut got: BTreeMap<String, usize> = BTreeMap::new();
        for line in std::fs::read_to_string(dir.join("events.json"))?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let ev: Value = serde_json::from_str(line)?;
            let ts = ev["@timestamp"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map_or_else(Utc::now, |d| d.with_timezone(&Utc));
            let ids: Vec<String> = det.detect(&ev).iter().map(|m| m.rule_id.clone()).collect();
            for cm in c
                .process(ts, &ev, &ids)
                .into_iter()
                .chain(s.process(ts, &ev, &ids))
            {
                *got.entry(cm.rule_id).or_default() += 1;
            }
        }
        for (k, n) in &expect.expect {
            let id = name_to_id.get(k).cloned().unwrap_or_else(|| k.clone());
            let g = got.remove(&id).unwrap_or(0) as u64;
            let n = *n as u64;
            bump(
                &mut rules,
                &id,
                g.min(n),
                g.saturating_sub(n),
                n.saturating_sub(g),
            );
        }
        // corrélations déclenchées sans être attendues
        for (id, g) in got {
            bump(&mut rules, &id, 0, g as u64, 0);
        }
        scenarios += 1;
    }

    // 3. Bruit de fond bénin : toute alerte est un faux positif
    let templates = load_templates(&repo.join("benchmarks/templates/ecs-benign"))?;
    let (_, mut c, mut s) = repo_detector(repo)?;
    let mut rng = Rng::new(seed);
    let start = DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z")
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let mut benign_alerts = 0;
    let mut by_rule: BTreeMap<String, u64> = BTreeMap::new();
    let mut corpus = Vec::with_capacity(benign as usize);
    for n in 0..benign {
        let ts = start + Duration::milliseconds((n as i64) * 2000 + rng.below(1000) as i64);
        let host = HOSTS[rng.below(HOSTS.len() as u64) as usize];
        let t = pick(&templates, &mut rng);
        let ev = fill(
            &t.text,
            &mut rng,
            &Fill {
                ts,
                n,
                host,
                attacker: "",
            },
        )?;
        for id in alerts_for(&det, &mut c, &mut s, &ev, ts) {
            benign_alerts += 1;
            *by_rule
                .entry(titles.get(&id).cloned().unwrap_or(id.clone()))
                .or_default() += 1;
            bump(&mut rules, &id, 0, 1, 0);
        }
        corpus.push(ev);
    }

    // 4. Débit du détecteur seul (un cœur) sur le bruit de fond
    let started = Instant::now();
    let mut evaluated = 0u64;
    while started.elapsed().as_secs_f64() < 2.0 && !corpus.is_empty() {
        for ev in &corpus {
            std::hint::black_box(det.detect(ev));
            evaluated += 1;
        }
    }
    let eps = evaluated as f64 / started.elapsed().as_secs_f64();

    for s in rules.values_mut() {
        s.precision = ratio(s.tp, s.tp + s.fp);
        s.recall = ratio(s.tp, s.tp + s.fn_);
    }
    let (tp, fp, fnn) = rules
        .values()
        .fold((0, 0, 0), |(a, b, c), s| (a + s.tp, b + s.fp, c + s.fn_));
    Ok(Evaluation {
        seed,
        benign_events: benign,
        benign_alerts,
        benign_alerts_per_1000: 1000.0 * benign_alerts as f64 / benign.max(1) as f64,
        benign_alerts_by_rule: by_rule,
        detection_cases: cases,
        correlation_scenarios: scenarios,
        rules,
        precision: ratio(tp, tp + fp),
        recall: ratio(tp, tp + fnn),
        detector_events_per_second: eps,
    })
}

impl Evaluation {
    pub fn markdown(&self) -> String {
        let pct = |v: Option<f64>| v.map_or("—".to_owned(), |x| format!("{:.1} %", 100.0 * x));
        let mut m = format!(
            "| Mesure | Valeur |\n|---|---|\n| Graine | {} |\n| Cas de détection étiquetés | {} |\n| Scénarios (corrélation et statistiques) | {} |\n| Événements bénins synthétiques | {} |\n| Alertes sur le bruit bénin | {} ({:.2} pour 1 000 événements) |\n| Précision globale | {} |\n| Rappel global | {} |\n| Débit du détecteur seul (1 cœur) | {:.0} événements/s |\n\n",
            self.seed,
            self.detection_cases,
            self.correlation_scenarios,
            self.benign_events,
            self.benign_alerts,
            self.benign_alerts_per_1000,
            pct(self.precision),
            pct(self.recall),
            self.detector_events_per_second
        );
        m.push_str("| Règle | VP | FP | FN | Précision | Rappel |\n|---|---|---|---|---|---|\n");
        for s in self.rules.values() {
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                s.title,
                s.tp,
                s.fp,
                s.fn_,
                pct(s.precision),
                pct(s.recall)
            ));
        }
        if !self.benign_alerts_by_rule.is_empty() {
            m.push_str("\nAlertes sur le bruit de fond bénin, par règle : ");
            m.push_str(
                &self
                    .benign_alerts_by_rule
                    .iter()
                    .map(|(k, v)| format!("{k} ({v})"))
                    .collect::<Vec<_>>()
                    .join(" ; "),
            );
            m.push('\n');
        }
        m
    }
}

// --- Charge réelle --------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub run: String,
    pub seed: u64,
    pub rate: u32,
    pub duration_secs: u64,
    pub host_prefix: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub sent: u64,
    pub sent_benign: u64,
    pub sent_malicious: u64,
    pub bursts: Vec<Burst>,
    pub http_errors: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Burst {
    pub attacker: String,
    pub first_event: DateTime<Utc>,
    pub events: u64,
}

pub struct LoadParams {
    pub url: String,
    pub client: reqwest::Client,
    pub user: String,
    pub password: String,
    pub templates: PathBuf,
    pub rate: u32,
    pub duration_secs: u64,
    pub seed: u64,
    pub burst_every_secs: u64,
    pub run: String,
}

/// Envoie `rate` événements par seconde pendant `duration_secs`, par lots d'une
/// seconde ; une rafale de 6 échecs de connexion (attaquant distinct, adresse de
/// documentation 203.0.113.x) toutes les `burst_every_secs` secondes.
pub async fn load(p: &LoadParams) -> Result<Manifest> {
    let templates = load_templates(&p.templates)?;
    let (benign, attack): (Vec<Template>, Vec<Template>) = templates
        .into_iter()
        .partition(|t| !t.name.contains("bruteforce"));
    let attack = attack
        .into_iter()
        .next()
        .context("gabarit 4625_bruteforce absent")?;
    let mut rng = Rng::new(p.seed);
    let host_prefix = format!("BENCH-{}", p.run);
    let started_at = Utc::now();
    let mut manifest = Manifest {
        run: p.run.clone(),
        seed: p.seed,
        rate: p.rate,
        duration_secs: p.duration_secs,
        host_prefix: host_prefix.clone(),
        started_at,
        finished_at: started_at,
        sent: 0,
        sent_benign: 0,
        sent_malicious: 0,
        bursts: vec![],
        http_errors: 0,
    };
    let mut n: u64 = 0;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    for second in 0..p.duration_secs {
        tick.tick().await;
        let mut batch = Vec::with_capacity(p.rate as usize + 6);
        for _ in 0..p.rate {
            n += 1;
            let host = format!("{host_prefix}-{:02}", rng.below(4));
            let t = pick(&benign, &mut rng);
            batch.push(fill(
                &t.text,
                &mut rng,
                &Fill {
                    ts: Utc::now(),
                    n,
                    host: &host,
                    attacker: "",
                },
            )?);
            manifest.sent_benign += 1;
        }
        if p.burst_every_secs > 0 && second % p.burst_every_secs == p.burst_every_secs / 2 {
            let attacker = attacker_ip(&p.run, manifest.bursts.len());
            let first = Utc::now();
            for _ in 0..6 {
                n += 1;
                let host = format!("{host_prefix}-DC");
                batch.push(fill(
                    &attack.text,
                    &mut rng,
                    &Fill {
                        ts: Utc::now(),
                        n,
                        host: &host,
                        attacker: &attacker,
                    },
                )?);
                manifest.sent_malicious += 1;
            }
            manifest.bursts.push(Burst {
                attacker,
                first_event: first,
                events: 6,
            });
        }
        let body = batch
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        // lots de 200 au plus (entrée de rejeu limitée à 256 Kio par requête)
        for chunk in body.lines().collect::<Vec<_>>().chunks(200) {
            let resp = p
                .client
                .post(format!("{}/windows", p.url.trim_end_matches('/')))
                .basic_auth(&p.user, Some(&p.password))
                .header("content-type", "application/x-ndjson")
                .body(chunk.join("\n"))
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => manifest.sent += chunk.len() as u64,
                _ => manifest.http_errors += 1,
            }
        }
    }
    manifest.finished_at = Utc::now();
    Ok(manifest)
}

/// Adresse d'attaquant de la rafale `i` du passage `run` : prise dans les trois
/// plages de documentation (RFC 5737), différente d'un passage à l'autre. Deux
/// passages rapprochés réutilisant les mêmes adresses tomberaient dans la fenêtre
/// de silence de la corrélation (5 min) et ne seraient pas détectés.
pub fn attacker_ip(run: &str, i: usize) -> String {
    // FNV-1a : stable et sans dépendance
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in run.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // 3 plages x 250 adresses (.1 à .250), en évitant les IOC locaux du lab
    let mut k = (h as usize).wrapping_add(i * 7) % 750;
    loop {
        let (net, host) = (k / 250, k % 250 + 1);
        let ip = match net {
            0 => format!("192.0.2.{host}"),
            1 => format!("198.51.100.{host}"),
            _ => format!("203.0.113.{host}"),
        };
        if !matches!(
            ip.as_str(),
            "203.0.113.77" | "198.51.100.23" | "198.51.100.200" | "203.0.113.9"
        ) {
            return ip;
        }
        k = (k + 1) % 750;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    #[test]
    fn attackers_differ_between_runs_and_avoid_lab_iocs() {
        let a: Vec<String> = (0..3).map(|i| attacker_ip("20261220-r50-x", i)).collect();
        let b: Vec<String> = (0..3).map(|i| attacker_ip("20261220-r200-x", i)).collect();
        assert!(a.iter().all(|x| !b.contains(x)), "{a:?} {b:?}");
        assert_eq!(
            a,
            (0..3)
                .map(|i| attacker_ip("20261220-r50-x", i))
                .collect::<Vec<_>>()
        );
        for i in 0..750 {
            assert_ne!(attacker_ip("r", i), "203.0.113.77");
        }
    }

    #[test]
    fn same_seed_same_events() {
        let t = load_templates(&repo().join("benchmarks/templates/ecs-benign")).unwrap();
        let make = |seed| {
            let mut r = Rng::new(seed);
            (0..50)
                .map(|n| {
                    let tpl = pick(&t, &mut r);
                    fill(
                        &tpl.text,
                        &mut r,
                        &Fill {
                            ts: DateTime::<Utc>::UNIX_EPOCH,
                            n,
                            host: "h",
                            attacker: "",
                        },
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(make(42), make(42));
        assert_ne!(make(42), make(43));
    }

    #[test]
    fn evaluation_is_reproducible_and_finds_all_labeled_cases() {
        let a = evaluate(&repo(), 42, 600).unwrap();
        let b = evaluate(&repo(), 42, 600).unwrap();
        // mêmes chiffres de qualité (le débit, lui, dépend de la machine)
        assert_eq!(a.rules, b.rules);
        assert_eq!(a.benign_alerts, b.benign_alerts);
        assert!(a.detection_cases >= 60);
        assert!(a.correlation_scenarios >= 7);
        // les cas étiquetés sont tous retrouvés (les tests de règles l'exigent)
        assert!(a.rules.values().all(|s| s.fn_ == 0), "{}", a.markdown());
        assert!(a.detector_events_per_second > 0.0);
    }
}
