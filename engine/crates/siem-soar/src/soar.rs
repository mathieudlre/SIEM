//! Cœur du SOAR. Les DÉCISIONS sont des fonctions pures (testables sans réseau) :
//!   plan()           : alerte -> actions proposées, mode effectif, cibles validées
//!   check_approve()  : une action peut-elle être exécutée maintenant ?
//!   check_rollback() : peut-elle être défaite ?
//! Le reste orchestre le journal (OpenSearch) et les agents.

use anyhow::{Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use metrics::counter;
use serde_json::{Value, json};
use siem_audit::Outcome;
use std::collections::HashMap;
use std::net::IpAddr;
use tracing::{info, warn};
use uuid::Uuid;

use crate::backends::{Agent, Store};
use crate::playbook::{ActionKind, Mode, Playbook, lookup, parse_duration};
use crate::record::{ActionDetails, ActionRecord, AlertRef, Approval, PlaybookRef, Status};

const NAMESPACE: Uuid = Uuid::from_u128(0x50a2_0000_0000_4000_8000_0000_50a2_0001);

/// Compte POSIX acceptable (mêmes règles que lab-agent : défense en profondeur).
fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.'))
}

/// Une action planifiée ; `auto` : à exécuter tout de suite.
pub struct Planned {
    pub record: ActionRecord,
    pub auto: bool,
}

pub fn plan(
    playbooks: &[Playbook],
    alert: &Value,
    max_mode: Mode,
    approval_ttl: ChronoDuration,
    now: DateTime<Utc>,
) -> Vec<Planned> {
    let alert_id = alert["event"]["id"].as_str().unwrap_or_default();
    let mut out = vec![];
    for pb in playbooks.iter().filter(|p| p.matches(alert)) {
        // Mode effectif : le PLUS PRUDENT entre le playbook et le plafond global
        let playbook_mode = pb.mode.min(max_mode);
        for (i, spec) in pb.actions.iter().enumerate() {
            // Action sensible (quatre yeux) : jamais exécutée automatiquement
            let sensitive = spec.sensitive || spec.kind == ActionKind::IsolateHost;
            let mode = if sensitive {
                playbook_mode.min(Mode::Approval)
            } else {
                playbook_mode
            };
            let target = match spec.kind {
                ActionKind::IsolateHost => spec.target_field.as_deref().map_or_else(
                    || alert["host"]["name"].clone(),
                    |f| lookup(alert, f).cloned().unwrap_or_default(),
                ),
                _ => spec
                    .target_field
                    .as_deref()
                    .and_then(|f| lookup(alert, f))
                    .cloned()
                    .unwrap_or_default(),
            };
            let target = target.as_str().unwrap_or_default().to_owned();
            let mut record = ActionRecord {
                id: Uuid::new_v5(&NAMESPACE, format!("{}:{alert_id}:{i}", pb.id).as_bytes())
                    .to_string(),
                created: now,
                updated: now,
                playbook: PlaybookRef {
                    id: pb.id.clone(),
                    name: pb.name.clone(),
                },
                alert: AlertRef {
                    id: alert_id.to_owned(),
                    rule: alert["rule"]["name"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    level: alert["siem"]["level"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    message: alert["message"].as_str().unwrap_or_default().to_owned(),
                },
                action: ActionDetails {
                    kind: spec.kind,
                    agent: spec.agent.clone(),
                    target: target.clone(),
                    duration_secs: spec
                        .duration
                        .as_deref()
                        .and_then(|d| parse_duration(d).ok()),
                },
                mode,
                status: Status::Simulated,
                expires_at: None,
                result: None,
                rollback: None,
                history: vec![],
                approvals: vec![],
                required_approvals: if sensitive { 2 } else { 1 },
            };
            // Validation de la cible AVANT tout : une alerte peut contenir n'importe quoi
            let invalid = match spec.kind {
                ActionKind::BlockIp => target
                    .parse::<IpAddr>()
                    .is_err()
                    .then(|| format!("IP invalide : {target:?}")),
                ActionKind::DisableAccount => {
                    (!valid_user(&target)).then(|| format!("compte invalide : {target:?}"))
                }
                // Un hôte ne peut être isolé que par SON agent
                ActionKind::IsolateHost => (target != spec.agent)
                    .then(|| format!("l'hôte {target:?} n'a pas d'agent {}", spec.agent)),
            };
            if let Some(why) = invalid {
                record.push(
                    Status::Failed,
                    "siem-soar",
                    format!("action non planifiée : {why}"),
                );
                out.push(Planned {
                    record,
                    auto: false,
                });
                continue;
            }
            let what = record.describe();
            match mode {
                Mode::DryRun => record.push(
                    Status::Simulated,
                    "siem-soar",
                    format!("dry-run : aurait pu {what}"),
                ),
                Mode::Approval => {
                    record.expires_at = Some(now + approval_ttl);
                    let who = if sensitive {
                        " (action sensible : deux approbateurs distincts)"
                    } else {
                        ""
                    };
                    record.push(
                        Status::PendingApproval,
                        "siem-soar",
                        format!("en attente de validation{who} : {what}"),
                    );
                }
                Mode::Auto => record.push(
                    Status::PendingApproval,
                    "siem-soar",
                    format!("exécution automatique : {what}"),
                ),
            }
            out.push(Planned {
                record,
                auto: mode == Mode::Auto,
            });
        }
    }
    out
}

pub fn check_approve(r: &ActionRecord, max_mode: Mode, now: DateTime<Utc>) -> Result<()> {
    if r.status != Status::PendingApproval {
        bail!(
            "statut {} : seule une action en attente peut être approuvée",
            r.status.as_str()
        );
    }
    if r.expires_at.is_some_and(|e| e <= now) {
        bail!("délai de validation dépassé");
    }
    // Le plafond global l'emporte, même sur une action proposée plus tôt
    if max_mode < Mode::Approval {
        bail!(
            "SOAR_MAX_MODE={} : aucune exécution possible",
            max_mode.as_str()
        );
    }
    Ok(())
}

/// Enregistre l'approbation de `by` (identité authentifiée). Renvoie vrai quand le
/// nombre d'approbations DISTINCTES exigé est atteint : l'action peut s'exécuter.
/// Quatre yeux : une même personne ne compte qu'une fois.
pub fn record_approval(r: &mut ActionRecord, by: &str, now: DateTime<Utc>) -> Result<bool> {
    if r.approvals.iter().any(|a| a.by == by) {
        bail!(
            "{by} a déjà approuvé cette action : une autre personne doit donner la seconde approbation"
        );
    }
    r.approvals.push(Approval {
        at: now,
        by: by.to_owned(),
    });
    let (have, need) = (r.approvals.len(), usize::from(r.required_approvals.max(1)));
    if have < need {
        r.push(
            Status::PendingApproval,
            by,
            format!("approbation {have}/{need} : en attente d'une autre personne"),
        );
        return Ok(false);
    }
    Ok(true)
}

pub fn check_rollback(r: &ActionRecord) -> Result<()> {
    if !matches!(r.status, Status::Executed | Status::RollbackFailed) {
        bail!(
            "statut {} : seule une action exécutée peut être défaite",
            r.status.as_str()
        );
    }
    if r.rollback.as_ref().is_none_or(Value::is_null) {
        bail!("pas de données de retour arrière pour cette action");
    }
    Ok(())
}

pub struct Soar {
    pub playbooks: Vec<Playbook>,
    pub max_mode: Mode,
    pub approval_ttl: ChronoDuration,
    pub store: Store,
    pub agents: HashMap<String, Agent>,
    /// Journal d'audit chaîné (ADR-0008)
    pub audit: std::sync::Arc<crate::audit::AuditSink>,
    /// Sérialise les changements d'état (pas d'approbation et de retour arrière entremêlés)
    pub lock: tokio::sync::Mutex<()>,
}

impl Soar {
    pub async fn handle_alert(&self, alert: &Value) -> Result<usize> {
        let _guard = self.lock.lock().await;
        let mut n = 0;
        for Planned { mut record, auto } in plan(
            &self.playbooks,
            alert,
            self.max_mode,
            self.approval_ttl,
            Utc::now(),
        ) {
            // Déduplication : une alerte redistribuée par NATS ne repropose pas l'action
            if self.store.get(&record.id).await?.is_some() {
                continue;
            }
            if auto {
                self.execute(&mut record, "siem-soar (auto)").await;
            }
            info!(action_id = %record.id, playbook = %record.playbook.id, mode = record.mode.as_str(), status = record.status.as_str(), "{}", record.describe());
            counter!("siem_soar_actions_total", "playbook" => record.playbook.id.clone(), "status" => record.status.as_str()).increment(1);
            self.store.put(&record).await?;
            self.audit
                .service(
                    if auto { "soar.auto_execute" } else { "soar.propose" },
                    if record.status == Status::Failed { Outcome::Failure } else { Outcome::Success },
                    &record.id,
                    json!({"status": record.status.as_str(), "action": record.describe(), "playbook": record.playbook.id, "alert": record.alert.id}),
                )
                .await;
            n += 1;
        }
        Ok(n)
    }

    async fn execute(&self, r: &mut ActionRecord, by: &str) {
        let Some(agent) = self.agents.get(&r.action.agent) else {
            r.push(
                Status::Failed,
                by,
                format!("agent inconnu : {}", r.action.agent),
            );
            return;
        };
        match agent
            .execute(r.action.kind, &r.action.target, r.action.duration_secs)
            .await
        {
            Ok((detail, rollback)) => {
                r.result = Some(detail.clone());
                r.rollback = Some(rollback);
                r.push(Status::Executed, by, detail);
            }
            Err(e) => {
                warn!(action_id = %r.id, "échec : {e:#}");
                r.push(Status::Failed, by, format!("{e:#}"));
            }
        }
    }

    async fn load(&self, id: &str) -> Result<ActionRecord> {
        match self.store.get(id).await? {
            Some(r) => Ok(r),
            None => bail!("action inconnue : {id}"),
        }
    }

    pub async fn approve(&self, id: &str, by: &str) -> Result<ActionRecord> {
        let _guard = self.lock.lock().await;
        let mut r = self.load(id).await?;
        check_approve(&r, self.max_mode, Utc::now())?;
        if !record_approval(&mut r, by, Utc::now())? {
            self.store.put(&r).await?;
            return Ok(r);
        }
        self.execute(&mut r, by).await;
        counter!("siem_soar_actions_total", "playbook" => r.playbook.id.clone(), "status" => r.status.as_str()).increment(1);
        self.store.put(&r).await?;
        Ok(r)
    }

    pub async fn reject(&self, id: &str, by: &str) -> Result<ActionRecord> {
        let _guard = self.lock.lock().await;
        let mut r = self.load(id).await?;
        if r.status != Status::PendingApproval {
            bail!(
                "statut {} : seule une action en attente peut être refusée",
                r.status.as_str()
            );
        }
        r.push(Status::Rejected, by, "refusée");
        self.store.put(&r).await?;
        Ok(r)
    }

    pub async fn rollback(&self, id: &str, by: &str) -> Result<ActionRecord> {
        let _guard = self.lock.lock().await;
        let mut r = self.load(id).await?;
        check_rollback(&r)?;
        let Some(agent) = self.agents.get(&r.action.agent) else {
            bail!("agent inconnu : {}", r.action.agent)
        };
        match agent
            .rollback(r.rollback.as_ref().unwrap_or(&Value::Null))
            .await
        {
            Ok(detail) => r.push(Status::RolledBack, by, format!("retour arrière : {detail}")),
            Err(e) => r.push(Status::RollbackFailed, by, format!("{e:#}")),
        }
        self.store.put(&r).await?;
        Ok(r)
    }

    /// Les validations non données à temps passent en « expired ».
    pub async fn sweep(&self) -> Result<()> {
        let _guard = self.lock.lock().await;
        let now = Utc::now();
        for mut r in self.store.list(Some("pending_approval"), 200).await? {
            if r.expires_at.is_some_and(|e| e <= now) {
                r.push(
                    Status::Expired,
                    "siem-soar",
                    "pas de décision dans le délai : action abandonnée",
                );
                self.store.put(&r).await?;
                self.audit
                    .service(
                        "soar.expire",
                        Outcome::Success,
                        &r.id,
                        json!({"action": r.describe()}),
                    )
                    .await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn playbooks(mode: &str) -> Vec<Playbook> {
        let yaml = format!(
            r#"
id: pb
name: Bloquer et désactiver
mode: {mode}
trigger:
  rules: [r1]
actions:
  - {{type: block_ip, agent: victim-linux, target_field: source.ip, duration: 1h}}
  - {{type: disable_account, agent: victim-linux, target_field: user.name}}
  - {{type: isolate_host, agent: victim-linux}}
"#
        );
        vec![serde_saphyr::from_str(&yaml).unwrap()]
    }

    fn alert(ip: &str, user: &str, host: &str) -> Value {
        json!({"event": {"id": "a-1"}, "rule": {"id": "r1", "name": "Bruteforce"}, "siem": {"level": "high"},
               "message": "m", "source": {"ip": ip}, "user": {"name": user}, "host": {"name": host}})
    }

    fn statuses(p: &[Planned]) -> Vec<Status> {
        p.iter().map(|x| x.record.status).collect()
    }

    #[test]
    fn global_ceiling_wins_over_playbook_mode() {
        let a = alert("203.0.113.77", "alice", "victim-linux");
        let ttl = ChronoDuration::hours(1);
        // playbook en auto, plafond global en dry-run : RIEN n'est exécuté
        let p = plan(&playbooks("auto"), &a, Mode::DryRun, ttl, Utc::now());
        assert_eq!(statuses(&p), vec![Status::Simulated; 3]);
        assert!(p.iter().all(|x| !x.auto && x.record.mode == Mode::DryRun));
        // playbook en approval, plafond en auto : attente de validation
        let p = plan(&playbooks("approval"), &a, Mode::Auto, ttl, Utc::now());
        assert_eq!(statuses(&p), vec![Status::PendingApproval; 3]);
        assert!(p[0].record.expires_at.is_some());
        // les deux en auto : exécution immédiate, SAUF l'action sensible (isolement),
        // qui attend deux approbations distinctes (ADR-0006)
        let p = plan(&playbooks("auto"), &a, Mode::Auto, ttl, Utc::now());
        assert!(p[0].auto && p[1].auto);
        assert!(!p[2].auto);
        assert_eq!(p[2].record.mode, Mode::Approval);
        assert_eq!(p[2].record.status, Status::PendingApproval);
        assert_eq!(p[2].record.required_approvals, 2);
        assert_eq!(p[0].record.required_approvals, 1);
    }

    #[test]
    fn sensitive_actions_need_two_distinct_approvers() {
        let a = alert("203.0.113.77", "alice", "victim-linux");
        let ttl = ChronoDuration::hours(1);
        let mut p = plan(&playbooks("approval"), &a, Mode::Approval, ttl, Utc::now());
        // action ordinaire : une approbation suffit
        assert!(record_approval(&mut p[0].record, "rita", Utc::now()).unwrap());
        // isolement : la 1re approbation ne suffit pas
        let iso = &mut p[2].record;
        assert!(!record_approval(iso, "rita", Utc::now()).unwrap());
        assert_eq!(iso.status, Status::PendingApproval);
        assert!(iso.history.last().unwrap().detail.contains("1/2"));
        // la même personne ne peut pas donner la seconde
        let err = record_approval(iso, "rita", Utc::now())
            .unwrap_err()
            .to_string();
        assert!(err.contains("autre personne"), "{err}");
        assert_eq!(iso.approvals.len(), 1);
        // une autre personne (même administratrice) la donne : exécution
        assert!(record_approval(iso, "ada", Utc::now()).unwrap());
        // un playbook peut marquer une autre action comme sensible
        let pb: Vec<Playbook> = vec![
            serde_saphyr::from_str(
                "id: pb\nname: n\nmode: auto\ntrigger: {rules: [r1]}\nactions:\n  - {type: block_ip, agent: victim-linux, target_field: source.ip, sensitive: true}\n",
            )
            .unwrap(),
        ];
        let p = plan(&pb, &a, Mode::Auto, ttl, Utc::now());
        assert!(!p[0].auto);
        assert_eq!(p[0].record.required_approvals, 2);
    }

    #[test]
    fn hostile_or_wrong_targets_are_refused_at_planning() {
        let a = alert("1.2.3.4; flush ruleset", "-rf", "DC01");
        let p = plan(
            &playbooks("approval"),
            &a,
            Mode::Auto,
            ChronoDuration::hours(1),
            Utc::now(),
        );
        assert_eq!(statuses(&p), vec![Status::Failed; 3]);
        assert!(p.iter().all(|x| !x.auto));
        assert!(
            p[2].record.history[0].detail.contains("n'a pas d'agent"),
            "DC01 n'est pas victim-linux"
        );
    }

    #[test]
    fn action_ids_are_deterministic() {
        let a = alert("203.0.113.77", "alice", "victim-linux");
        let p1 = plan(
            &playbooks("approval"),
            &a,
            Mode::Auto,
            ChronoDuration::hours(1),
            Utc::now(),
        );
        let p2 = plan(
            &playbooks("approval"),
            &a,
            Mode::Auto,
            ChronoDuration::hours(1),
            Utc::now(),
        );
        assert_eq!(
            p1[0].record.id, p2[0].record.id,
            "même alerte = même action (déduplication)"
        );
        assert_ne!(p1[0].record.id, p1[1].record.id);
    }

    #[test]
    fn approval_rules() {
        let a = alert("203.0.113.77", "alice", "victim-linux");
        let now = Utc::now();
        let mut r = plan(
            &playbooks("approval"),
            &a,
            Mode::Approval,
            ChronoDuration::hours(1),
            now,
        )
        .remove(0)
        .record;
        assert!(check_approve(&r, Mode::Approval, now).is_ok());
        assert!(
            check_approve(&r, Mode::DryRun, now).is_err(),
            "plafond redescendu en dry-run"
        );
        assert!(
            check_approve(&r, Mode::Approval, now + ChronoDuration::hours(2)).is_err(),
            "expirée"
        );
        r.push(Status::Rejected, "x", "");
        assert!(
            check_approve(&r, Mode::Approval, now).is_err(),
            "déjà décidée"
        );
    }

    #[test]
    fn rollback_rules() {
        let a = alert("203.0.113.77", "alice", "victim-linux");
        let mut r = plan(
            &playbooks("approval"),
            &a,
            Mode::Approval,
            ChronoDuration::hours(1),
            Utc::now(),
        )
        .remove(0)
        .record;
        assert!(check_rollback(&r).is_err(), "pas encore exécutée");
        r.rollback = Some(json!({"endpoint": "/v1/unblock-ip", "body": {"ip": "203.0.113.77"}}));
        r.push(Status::Executed, "x", "");
        assert!(check_rollback(&r).is_ok());
        r.push(Status::RolledBack, "x", "");
        assert!(check_rollback(&r).is_err(), "déjà défaite");
    }
}
