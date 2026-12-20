//! Incidents dans PostgreSQL (lot 7). Comme pour les alertes, chaque changement
//! est écrit avec son entrée de timeline ET son enregistrement d'audit dans la
//! MÊME transaction. La timeline et les preuves sont en ajout seul (déclencheurs).

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::db::{AlertState, Error, audit_append};
use crate::incident::{self, GroupKey, GroupingRule, Severity, Status};

#[derive(Debug, Clone, Serialize)]
pub struct Incident {
    pub id: Uuid,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: String,
    pub assignee: Option<String>,
    pub created_by: String,
    pub grouping_key: Option<String>,
    pub opened_at: DateTime<Utc>,
    pub triaged_at: Option<DateTime<Utc>>,
    pub closed_at: Option<DateTime<Utc>>,
    pub resolution: Option<String>,
    pub last_alert_at: Option<DateTime<Utc>>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
    pub alert_count: i64,
}

/// Colonnes de `incident` (alias i), dans l'ordre de [`Incident`]
macro_rules! inc_columns {
    () => {
        "i.id, i.title, i.description, i.severity, i.status, i.assignee, i.created_by, \
         i.grouping_key, i.opened_at, i.triaged_at, i.closed_at, i.resolution, i.last_alert_at, \
         i.version, i.updated_at, \
         (SELECT count(*) FROM incident_alert ia WHERE ia.incident_id = i.id) AS alert_count"
    };
}

fn row_to_incident(r: &PgRow) -> Result<Incident, sqlx::Error> {
    Ok(Incident {
        id: r.try_get("id")?,
        title: r.try_get("title")?,
        description: r.try_get("description")?,
        severity: r.try_get("severity")?,
        status: r.try_get("status")?,
        assignee: r.try_get("assignee")?,
        created_by: r.try_get("created_by")?,
        grouping_key: r.try_get("grouping_key")?,
        opened_at: r.try_get("opened_at")?,
        triaged_at: r.try_get("triaged_at")?,
        closed_at: r.try_get("closed_at")?,
        resolution: r.try_get("resolution")?,
        last_alert_at: r.try_get("last_alert_at")?,
        version: r.try_get("version")?,
        updated_at: r.try_get("updated_at")?,
        alert_count: r.try_get("alert_count")?,
    })
}

fn invalid(m: &str) -> Error {
    Error::Invalid(m.into())
}

async fn fetch(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Incident, Error> {
    let row = sqlx::query(concat!(
        "SELECT ",
        inc_columns!(),
        " FROM incident i WHERE i.id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    Ok(row_to_incident(&row)?)
}

/// Verrouille l'incident ; `expected_version` : contrôle optimiste (transitions, assignation)
async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    expected_version: Option<i32>,
) -> Result<Incident, Error> {
    sqlx::query("SELECT 1 FROM incident WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    let current = fetch(tx, id).await?;
    if let Some(v) = expected_version
        && current.version != v
    {
        return Err(Error::Conflict(format!(
            "incident modifié entre-temps (version {} ; vous aviez la {v})",
            current.version
        )));
    }
    Ok(current)
}

async fn timeline_add(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    actor: &str,
    kind: &str,
    data: Value,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO incident_event (incident_id, actor, kind, data) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(actor)
    .bind(kind)
    .bind(data)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    actor_type: ActorType,
    action: &str,
    id: Uuid,
    details: Value,
) -> Result<(), Error> {
    audit_append(
        tx,
        Entry::new(
            actor,
            actor_type,
            action,
            Outcome::Success,
            ("incident", &id.to_string()),
        )
        .details(details),
    )
    .await?;
    Ok(())
}

fn actor_type(actor: &str) -> ActorType {
    if actor == SERVICE {
        ActorType::Service
    } else {
        ActorType::Human
    }
}

/// Nom du service dans la timeline et l'audit (regroupement automatique)
pub const SERVICE: &str = "siem-api";

/// Rattache une alerte (dans la transaction) ; refus si elle est déjà ailleurs
async fn attach_in(
    tx: &mut Transaction<'_, Postgres>,
    inc: &Incident,
    actor: &str,
    alert: &AlertState,
) -> Result<(), Error> {
    if inc.status == Status::Closed.as_str() {
        return Err(invalid(
            "incident clos : aucune alerte ne peut y être rattachée",
        ));
    }
    let other: Option<Uuid> =
        sqlx::query_scalar("SELECT incident_id FROM incident_alert WHERE alert_id = $1")
            .bind(alert.alert_id)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some(o) = other {
        return Err(Error::Conflict(format!(
            "alerte déjà rattachée à l'incident {o}"
        )));
    }
    sqlx::query("INSERT INTO incident_alert (alert_id, incident_id, added_by) VALUES ($1, $2, $3)")
        .bind(alert.alert_id)
        .bind(inc.id)
        .bind(actor)
        .execute(&mut **tx)
        .await?;
    // la sévérité suit l'alerte la plus grave
    let sev = incident::level_of(alert).map(Severity::from_level);
    let current: Option<Severity> =
        serde_json::from_value(Value::String(inc.severity.clone())).ok();
    let severity = match (sev, current) {
        (Some(a), Some(c)) if a > c => a,
        (_, Some(c)) => c,
        (Some(a), None) => a,
        (None, None) => Severity::Low,
    };
    sqlx::query(
        "UPDATE incident SET last_alert_at = GREATEST(coalesce(last_alert_at, $2), $2), \
         severity = $3, updated_at = now() WHERE id = $1",
    )
    .bind(inc.id)
    .bind(alert.alert_ts)
    .bind(severity.as_str())
    .execute(&mut **tx)
    .await?;
    timeline_add(
        tx,
        inc.id,
        actor,
        "alert_attached",
        json!({"alert_id": alert.alert_id, "rule": alert.rule_name, "level": alert.level, "alert_ts": alert.alert_ts}),
    )
    .await?;
    audit(
        tx,
        actor,
        actor_type(actor),
        "incident.alert_attach",
        inc.id,
        json!({"alert_id": alert.alert_id}),
    )
    .await
}

async fn alert_row(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<AlertState, Error> {
    let row = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE alert_id = $1"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| invalid("alerte inconnue"))?;
    Ok(crate::db::row_to_state(&row)?)
}

pub struct NewIncident<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub severity: Severity,
    pub alert_ids: &'a [Uuid],
    pub grouping_key: Option<&'a str>,
}

async fn create_in(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    n: &NewIncident<'_>,
) -> Result<Incident, Error> {
    let title = n.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(invalid("titre obligatoire (200 caractères au plus)"));
    }
    if n.description.chars().count() > 4000 {
        return Err(invalid("description : 4000 caractères au plus"));
    }
    if n.alert_ids.len() > 100 {
        return Err(invalid("100 alertes au plus à la création"));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO incident (id, title, description, severity, created_by, grouping_key) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(title)
    .bind(n.description)
    .bind(n.severity.as_str())
    .bind(actor)
    .bind(n.grouping_key)
    .execute(&mut **tx)
    .await?;
    timeline_add(
        tx,
        id,
        actor,
        "created",
        json!({"title": title, "severity": n.severity.as_str(), "grouping_key": n.grouping_key}),
    )
    .await?;
    audit(
        tx,
        actor,
        actor_type(actor),
        "incident.create",
        id,
        json!({"severity": n.severity.as_str(), "alerts": n.alert_ids.len(), "grouping_key": n.grouping_key}),
    )
    .await?;
    for a in n.alert_ids {
        let alert = alert_row(tx, *a).await?;
        let inc = fetch(tx, id).await?;
        attach_in(tx, &inc, actor, &alert).await?;
    }
    fetch(tx, id).await
}

pub async fn create(pool: &PgPool, actor: &str, n: &NewIncident<'_>) -> Result<Incident, Error> {
    let mut tx = pool.begin().await?;
    let inc = create_in(&mut tx, actor, n).await?;
    tx.commit().await?;
    Ok(inc)
}

pub async fn list(
    pool: &PgPool,
    status: Option<Status>,
    limit: i64,
) -> Result<Vec<Incident>, Error> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        inc_columns!(),
        " FROM incident i WHERE ($1::text IS NULL OR i.status = $1) ORDER BY i.opened_at DESC LIMIT $2"
    ))
    .bind(status.map(Status::as_str))
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(row_to_incident).collect::<Result<_, _>>()?)
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<Incident>, Error> {
    let row = sqlx::query(concat!(
        "SELECT ",
        inc_columns!(),
        " FROM incident i WHERE i.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(row_to_incident).transpose()?)
}

pub async fn alerts(pool: &PgPool, id: Uuid) -> Result<Vec<AlertState>, Error> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE alert_id IN \
         (SELECT alert_id FROM incident_alert WHERE incident_id = $1) ORDER BY alert_ts"
    ))
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(crate::db::row_to_state)
        .collect::<anyhow::Result<_>>()?)
}

pub async fn timeline(pool: &PgPool, id: Uuid) -> Result<Vec<Value>, Error> {
    let rows = sqlx::query(
        "SELECT seq, at, actor, kind, data FROM incident_event WHERE incident_id = $1 ORDER BY seq",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(json!({
                "seq": r.try_get::<i64, _>("seq")?,
                "at": r.try_get::<DateTime<Utc>, _>("at")?,
                "actor": r.try_get::<String, _>("actor")?,
                "kind": r.try_get::<String, _>("kind")?,
                "data": r.try_get::<Value, _>("data")?,
            }))
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

pub async fn tasks(pool: &PgPool, id: Uuid) -> Result<Vec<Value>, Error> {
    let rows = sqlx::query(
        "SELECT id, title, status, assignee, created_by, created_at, done_by, done_at \
         FROM incident_task WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "title": r.try_get::<String, _>("title")?,
                "status": r.try_get::<String, _>("status")?,
                "assignee": r.try_get::<Option<String>, _>("assignee")?,
                "created_by": r.try_get::<String, _>("created_by")?,
                "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
                "done_by": r.try_get::<Option<String>, _>("done_by")?,
                "done_at": r.try_get::<Option<DateTime<Utc>>, _>("done_at")?,
            }))
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

/// Métadonnées des preuves (sans le contenu)
pub async fn evidence(pool: &PgPool, id: Uuid) -> Result<Vec<Value>, Error> {
    let rows = sqlx::query(
        "SELECT id, kind, name, description, location, size, sha256, collected_by, collected_at \
         FROM evidence WHERE incident_id = $1 ORDER BY collected_at",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "kind": r.try_get::<String, _>("kind")?,
                "name": r.try_get::<String, _>("name")?,
                "description": r.try_get::<String, _>("description")?,
                "location": r.try_get::<Option<String>, _>("location")?,
                "size": r.try_get::<i32, _>("size")?,
                "sha256": r.try_get::<String, _>("sha256")?,
                "collected_by": r.try_get::<String, _>("collected_by")?,
                "collected_at": r.try_get::<DateTime<Utc>, _>("collected_at")?,
            }))
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

/// Contenu d'une preuve de type fichier : (nom, contenu, empreinte)
pub async fn evidence_content(
    pool: &PgPool,
    incident_id: Uuid,
    evidence_id: Uuid,
) -> Result<Option<(String, Vec<u8>, String)>, Error> {
    let row = sqlx::query(
        "SELECT name, content, sha256 FROM evidence WHERE incident_id = $1 AND id = $2 AND content IS NOT NULL",
    )
    .bind(incident_id)
    .bind(evidence_id)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok((
            r.try_get("name")?,
            r.try_get("content")?,
            r.try_get("sha256")?,
        ))
    })
    .transpose()
    .map_err(|e: sqlx::Error| e.into())
}

pub async fn transition(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    to: Status,
    resolution: Option<&str>,
    expected_version: i32,
) -> Result<Incident, Error> {
    let mut tx = pool.begin().await?;
    let current = lock(&mut tx, id, Some(expected_version)).await?;
    let from = Status::parse(&current.status).ok_or_else(|| invalid("statut inconnu en base"))?;
    incident::check_transition(from, to, resolution).map_err(Error::Invalid)?;
    if resolution.is_some_and(|r| r.chars().count() > 4000) {
        return Err(invalid("motif : 4000 caractères au plus"));
    }
    let resolution = resolution.map(str::trim).filter(|r| !r.is_empty());
    sqlx::query(
        "UPDATE incident SET status = $2, version = version + 1, updated_at = now(), \
         triaged_at = CASE WHEN triaged_at IS NULL AND $3 THEN now() ELSE triaged_at END, \
         closed_at = CASE WHEN $2 = 'closed' THEN now() ELSE closed_at END, \
         resolution = CASE WHEN $2 = 'closed' THEN $4 ELSE resolution END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(to.as_str())
    .bind(from == Status::Open)
    .bind(resolution)
    .execute(&mut *tx)
    .await?;
    let data = json!({"from": from.as_str(), "to": to.as_str(), "reason": resolution});
    timeline_add(&mut tx, id, actor, "status", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.transition",
        id,
        data,
    )
    .await?;
    let inc = fetch(&mut tx, id).await?;
    tx.commit().await?;
    Ok(inc)
}

pub async fn assign(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    assignee: Option<&str>,
    expected_version: i32,
) -> Result<Incident, Error> {
    let mut tx = pool.begin().await?;
    let current = lock(&mut tx, id, Some(expected_version)).await?;
    sqlx::query("UPDATE incident SET assignee = $2, version = version + 1, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(assignee)
        .execute(&mut *tx)
        .await?;
    let data = json!({"from": current.assignee, "to": assignee});
    timeline_add(&mut tx, id, actor, "assigned", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.assign",
        id,
        data,
    )
    .await?;
    let inc = fetch(&mut tx, id).await?;
    tx.commit().await?;
    Ok(inc)
}

pub async fn attach(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    alert_id: Uuid,
) -> Result<Incident, Error> {
    let mut tx = pool.begin().await?;
    let inc = lock(&mut tx, id, None).await?;
    let alert = alert_row(&mut tx, alert_id).await?;
    attach_in(&mut tx, &inc, actor, &alert).await?;
    let inc = fetch(&mut tx, id).await?;
    tx.commit().await?;
    Ok(inc)
}

pub async fn detach(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    alert_id: Uuid,
) -> Result<Incident, Error> {
    let mut tx = pool.begin().await?;
    let inc = lock(&mut tx, id, None).await?;
    if inc.status == Status::Closed.as_str() {
        return Err(invalid("incident clos : rattachements figés"));
    }
    let r = sqlx::query("DELETE FROM incident_alert WHERE incident_id = $1 AND alert_id = $2")
        .bind(id)
        .bind(alert_id)
        .execute(&mut *tx)
        .await?;
    if r.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    let data = json!({"alert_id": alert_id});
    timeline_add(&mut tx, id, actor, "alert_detached", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.alert_detach",
        id,
        data,
    )
    .await?;
    let inc = fetch(&mut tx, id).await?;
    tx.commit().await?;
    Ok(inc)
}

pub async fn comment(pool: &PgPool, id: Uuid, actor: &str, body: &str) -> Result<(), Error> {
    let body = body.trim();
    if body.is_empty() || body.chars().count() > 4000 {
        return Err(invalid(
            "commentaire vide ou trop long (4000 caractères au plus)",
        ));
    }
    let mut tx = pool.begin().await?;
    lock(&mut tx, id, None).await?;
    timeline_add(&mut tx, id, actor, "comment", json!({"body": body})).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.comment",
        id,
        json!({"chars": body.chars().count()}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn add_task(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    title: &str,
    assignee: Option<&str>,
) -> Result<Uuid, Error> {
    let title = title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(invalid(
            "titre de tâche obligatoire (200 caractères au plus)",
        ));
    }
    let mut tx = pool.begin().await?;
    let inc = lock(&mut tx, id, None).await?;
    if inc.status == Status::Closed.as_str() {
        return Err(invalid("incident clos"));
    }
    let task = Uuid::new_v4();
    sqlx::query("INSERT INTO incident_task (id, incident_id, title, assignee, created_by) VALUES ($1, $2, $3, $4, $5)")
        .bind(task)
        .bind(id)
        .bind(title)
        .bind(assignee)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    let data = json!({"task_id": task, "title": title, "assignee": assignee});
    timeline_add(&mut tx, id, actor, "task_added", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.task_add",
        id,
        data,
    )
    .await?;
    tx.commit().await?;
    Ok(task)
}

pub async fn task_done(pool: &PgPool, id: Uuid, actor: &str, task: Uuid) -> Result<(), Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx, id, None).await?;
    let r = sqlx::query(
        "UPDATE incident_task SET status = 'done', done_by = $3, done_at = now() \
         WHERE incident_id = $1 AND id = $2 AND status = 'todo'",
    )
    .bind(id)
    .bind(task)
    .bind(actor)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Err(Error::Conflict("tâche inconnue ou déjà faite".into()));
    }
    let data = json!({"task_id": task});
    timeline_add(&mut tx, id, actor, "task_done", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.task_done",
        id,
        data,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub struct NewEvidence<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub location: Option<&'a str>,
    pub content: Option<&'a [u8]>,
    pub size: i32,
    pub sha256: &'a str,
}

pub async fn add_evidence(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    e: &NewEvidence<'_>,
) -> Result<Uuid, Error> {
    let name = e.name.trim();
    if name.is_empty() || name.chars().count() > 200 || e.description.chars().count() > 2000 {
        return Err(invalid(
            "nom obligatoire (200 caractères), description de 2000 caractères au plus",
        ));
    }
    let mut tx = pool.begin().await?;
    lock(&mut tx, id, None).await?;
    let eid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO evidence (id, incident_id, kind, name, description, location, content, size, sha256, collected_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(eid)
    .bind(id)
    .bind(e.kind)
    .bind(name)
    .bind(e.description)
    .bind(e.location)
    .bind(e.content)
    .bind(e.size)
    .bind(e.sha256)
    .bind(actor)
    .execute(&mut *tx)
    .await?;
    let data = json!({"evidence_id": eid, "kind": e.kind, "name": name, "sha256": e.sha256, "size": e.size, "location": e.location});
    timeline_add(&mut tx, id, actor, "evidence_added", data.clone()).await?;
    audit(
        &mut tx,
        actor,
        ActorType::Human,
        "incident.evidence_add",
        id,
        data,
    )
    .await?;
    tx.commit().await?;
    Ok(eid)
}

/// Regroupement automatique d'une alerte nouvellement reçue. Renvoie l'incident
/// concerné, ou `None` si aucune règle ne s'applique.
pub async fn auto_group(
    pool: &PgPool,
    rules: &[GroupingRule],
    alert: &AlertState,
) -> Result<Option<Uuid>, Error> {
    let Some((rule, key, entity, can_create)) = incident::grouping_for(rules, alert) else {
        return Ok(None);
    };
    let mut tx = pool.begin().await?;
    // une clé à la fois : deux alertes simultanées ne créent pas deux incidents
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    let already: Option<Uuid> =
        sqlx::query_scalar("SELECT incident_id FROM incident_alert WHERE alert_id = $1")
            .bind(alert.alert_id)
            .fetch_optional(&mut *tx)
            .await?;
    if already.is_some() {
        return Ok(already);
    }
    let since = alert.alert_ts - Duration::minutes(i64::from(rule.window_minutes));
    let open: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM incident WHERE grouping_key = $1 AND status <> 'closed' \
         AND last_alert_at >= $2 ORDER BY last_alert_at DESC LIMIT 1",
    )
    .bind(&key)
    .bind(since)
    .fetch_optional(&mut *tx)
    .await?;
    let id = match open {
        Some(id) => {
            let inc = lock(&mut tx, id, None).await?;
            attach_in(&mut tx, &inc, SERVICE, alert).await?;
            id
        }
        // alerte de contexte sans incident ouvert : elle reste dans la file de triage
        None if !can_create => return Ok(None),
        None => {
            let severity = incident::level_of(alert)
                .map(Severity::from_level)
                .unwrap_or(Severity::Medium);
            let title = format!("{} — {entity}", alert.rule_name);
            let title: String = title.chars().take(200).collect();
            let description = format!(
                "Regroupement automatique (règle {}) : {}",
                rule.id, rule.description
            );
            let id = create_in(
                &mut tx,
                SERVICE,
                &NewIncident {
                    title: &title,
                    description: &description,
                    severity,
                    alert_ids: &[alert.alert_id],
                    grouping_key: Some(&key),
                },
            )
            .await?
            .id;
            // contexte antérieur de la même entité dans la fenêtre (ex. échecs répétés
            // avant la connexion réussie), pas encore rattaché ailleurs
            let earlier: Vec<Uuid> = sqlx::query_scalar(match rule.key {
                GroupKey::SourceIp => CONTEXT_BY_SOURCE_IP,
                GroupKey::HostName => CONTEXT_BY_HOST,
                GroupKey::RuleId => CONTEXT_BY_RULE,
            })
            .bind(&entity)
            .bind(since)
            .bind(alert.alert_ts)
            .bind(rule.included_levels())
            .bind(alert.alert_id)
            .fetch_all(&mut *tx)
            .await?;
            for a in earlier {
                let row = alert_row(&mut tx, a).await?;
                let inc = fetch(&mut tx, id).await?;
                attach_in(&mut tx, &inc, SERVICE, &row).await?;
            }
            id
        }
    };
    tx.commit().await?;
    Ok(Some(id))
}

/// Alertes de contexte à reprendre à la création d'un incident : même entité,
/// dans la fenêtre, niveau suffisant, non rattachées (une requête constante par clé)
macro_rules! context_query {
    ($column:literal) => {
        concat!(
            "SELECT alert_id FROM alert_state WHERE ",
            $column,
            " = $1 AND alert_ts >= $2 AND alert_ts <= $3 AND level = ANY($4) AND alert_id <> $5 \
             AND alert_id NOT IN (SELECT alert_id FROM incident_alert) ORDER BY alert_ts LIMIT 100"
        )
    };
}
const CONTEXT_BY_SOURCE_IP: &str = context_query!("source_ip");
const CONTEXT_BY_HOST: &str = context_query!("host_name");
const CONTEXT_BY_RULE: &str = context_query!("rule_id");

/// Indicateurs sur les incidents ouverts depuis `days` jours : volumes, MTTA
/// (ouverture → prise en charge) et MTTR (ouverture → clôture), en secondes.
pub async fn metrics(pool: &PgPool, days: i64) -> Result<Value, Error> {
    let days = days.clamp(1, 365);
    let row = sqlx::query(
        "SELECT count(*) AS opened, \
         count(*) FILTER (WHERE status = 'closed') AS closed, \
         count(*) FILTER (WHERE status <> 'closed') AS active, \
         (avg(extract(epoch FROM triaged_at - opened_at)) FILTER (WHERE triaged_at IS NOT NULL))::float8 AS mtta, \
         (avg(extract(epoch FROM closed_at - opened_at)) FILTER (WHERE closed_at IS NOT NULL))::float8 AS mttr \
         FROM incident WHERE opened_at >= now() - make_interval(days => $1::int)",
    )
    .bind(days as i32)
    .fetch_one(pool)
    .await?;
    let by_sev = sqlx::query(
        "SELECT severity, count(*) AS n FROM incident \
         WHERE opened_at >= now() - make_interval(days => $1::int) GROUP BY severity",
    )
    .bind(days as i32)
    .fetch_all(pool)
    .await?;
    let mut severity = serde_json::Map::new();
    for r in &by_sev {
        severity.insert(r.try_get("severity")?, json!(r.try_get::<i64, _>("n")?));
    }
    let secs = |c: &str| row.try_get::<Option<f64>, _>(c);
    Ok(json!({
        "days": days,
        "opened": row.try_get::<i64, _>("opened")?,
        "closed": row.try_get::<i64, _>("closed")?,
        "active": row.try_get::<i64, _>("active")?,
        "mtta_seconds": secs("mtta")?,
        "mttr_seconds": secs("mttr")?,
        "by_severity": severity,
    }))
}

#[cfg(test)]
mod tests {
    //! Base éphémère (voir `db::tests`) : sautés sans `SIEM_TEST_DATABASE_URL`.
    use super::*;
    use crate::db::tests::{TestDb, alert};
    use crate::db::{get_alert, insert_alert};
    use siem_core::Level;

    fn rules() -> Vec<GroupingRule> {
        crate::incident::parse_rules(
            "rules:\n  - id: same-source-ip\n    min_level: high\n    include_min_level: medium\n    key: source_ip\n    window_minutes: 60\n",
        )
        .unwrap()
    }

    /// Alerte enregistrée : n (suffixe d'identifiant), niveau, IP source, décalage en minutes
    async fn stored(db: &TestDb, n: u32, level: Level, ip: &str, minutes: i64) -> AlertState {
        let mut a = alert(&format!("6f1c7c3e-0000-5000-8000-{n:012}"));
        a.siem.level = level;
        a.timestamp = Utc::now() + Duration::minutes(minutes);
        if let Some(s) = a.source.as_mut() {
            s.ip = Some(ip.parse().unwrap());
        }
        insert_alert(&db.pool, &a).await.unwrap();
        get_alert(&db.pool, Uuid::parse_str(&a.event.id).unwrap())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn alerts_from_one_source_are_grouped_in_one_incident() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let r = rules();
        // contexte : bruteforce en cours (medium) AVANT l'alerte qui ouvre l'incident
        let ctx = stored(&db, 106, Level::Medium, "172.19.0.2", -40).await;
        let lone = stored(&db, 107, Level::Medium, "10.9.9.9", -40).await;
        assert_eq!(auto_group(&db.pool, &r, &ctx).await.unwrap(), None);
        assert_eq!(auto_group(&db.pool, &r, &lone).await.unwrap(), None);
        let a1 = stored(&db, 101, Level::High, "172.19.0.2", -30).await;
        let a2 = stored(&db, 102, Level::Critical, "172.19.0.2", -5).await;
        let low = stored(&db, 103, Level::Low, "172.19.0.2", -4).await;
        let other = stored(&db, 104, Level::High, "10.0.0.9", -3).await;
        let late = stored(&db, 105, Level::High, "172.19.0.2", 120).await;
        let i1 = auto_group(&db.pool, &r, &a1).await.unwrap().unwrap();
        // même source dans la fenêtre : même incident, sévérité relevée
        assert_eq!(auto_group(&db.pool, &r, &a2).await.unwrap(), Some(i1));
        // idempotent : une alerte redistribuée ne change rien
        assert_eq!(auto_group(&db.pool, &r, &a2).await.unwrap(), Some(i1));
        // alerte faible : file de triage, pas d'incident
        assert_eq!(auto_group(&db.pool, &r, &low).await.unwrap(), None);
        // autre source, ou même source hors fenêtre : nouvel incident
        let i2 = auto_group(&db.pool, &r, &other).await.unwrap().unwrap();
        let i3 = auto_group(&db.pool, &r, &late).await.unwrap().unwrap();
        assert!(i2 != i1 && i3 != i1 && i3 != i2);
        let inc = get(&db.pool, i1).await.unwrap().unwrap();
        // a1, a2 et le contexte repris à la création (pas l'alerte low)
        assert_eq!(inc.alert_count, 3);
        assert_eq!(inc.severity, "critical");
        assert_eq!(inc.created_by, SERVICE);
        assert_eq!(
            inc.grouping_key.as_deref(),
            Some("same-source-ip:172.19.0.2")
        );
        let kinds: Vec<String> = timeline(&db.pool, i1)
            .await
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            kinds,
            [
                "created",
                "alert_attached",
                "alert_attached",
                "alert_attached"
            ]
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn lifecycle_versions_metrics_and_append_only_records() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let a = stored(&db, 201, Level::High, "172.19.0.2", 0).await;
        let inc = create(
            &db.pool,
            "alice",
            &NewIncident {
                title: "Bruteforce SSH",
                description: "",
                severity: Severity::High,
                alert_ids: &[a.alert_id],
                grouping_key: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            (inc.status.as_str(), inc.version, inc.alert_count),
            ("open", 1, 1)
        );
        // une alerte ne peut appartenir qu'à un incident
        let dup = create(
            &db.pool,
            "bob",
            &NewIncident {
                title: "Doublon",
                description: "",
                severity: Severity::Low,
                alert_ids: &[a.alert_id],
                grouping_key: None,
            },
        )
        .await;
        assert!(matches!(dup, Err(Error::Conflict(_))));
        // transition interdite, version périmée
        assert!(matches!(
            transition(&db.pool, inc.id, "alice", Status::Investigating, None, 1).await,
            Err(Error::Invalid(_))
        ));
        let t = transition(&db.pool, inc.id, "alice", Status::Triage, None, 1)
            .await
            .unwrap();
        assert!(t.triaged_at.is_some());
        assert!(matches!(
            transition(&db.pool, inc.id, "bob", Status::Investigating, None, 1).await,
            Err(Error::Conflict(_))
        ));
        // clore sans motif : refusé ; avec motif : accepté
        assert!(matches!(
            transition(&db.pool, inc.id, "alice", Status::Closed, None, 2).await,
            Err(Error::Invalid(_))
        ));
        comment(
            &db.pool,
            inc.id,
            "alice",
            "test autorisé par l'équipe réseau",
        )
        .await
        .unwrap();
        let task = add_task(&db.pool, inc.id, "alice", "Vérifier les comptes", None)
            .await
            .unwrap();
        task_done(&db.pool, inc.id, "bob", task).await.unwrap();
        assert!(matches!(
            task_done(&db.pool, inc.id, "bob", task).await,
            Err(Error::Conflict(_))
        ));
        add_evidence(
            &db.pool,
            inc.id,
            "alice",
            &NewEvidence {
                kind: "file",
                name: "notes.txt",
                description: "",
                location: None,
                content: Some(b"abc"),
                size: 3,
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            },
        )
        .await
        .unwrap();
        let c = transition(
            &db.pool,
            inc.id,
            "alice",
            Status::Closed,
            Some("faux positif"),
            2,
        )
        .await
        .unwrap();
        assert_eq!(c.resolution.as_deref(), Some("faux positif"));
        assert!(c.closed_at.is_some());
        // incident clos : plus de rattachement
        let b = stored(&db, 202, Level::High, "172.19.0.2", 0).await;
        assert!(matches!(
            attach(&db.pool, inc.id, "alice", b.alert_id).await,
            Err(Error::Invalid(_))
        ));
        // indicateurs
        let m = metrics(&db.pool, 30).await.unwrap();
        assert_eq!(
            (m["opened"].as_i64(), m["closed"].as_i64()),
            (Some(1), Some(1))
        );
        assert!(m["mttr_seconds"].as_f64().is_some() && m["mtta_seconds"].as_f64().is_some());
        // timeline et preuves en ajout seul, pour tout compte
        for sql in [
            "UPDATE incident_event SET actor = 'x'",
            "DELETE FROM incident_event",
            "UPDATE evidence SET sha256 = repeat('0', 64)",
            "DELETE FROM evidence",
        ] {
            let err = sqlx::query(sql)
                .execute(&db.pool)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("ajout seul"), "{sql} : {err}");
        }
        let (_, content, sha) = evidence_content(
            &db.pool,
            inc.id,
            evidence(&db.pool, inc.id).await.unwrap()[0]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            (content.as_slice(), sha.as_str()),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            )
        );
        // chaque étape est dans le journal d'audit, chaîne intacte
        let docs = crate::db::audit_docs(&db.pool).await.unwrap();
        let actions: Vec<&str> = docs.iter().map(|d| d["action"].as_str().unwrap()).collect();
        for need in [
            "incident.create",
            "incident.alert_attach",
            "incident.transition",
            "incident.comment",
            "incident.task_add",
            "incident.task_done",
            "incident.evidence_add",
        ] {
            assert!(actions.contains(&need), "{need} absent");
        }
        assert!(siem_audit::verify(&docs).first_break.is_none());
        db.drop().await;
    }
}
