//! Accès à PostgreSQL : état des alertes et journal d'audit chaîné (ADR-0004,
//! ADR-0008 étape 2). Toute modification d'état et son enregistrement d'audit
//! sont écrits dans la MÊME transaction : pas de changement sans trace.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use siem_core::Alert;
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::workflow::{Status, Verdict, check_transition};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Clé du verrou consultatif qui sérialise les ajouts au journal d'audit
const AUDIT_LOCK: i64 = 0x51E4_A0D1;

pub async fn connect_with(opts: sqlx::postgres::PgConnectOptions) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(opts)
        .await
        .context("connexion à PostgreSQL")
}

#[cfg(test)]
pub async fn connect(url: &str) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect(url)
        .await
        .context("connexion à PostgreSQL")
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AlertState {
    pub alert_id: Uuid,
    pub os_index: String,
    pub alert_ts: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub level: String,
    pub risk_score: Option<f32>,
    pub host_name: Option<String>,
    pub source_ip: Option<String>,
    pub message: String,
    pub status: String,
    pub verdict: Option<String>,
    pub assignee: Option<String>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
}

/// Colonnes de alert_state, dans l'ordre de AlertState. Macro (et non `const`)
/// pour composer des requêtes CONSTANTES avec `concat!` : aucune requête SQL
/// n'est construite à l'exécution.
macro_rules! columns {
    () => {
        "alert_id, os_index, alert_ts, rule_id, rule_name, level, risk_score, host_name, \
         source_ip, message, status, verdict, assignee, version, updated_at"
    };
}

pub(crate) fn row_to_state(r: &sqlx::postgres::PgRow) -> Result<AlertState> {
    Ok(AlertState {
        alert_id: r.try_get("alert_id")?,
        os_index: r.try_get("os_index")?,
        alert_ts: r.try_get("alert_ts")?,
        rule_id: r.try_get("rule_id")?,
        rule_name: r.try_get("rule_name")?,
        level: r.try_get("level")?,
        risk_score: r.try_get("risk_score")?,
        host_name: r.try_get("host_name")?,
        source_ip: r.try_get("source_ip")?,
        message: r.try_get("message")?,
        status: r.try_get("status")?,
        verdict: r.try_get("verdict")?,
        assignee: r.try_get("assignee")?,
        version: r.try_get("version")?,
        updated_at: r.try_get("updated_at")?,
    })
}

#[derive(Debug)]
pub enum Error {
    NotFound,
    /// Quelqu'un a modifié l'alerte entre-temps (version différente)
    Conflict(String),
    /// Demande refusée par les règles du cycle de vie
    Invalid(String),
    Db(anyhow::Error),
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        Error::Db(e.into())
    }
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Error::Db(e)
    }
}

/// Enregistre une nouvelle alerte (statut « new »). Idempotent : une alerte
/// redistribuée par NATS ne change rien. Vrai si elle a été ajoutée.
pub async fn insert_alert(pool: &PgPool, a: &Alert) -> Result<bool> {
    let id = Uuid::parse_str(&a.event.id).context("identifiant d'alerte")?;
    let source_ip = a
        .ips()
        .into_iter()
        .find(|(field, _)| field.starts_with("source"))
        .map(|(_, ip)| ip.to_string());
    let r = sqlx::query(
        "INSERT INTO alert_state (alert_id, os_index, alert_ts, rule_id, rule_name, level, \
         risk_score, host_name, source_ip, message) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (alert_id) DO NOTHING",
    )
    .bind(id)
    .bind(a.index_name())
    .bind(a.timestamp)
    .bind(&a.rule.id)
    .bind(&a.rule.name)
    .bind(a.siem.level.as_str())
    .bind(a.event.risk_score as f32)
    .bind(a.host.as_ref().and_then(|h| h.name.clone()))
    .bind(source_ip)
    .bind(&a.message)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn list_alerts(
    pool: &PgPool,
    status: Option<Status>,
    limit: i64,
) -> Result<Vec<AlertState>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE ($1::text IS NULL OR status = $1) ORDER BY alert_ts DESC LIMIT $2"
    ))
    .bind(status.map(Status::as_str))
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_state).collect()
}

pub async fn get_alert(pool: &PgPool, id: Uuid) -> Result<Option<AlertState>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE alert_id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(row_to_state).transpose()
}

/// Ajoute un enregistrement à la chaîne d'audit, dans la transaction fournie
pub async fn audit_append(
    tx: &mut Transaction<'_, Postgres>,
    entry: Entry,
) -> Result<siem_audit::Record> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_LOCK)
        .execute(&mut **tx)
        .await?;
    let last = sqlx::query("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut **tx)
        .await?;
    let (seq, prev) = match last {
        Some(r) => (r.try_get::<i64, _>("seq")?, r.try_get::<String, _>("hash")?),
        None => (0, siem_audit::GENESIS.to_owned()),
    };
    let record = siem_audit::chain(entry, seq as u64 + 1, &prev, Utc::now())?;
    let doc = serde_json::to_string(&record)?;
    sqlx::query(
        "INSERT INTO audit_log (seq, at, actor, action, object_type, object_id, hash, doc) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(record.seq as i64)
    .bind(&record.at)
    .bind(&record.actor)
    .bind(&record.action)
    .bind(&record.object_type)
    .bind(&record.object_id)
    .bind(&record.hash)
    .bind(doc)
    .execute(&mut **tx)
    .await?;
    Ok(record)
}

/// Écrit un fait isolé (connexion, refus) dans le journal
pub async fn audit(pool: &PgPool, entry: Entry) -> Result<()> {
    let mut tx = pool.begin().await?;
    audit_append(&mut tx, entry).await?;
    tx.commit().await?;
    Ok(())
}

/// Toute la chaîne, dans l'ordre, telle qu'elle a été hachée
pub async fn audit_docs(pool: &PgPool) -> Result<Vec<Value>> {
    let rows = sqlx::query("SELECT doc FROM audit_log ORDER BY seq")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| Ok(serde_json::from_str(&r.try_get::<String, _>("doc")?)?))
        .collect()
}

async fn lock_alert(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    expected_version: i32,
) -> Result<AlertState, Error> {
    let row = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE alert_id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    let current = row
        .as_ref()
        .map(row_to_state)
        .transpose()?
        .ok_or(Error::NotFound)?;
    if current.version != expected_version {
        return Err(Error::Conflict(format!(
            "l'alerte a été modifiée entre-temps (version {} au lieu de {expected_version}) : recharger",
            current.version
        )));
    }
    Ok(current)
}

/// Change le statut d'une alerte (contrôle de version, règles du cycle de vie,
/// audit dans la même transaction).
pub async fn transition(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    to: Status,
    verdict: Option<Verdict>,
    expected_version: i32,
) -> Result<AlertState, Error> {
    let mut tx = pool.begin().await?;
    let current = lock_alert(&mut tx, id, expected_version).await?;
    let from = Status::parse(&current.status)
        .ok_or_else(|| Error::Invalid("statut inconnu en base".into()))?;
    check_transition(from, to, verdict).map_err(Error::Invalid)?;
    let row = sqlx::query(concat!(
        "UPDATE alert_state SET status = $2, verdict = $3, version = version + 1, \
         updated_at = now() WHERE alert_id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(to.as_str())
    .bind(verdict.map(Verdict::as_str))
    .fetch_one(&mut *tx)
    .await?;
    let updated = row_to_state(&row)?;
    audit_append(
        &mut tx,
        Entry::new(actor, ActorType::Human, "alert.transition", Outcome::Success, ("alert", &id.to_string()))
            .details(json!({"from": from.as_str(), "to": to.as_str(), "verdict": verdict.map(Verdict::as_str), "version": updated.version})),
    )
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Assigne l'alerte (ou retire l'assignation avec `None`)
pub async fn assign(
    pool: &PgPool,
    id: Uuid,
    actor: &str,
    assignee: Option<&str>,
    expected_version: i32,
) -> Result<AlertState, Error> {
    let mut tx = pool.begin().await?;
    let current = lock_alert(&mut tx, id, expected_version).await?;
    let row = sqlx::query(concat!(
        "UPDATE alert_state SET assignee = $2, version = version + 1, updated_at = now() \
         WHERE alert_id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(assignee)
    .fetch_one(&mut *tx)
    .await?;
    let updated = row_to_state(&row)?;
    audit_append(
        &mut tx,
        Entry::new(
            actor,
            ActorType::Human,
            "alert.assign",
            Outcome::Success,
            ("alert", &id.to_string()),
        )
        .details(json!({"from": current.assignee, "to": assignee, "version": updated.version})),
    )
    .await?;
    tx.commit().await?;
    Ok(updated)
}

// --- Recopie du statut dans OpenSearch (lot 6b) ---------------------------------

/// Note qu'OpenSearch porte au moins la version `version` de l'alerte
pub async fn mark_synced(pool: &PgPool, id: Uuid, version: i32) -> Result<()> {
    sqlx::query(
        "UPDATE alert_state SET os_synced_version = $2 \
         WHERE alert_id = $1 AND os_synced_version < $2",
    )
    .bind(id)
    .bind(version)
    .execute(pool)
    .await?;
    Ok(())
}

/// Alertes dont la dernière version n'a pas été recopiée (les plus anciennes d'abord)
pub async fn unsynced(pool: &PgPool, limit: i64) -> Result<Vec<AlertState>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        columns!(),
        " FROM alert_state WHERE os_synced_version < version ORDER BY updated_at LIMIT $1"
    ))
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    rows.iter().map(row_to_state).collect()
}

/// Nombre d'alertes en retard de recopie
pub async fn unsynced_count(pool: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM alert_state WHERE os_synced_version < version")
            .fetch_one(pool)
            .await?,
    )
}

#[cfg(test)]
pub mod tests {
    //! Tests d'intégration sur une base PostgreSQL ÉPHÉMÈRE (créée puis supprimée
    //! pour chaque test). Ils exigent `SIEM_TEST_DATABASE_URL` (compte capable de
    //! créer des bases) : sans elle, ils sont sautés avec un message. La CI fournit
    //! un PostgreSQL de service (job « api-db »).
    use super::*;

    pub struct TestDb {
        pub pool: PgPool,
        admin: String,
        name: String,
    }

    impl TestDb {
        pub async fn new() -> Option<Self> {
            let Ok(admin) = std::env::var("SIEM_TEST_DATABASE_URL") else {
                eprintln!("SIEM_TEST_DATABASE_URL absente : test PostgreSQL sauté");
                return None;
            };
            let name = format!("siem_test_{}", Uuid::new_v4().simple());
            let root = connect(&admin).await.expect("PostgreSQL de test");
            // nom généré ici (UUID), jamais fourni par un client
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
                .execute(&root)
                .await
                .unwrap();
            root.close().await;
            let url = match admin.rsplit_once('/') {
                Some((base, _)) => format!("{base}/{name}"),
                None => panic!("URL sans nom de base : {admin}"),
            };
            let pool = connect(&url).await.unwrap();
            MIGRATOR.run(&pool).await.unwrap();
            Some(TestDb { pool, admin, name })
        }

        pub async fn drop(self) {
            self.pool.close().await;
            let root = connect(&self.admin).await.unwrap();
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE {} WITH (FORCE)",
                self.name
            )))
            .execute(&root)
            .await;
        }
    }

    /// Alerte réelle produite par le moteur du lab (données synthétiques)
    pub fn alert(id: &str) -> Alert {
        let mut a: Alert =
            serde_json::from_str(include_str!("../tests/fixtures/alert.json")).expect("fixture");
        a.event.id = id.into();
        a
    }

    #[tokio::test]
    async fn insert_is_idempotent_and_listed() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000001");
        assert!(insert_alert(&db.pool, &a).await.unwrap());
        assert!(
            !insert_alert(&db.pool, &a).await.unwrap(),
            "redistribution : rien de nouveau"
        );
        let l = list_alerts(&db.pool, Some(Status::New), 50).await.unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].status, "new");
        assert_eq!(l[0].version, 1);
        assert!(
            list_alerts(&db.pool, Some(Status::Closed), 50)
                .await
                .unwrap()
                .is_empty()
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn transitions_are_checked_versioned_and_audited() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000002");
        insert_alert(&db.pool, &a).await.unwrap();
        let id = Uuid::parse_str(&a.event.id).unwrap();
        let s = transition(&db.pool, id, "alice", Status::Acknowledged, None, 1)
            .await
            .unwrap();
        assert_eq!((s.status.as_str(), s.version), ("acknowledged", 2));
        // ancienne version : conflit
        assert!(matches!(
            transition(&db.pool, id, "bob", Status::InProgress, None, 1).await,
            Err(Error::Conflict(_))
        ));
        // clore sans verdict : refusé par les règles
        assert!(matches!(
            transition(&db.pool, id, "alice", Status::Closed, None, 2).await,
            Err(Error::Invalid(_))
        ));
        let s = transition(
            &db.pool,
            id,
            "alice",
            Status::Closed,
            Some(Verdict::FalsePositive),
            2,
        )
        .await
        .unwrap();
        assert_eq!(s.verdict.as_deref(), Some("false_positive"));
        let s = assign(&db.pool, id, "alice", Some("bob"), 3).await.unwrap();
        assert_eq!(s.assignee.as_deref(), Some("bob"));
        // alerte inconnue
        assert!(matches!(
            transition(
                &db.pool,
                Uuid::new_v4(),
                "alice",
                Status::Acknowledged,
                None,
                1
            )
            .await,
            Err(Error::NotFound)
        ));
        // trois changements réussis -> trois enregistrements, chaîne intacte
        let docs = audit_docs(&db.pool).await.unwrap();
        assert_eq!(docs.len(), 3);
        let report = siem_audit::verify(&docs);
        assert_eq!(report.first_break, None);
        assert_eq!(docs[2]["action"], "alert.assign");
        assert_eq!(docs[1]["details"]["verdict"], "false_positive");
        db.drop().await;
    }

    #[tokio::test]
    async fn concurrent_transitions_only_one_wins() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000003");
        insert_alert(&db.pool, &a).await.unwrap();
        let id = Uuid::parse_str(&a.event.id).unwrap();
        let (p1, p2) = (db.pool.clone(), db.pool.clone());
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move {
                transition(&p1, id, "alice", Status::Acknowledged, None, 1).await
            }),
            tokio::spawn(
                async move { transition(&p2, id, "bob", Status::InProgress, None, 1).await }
            ),
        );
        let results = [r1.unwrap(), r2.unwrap()];
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let conflicts = results
            .iter()
            .filter(|r| matches!(r, Err(Error::Conflict(_))))
            .count();
        assert_eq!((ok, conflicts), (1, 1), "{results:?}");
        assert_eq!(get_alert(&db.pool, id).await.unwrap().unwrap().version, 2);
        assert_eq!(audit_docs(&db.pool).await.unwrap().len(), 1);
        db.drop().await;
    }

    #[tokio::test]
    async fn audit_log_refuses_update_delete_truncate() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        audit(
            &db.pool,
            Entry::new(
                "alice",
                ActorType::Human,
                "login.success",
                Outcome::Success,
                ("session", "alice"),
            ),
        )
        .await
        .unwrap();
        for sql in [
            "UPDATE audit_log SET actor = 'mallory'",
            "DELETE FROM audit_log",
            "TRUNCATE audit_log",
        ] {
            let err = sqlx::query(sql)
                .execute(&db.pool)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("ajout seul"), "{sql} : {err}");
        }
        assert_eq!(audit_docs(&db.pool).await.unwrap()[0]["actor"], "alice");
        db.drop().await;
    }

    #[tokio::test]
    async fn untriaged_alerts_need_no_copy_and_triaged_ones_wait_for_it() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let a = alert("6f1c7c3e-0000-5000-8000-000000000009");
        insert_alert(&db.pool, &a).await.unwrap();
        let id = Uuid::parse_str(&a.event.id).unwrap();
        // reçue, jamais triée : rien à recopier
        assert_eq!(unsynced_count(&db.pool).await.unwrap(), 0);
        transition(&db.pool, id, "alice", Status::Acknowledged, None, 1)
            .await
            .unwrap();
        let s = assign(&db.pool, id, "alice", Some("alice"), 2)
            .await
            .unwrap();
        assert_eq!(unsynced_count(&db.pool).await.unwrap(), 1);
        assert_eq!(unsynced(&db.pool, 10).await.unwrap()[0].version, 3);
        // une recopie ancienne (version 2) arrivée en retard ne suffit pas
        mark_synced(&db.pool, id, 2).await.unwrap();
        assert_eq!(unsynced_count(&db.pool).await.unwrap(), 1);
        mark_synced(&db.pool, id, s.version).await.unwrap();
        assert_eq!(unsynced_count(&db.pool).await.unwrap(), 0);
        // et ne revient pas en arrière
        mark_synced(&db.pool, id, 2).await.unwrap();
        assert_eq!(unsynced_count(&db.pool).await.unwrap(), 0);
        db.drop().await;
    }
}
