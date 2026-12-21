//! Rapport SOC périodique (lot 13b) : `GET /api/reports/soc`.
//!
//! Personnalisable par la PÉRIODE (`days`, 1 à 90) et les SECTIONS
//! (`alerts`, `incidents`, `soar`, `ai`, `assets`) ; rendu JSON ou Markdown
//! (`format=markdown`, prêt à joindre à un compte rendu). Agrégats lus dans
//! PostgreSQL seulement (état des alertes, incidents, journal d'audit,
//! `ai_analysis`) : aucun log brut. Le texte venu des règles ou des analystes est
//! neutralisé en Markdown. Chaque génération est inscrite au journal d'audit.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_audit::{ActorType, Entry, Outcome};
use siem_auth::users::Role;
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;

use crate::assets::Inventory;
use crate::incident::md;
use crate::web::{AppState, audit, db_error, error, require};

pub const SECTIONS: [&str; 5] = ["alerts", "incidents", "soar", "ai", "assets"];

#[derive(Deserialize)]
pub struct Params {
    days: Option<i64>,
    sections: Option<String>,
    format: Option<String>,
}

/// Sections demandées, dans l'ordre canonique ; erreur si une est inconnue
pub fn parse_sections(raw: Option<&str>) -> Result<Vec<&'static str>, String> {
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(SECTIONS.to_vec());
    };
    let asked: Vec<&str> = raw.split(',').map(str::trim).collect();
    if let Some(bad) = asked.iter().find(|s| !SECTIONS.contains(s)) {
        return Err(format!(
            "section inconnue : {bad} (au choix : {})",
            SECTIONS.join(", ")
        ));
    }
    Ok(SECTIONS
        .iter()
        .copied()
        .filter(|s| asked.contains(s))
        .collect())
}

fn pairs(rows: &[sqlx::postgres::PgRow], key: &str) -> Result<Value, sqlx::Error> {
    let mut m = serde_json::Map::new();
    for r in rows {
        m.insert(
            r.try_get::<Option<String>, _>(key)?
                .unwrap_or_else(|| "aucun".into()),
            json!(r.try_get::<i64, _>("n")?),
        );
    }
    Ok(Value::Object(m))
}

async fn alerts(pool: &PgPool, days: i32) -> Result<Value, sqlx::Error> {
    let by = |col: &'static str| match col {
        "level" => {
            "SELECT level AS k, count(*) AS n FROM alert_state \
                    WHERE alert_ts >= now() - make_interval(days => $1) GROUP BY 1 ORDER BY 2 DESC"
        }
        "status" => {
            "SELECT status AS k, count(*) AS n FROM alert_state \
                     WHERE alert_ts >= now() - make_interval(days => $1) GROUP BY 1 ORDER BY 2 DESC"
        }
        _ => {
            "SELECT verdict AS k, count(*) AS n FROM alert_state \
              WHERE alert_ts >= now() - make_interval(days => $1) AND status = 'closed' GROUP BY 1 ORDER BY 2 DESC"
        }
    };
    let mut out = serde_json::Map::new();
    for col in ["level", "status", "verdict"] {
        let rows = sqlx::query(by(col)).bind(days).fetch_all(pool).await?;
        out.insert(format!("by_{col}"), pairs(&rows, "k")?);
    }
    let top = sqlx::query(
        "SELECT rule_name, count(*) AS n, \
         count(*) FILTER (WHERE verdict = 'true_positive') AS tp, \
         count(*) FILTER (WHERE verdict IN ('false_positive', 'benign')) AS fp \
         FROM alert_state WHERE alert_ts >= now() - make_interval(days => $1) \
         GROUP BY rule_name ORDER BY n DESC, rule_name LIMIT 10",
    )
    .bind(days)
    .fetch_all(pool)
    .await?;
    let mut rules = Vec::new();
    for r in &top {
        rules.push(json!({
            "rule": r.try_get::<String, _>("rule_name")?,
            "alerts": r.try_get::<i64, _>("n")?,
            "true_positive": r.try_get::<i64, _>("tp")?,
            "false_positive_or_benign": r.try_get::<i64, _>("fp")?,
        }));
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_state WHERE alert_ts >= now() - make_interval(days => $1)",
    )
    .bind(days)
    .fetch_one(pool)
    .await?;
    out.insert("total".into(), json!(total));
    out.insert("top_rules".into(), json!(rules));
    Ok(Value::Object(out))
}

async fn soar(pool: &PgPool, days: i32) -> Result<Value, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT action AS k, count(*) AS n FROM audit_log \
         WHERE action LIKE 'soar.%' AND at::timestamptz >= now() - make_interval(days => $1) \
         GROUP BY 1 ORDER BY 2 DESC",
    )
    .bind(days)
    .fetch_all(pool)
    .await?;
    Ok(json!({"decisions_by_action": pairs(&rows, "k")?}))
}

async fn ai(pool: &PgPool, days: i32) -> Result<Value, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT kind, status, count(*) AS n, avg(latency_ms)::float8 AS latency, \
         coalesce(sum(prompt_tokens + completion_tokens), 0)::int8 AS tokens \
         FROM ai_analysis WHERE at >= now() - make_interval(days => $1) \
         GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .bind(days)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(json!({
            "kind": r.try_get::<String, _>("kind")?,
            "status": r.try_get::<String, _>("status")?,
            "count": r.try_get::<i64, _>("n")?,
            "avg_latency_ms": r.try_get::<Option<f64>, _>("latency")?.map(f64::round),
            "tokens": r.try_get::<i64, _>("tokens")?,
        }));
    }
    Ok(json!({"analyses": out}))
}

async fn assets(pool: &PgPool, inv: &Inventory) -> Result<Value, sqlx::Error> {
    let open = crate::priority::ranked(pool, inv, 500).await?;
    let mut by_crit: BTreeMap<&str, i64> = BTreeMap::new();
    let mut per_asset: BTreeMap<String, i64> = BTreeMap::new();
    for (s, ..) in &open {
        match s.host_name.as_deref().and_then(|h| inv.lookup(h)) {
            Some(a) => {
                *by_crit.entry(a.criticality.label()).or_default() += 1;
                *per_asset.entry(a.name.clone()).or_default() += 1;
            }
            None => *by_crit.entry("non inventorié").or_default() += 1,
        }
    }
    Ok(json!({
        "inventoried_assets": inv.assets.len(),
        "open_alerts_by_criticality": by_crit,
        "open_alerts_by_asset": per_asset,
        "open_alerts_considered": open.len(),
    }))
}

/// Données du rapport (sections demandées seulement)
pub async fn collect(
    pool: &PgPool,
    inv: &Inventory,
    days: i32,
    sections: &[&str],
) -> Result<Value, crate::db::Error> {
    let mut out = serde_json::Map::new();
    for s in sections {
        let v = match *s {
            "alerts" => alerts(pool, days)
                .await
                .map_err(|e| crate::db::Error::Db(e.into()))?,
            "incidents" => crate::incident_db::metrics(pool, days as i64).await?,
            "soar" => soar(pool, days)
                .await
                .map_err(|e| crate::db::Error::Db(e.into()))?,
            "ai" => ai(pool, days)
                .await
                .map_err(|e| crate::db::Error::Db(e.into()))?,
            _ => assets(pool, inv)
                .await
                .map_err(|e| crate::db::Error::Db(e.into()))?,
        };
        out.insert((*s).into(), v);
    }
    Ok(Value::Object(out))
}

fn table(out: &mut String, head: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        out.push_str("_Aucune donnée sur la période._\n\n");
        return;
    }
    out.push_str(&format!(
        "| {} |\n|{}|\n",
        head.join(" | "),
        "---|".repeat(head.len())
    ));
    for r in rows {
        out.push_str(&format!("| {} |\n", r.join(" | ")));
    }
    out.push('\n');
}

fn kv_rows(v: &Value) -> Vec<Vec<String>> {
    v.as_object()
        .map(|m| m.iter().map(|(k, n)| vec![md(k), n.to_string()]).collect())
        .unwrap_or_default()
}

fn duration(secs: &Value) -> String {
    secs.as_f64().map_or("—".into(), |s| {
        if s >= 3600.0 {
            format!("{:.1} h", s / 3600.0)
        } else {
            format!("{:.0} min", s / 60.0)
        }
    })
}

/// Rendu Markdown (fonction pure, testée)
pub fn markdown(data: &Value, days: i32, by: &str, at: DateTime<Utc>) -> String {
    let mut o = format!(
        "# Rapport SOC — {days} derniers jours\n\nGénéré le {} par {} · source : PostgreSQL de siem-api (aucun log brut).\n\n",
        at.format("%Y-%m-%d %H:%M UTC"),
        md(by)
    );
    if let Some(a) = data.get("alerts") {
        o.push_str(&format!("## Alertes ({} sur la période)\n\n", a["total"]));
        o.push_str("### Par niveau\n\n");
        table(&mut o, &["Niveau", "Alertes"], kv_rows(&a["by_level"]));
        o.push_str("### Par statut\n\n");
        table(&mut o, &["Statut", "Alertes"], kv_rows(&a["by_status"]));
        o.push_str("### Verdicts des alertes closes\n\n");
        table(&mut o, &["Verdict", "Alertes"], kv_rows(&a["by_verdict"]));
        o.push_str("### Règles les plus actives\n\n");
        let rows = a["top_rules"]
            .as_array()
            .map(|v| {
                v.iter()
                    .map(|r| {
                        vec![
                            md(r["rule"].as_str().unwrap_or("")),
                            r["alerts"].to_string(),
                            r["true_positive"].to_string(),
                            r["false_positive_or_benign"].to_string(),
                        ]
                    })
                    .collect()
            })
            .unwrap_or_default();
        table(
            &mut o,
            &[
                "Règle",
                "Alertes",
                "Vrais positifs",
                "Faux positifs ou légitimes",
            ],
            rows,
        );
    }
    if let Some(i) = data.get("incidents") {
        o.push_str("## Incidents\n\n");
        table(
            &mut o,
            &["Ouverts", "Clos", "Actifs", "MTTA", "MTTR"],
            vec![vec![
                i["opened"].to_string(),
                i["closed"].to_string(),
                i["active"].to_string(),
                duration(&i["mtta_seconds"]),
                duration(&i["mttr_seconds"]),
            ]],
        );
    }
    if let Some(s) = data.get("soar") {
        o.push_str("## Réponse (SOAR) : décisions journalisées\n\n");
        table(
            &mut o,
            &["Décision", "Nombre"],
            kv_rows(&s["decisions_by_action"]),
        );
    }
    if let Some(a) = data.get("ai") {
        o.push_str("## Assistant IA\n\n");
        let rows = a["analyses"]
            .as_array()
            .map(|v| {
                v.iter()
                    .map(|r| {
                        vec![
                            md(r["kind"].as_str().unwrap_or("")),
                            md(r["status"].as_str().unwrap_or("")),
                            r["count"].to_string(),
                            r["avg_latency_ms"]
                                .as_f64()
                                .map_or("—".into(), |ms| format!("{:.1} s", ms / 1000.0)),
                            r["tokens"].to_string(),
                        ]
                    })
                    .collect()
            })
            .unwrap_or_default();
        table(
            &mut o,
            &["Type", "Statut", "Demandes", "Latence moyenne", "Jetons"],
            rows,
        );
    }
    if let Some(a) = data.get("assets") {
        o.push_str(&format!(
            "## Actifs ({} inventoriés) : alertes ouvertes\n\n",
            a["inventoried_assets"]
        ));
        table(
            &mut o,
            &["Criticité", "Alertes ouvertes"],
            kv_rows(&a["open_alerts_by_criticality"]),
        );
        table(
            &mut o,
            &["Actif", "Alertes ouvertes"],
            kv_rows(&a["open_alerts_by_asset"]),
        );
    }
    o
}

pub async fn soc(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
) -> Response {
    let user = match require(&st, &headers, Role::Viewer, "GET /api/reports/soc").await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let days = p.days.unwrap_or(7);
    if !(1..=90).contains(&days) {
        return error(StatusCode::BAD_REQUEST, "période de 1 à 90 jours");
    }
    let sections = match parse_sections(p.sections.as_deref()) {
        Ok(s) => s,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e),
    };
    let markdown_out = match p.format.as_deref().unwrap_or("json") {
        "json" => false,
        "markdown" => true,
        _ => return error(StatusCode::BAD_REQUEST, "format : json ou markdown"),
    };
    let data = match collect(&st.db, &st.assets, days as i32, &sections).await {
        Ok(d) => d,
        Err(e) => return db_error(e),
    };
    audit(
        &st,
        Entry::new(&user.name, ActorType::Human, "report.generate", Outcome::Success, ("report", "soc"))
            .details(json!({"days": days, "sections": sections, "format": if markdown_out { "markdown" } else { "json" }})),
    )
    .await;
    let now = Utc::now();
    if markdown_out {
        let name = format!("rapport-soc-{}.md", now.format("%Y%m%d"));
        return (
            [
                (
                    header::CONTENT_TYPE,
                    "text/markdown; charset=utf-8".to_owned(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{name}\""),
                ),
            ],
            markdown(&data, days as i32, &user.name, now),
        )
            .into_response();
    }
    Json(json!({"days": days, "sections": sections, "generated_at": now, "generated_by": user.name, "report": data}))
        .into_response()
}

/// `GET /api/alerts/counts` : totaux exacts pour les indicateurs de l'interface
/// (la liste des alertes, elle, est paginée).
pub async fn counts(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/alerts/counts").await {
        return r;
    }
    let q = async {
        let by_status =
            sqlx::query("SELECT status AS k, count(*) AS n FROM alert_state GROUP BY 1")
                .fetch_all(&st.db)
                .await?;
        let open_by_level = sqlx::query(
            "SELECT level AS k, count(*) AS n FROM alert_state WHERE status <> 'closed' GROUP BY 1",
        )
        .fetch_all(&st.db)
        .await?;
        Ok::<_, sqlx::Error>(json!({
            "by_status": pairs(&by_status, "k")?,
            "open_by_level": pairs(&open_by_level, "k")?,
        }))
    };
    match q.await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(crate::db::Error::Db(e.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_are_checked_and_ordered() {
        assert_eq!(parse_sections(None).unwrap(), SECTIONS.to_vec());
        assert_eq!(
            parse_sections(Some("ai, alerts")).unwrap(),
            vec!["alerts", "ai"]
        );
        assert!(
            parse_sections(Some("alerts,audit"))
                .unwrap_err()
                .contains("audit")
        );
    }

    #[test]
    fn markdown_neutralises_rule_names_and_handles_empty_sections() {
        let data = json!({
            "alerts": {"total": 2, "by_level": {"high": 2}, "by_status": {}, "by_verdict": {},
                       "top_rules": [{"rule": "x | [lien](http://evil) <b>", "alerts": 2, "true_positive": 1, "false_positive_or_benign": 0}]},
            "incidents": {"opened": 1, "closed": 1, "active": 0, "mtta_seconds": 600.0, "mttr_seconds": 7200.0},
        });
        let at = DateTime::parse_from_rfc3339("2026-12-21T10:00:00Z")
            .unwrap()
            .into();
        let m = markdown(&data, 7, "alice", at);
        assert!(m.starts_with("# Rapport SOC — 7 derniers jours"));
        assert!(
            m.contains("x \\| \\[lien\\]\\(http://evil\\) \\<b\\>"),
            "{m}"
        );
        assert!(m.contains("_Aucune donnée sur la période._"));
        assert!(m.contains("| 1 | 1 | 0 | 10 min | 2.0 h |"), "{m}");
        assert!(!m.contains("## Assistant IA"), "section non demandée");
    }

    /// Base : rapport complet sur des alertes et une analyse insérées
    #[tokio::test]
    async fn report_aggregates_the_period() {
        let Some(db) = crate::db::tests::TestDb::new().await else {
            return;
        };
        let pool = &db.pool;
        for (rule, host, status, verdict, age_days) in [
            ("r1", "dc01", "closed", Some("true_positive"), 1),
            ("r1", "dc01", "new", None, 1),
            ("r2", "inconnu", "new", None, 2),
            ("r2", "dc01", "new", None, 40), // hors période
        ] {
            sqlx::query(
                "INSERT INTO alert_state (alert_id, os_index, alert_ts, rule_id, rule_name, level, risk_score, \
                 host_name, message, status, verdict) VALUES ($1, 'x', now() - make_interval(days => $2), $3, $3, 'high', 50, $4, 'm', $5, $6)",
            )
            .bind(uuid::Uuid::new_v4())
            .bind(age_days)
            .bind(rule)
            .bind(host)
            .bind(status)
            .bind(verdict)
            .execute(pool)
            .await
            .unwrap();
        }
        let inv = Inventory::parse(
            "version: 1\nassets:\n  - {name: DC01, criticality: critical, hosts: [dc01]}",
        )
        .unwrap();
        let r = collect(pool, &inv, 7, &SECTIONS).await.unwrap();
        assert_eq!(r["alerts"]["total"], 3);
        assert_eq!(r["alerts"]["by_verdict"]["true_positive"], 1);
        assert_eq!(r["alerts"]["top_rules"][0]["rule"], "r1");
        assert_eq!(r["assets"]["open_alerts_by_criticality"]["critique"], 2);
        assert_eq!(
            r["assets"]["open_alerts_by_criticality"]["non inventorié"],
            1
        );
        assert!(r["ai"]["analyses"].as_array().unwrap().is_empty());
        assert!(markdown(&r, 7, "t", Utc::now()).contains("## Actifs (1 inventoriés)"));
        db.drop().await;
    }
}
