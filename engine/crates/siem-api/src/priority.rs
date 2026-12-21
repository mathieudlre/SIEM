//! Priorisation assistée par les verdicts des analystes (lot 12b, ADR-0009).
//!
//! Méthode volontairement simple, déterministe et explicable :
//! - pour chaque règle, la PRÉCISION HISTORIQUE est estimée à partir des alertes
//!   closes avec un verdict dans les 90 derniers jours : vrais positifs (VP)
//!   contre faux positifs et activités légitimes (FP), lissée par un a priori
//!   uniforme (Laplace) : p = (VP + 1) / (VP + FP + 2). Sans historique, p = 0,5 ;
//! - priorité = score de risque de l'alerte (à défaut, poids de son niveau)
//!   × (0,5 + p) : une règle toujours confirmée monte jusqu'à × 1,5, une règle
//!   toujours écartée descend vers × 0,5 ; elle n'est JAMAIS masquée.
//!
//! - lot 13b : × criticité de l'actif visé (inventaire `config/assets/assets.yml`,
//!   de × 0,8 à × 1,5 ; × 1,0 pour un hôte non inventorié, signalé comme tel).
//!
//! La priorité ne change ni le statut ni le niveau d'une alerte : elle ne sert
//! qu'à ORDONNER la file de travail, avec son explication affichée.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_auth::users::Role;
use sqlx::{PgPool, Row};

use crate::assets::{Asset, Inventory};
use crate::db::{self, AlertState, row_to_state};
use crate::web::{AppState, db_error, require};

/// Fenêtre des verdicts pris en compte
pub const HISTORY_DAYS: i32 = 90;

fn level_weight(level: &str) -> f32 {
    match level {
        "critical" => 90.0,
        "high" => 70.0,
        "medium" => 45.0,
        "low" => 25.0,
        _ => 10.0,
    }
}

/// Précision lissée d'une règle (a priori uniforme)
pub fn precision(tp: i64, fp: i64) -> f32 {
    (tp as f32 + 1.0) / ((tp + fp) as f32 + 2.0)
}

/// Priorité et explication lisible
pub fn priority(risk: Option<f32>, level: &str, tp: i64, fp: i64) -> (f32, String) {
    let base = risk.unwrap_or_else(|| level_weight(level));
    let p = precision(tp, fp);
    let score = (base * (0.5 + p) * 10.0).round() / 10.0;
    let why = if tp + fp == 0 {
        format!("risque {base:.0} × 1,0 : aucun verdict sur cette règle en {HISTORY_DAYS} jours")
    } else {
        format!(
            "risque {base:.0} × {:.2} : précision historique de la règle {:.0} % ({tp} vrai(s) positif(s), {fp} faux positif(s) ou légitime(s) sur {HISTORY_DAYS} jours)",
            0.5 + p,
            100.0 * p
        )
    };
    (score, why)
}

/// Pondération par la criticité de l'actif visé (lot 13b)
pub fn with_asset(
    score: f32,
    why: String,
    host: Option<&str>,
    asset: Option<&Asset>,
) -> (f32, String) {
    match (host, asset) {
        (_, Some(a)) => {
            let f = a.criticality.factor();
            let shown = format!("{f}").replace('.', ",");
            (
                (score * f as f32 * 10.0).round() / 10.0,
                format!(
                    "{why} ; actif « {} », criticité {} (× {shown})",
                    a.name,
                    a.criticality.label()
                ),
            )
        }
        (Some(h), None) => (score, format!("{why} ; hôte « {h} » non inventorié (× 1)")),
        (None, None) => (score, why),
    }
}

/// Alertes non closes (les plus récentes, 500 au plus) avec l'historique de leur règle
const OPEN_WITH_HISTORY: &str = concat!(
    "WITH hist AS (SELECT rule_id, \
       count(*) FILTER (WHERE verdict = 'true_positive') AS tp, \
       count(*) FILTER (WHERE verdict IN ('false_positive', 'benign')) AS fp \
     FROM alert_state WHERE status = 'closed' AND verdict IS NOT NULL \
       AND updated_at > now() - make_interval(days => $1) GROUP BY rule_id), \
   open AS (SELECT ",
    columns!(),
    " FROM alert_state WHERE status <> 'closed' ORDER BY alert_ts DESC LIMIT 500) \
   SELECT open.*, coalesce(hist.tp, 0) AS tp, coalesce(hist.fp, 0) AS fp \
   FROM open LEFT JOIN hist USING (rule_id)"
);

pub async fn ranked(
    pool: &PgPool,
    inventory: &Inventory,
    limit: usize,
) -> Result<Vec<(AlertState, f32, String, i64, i64)>, sqlx::Error> {
    let rows = sqlx::query(OPEN_WITH_HISTORY)
        .bind(HISTORY_DAYS)
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let state = row_to_state(r).map_err(|e| sqlx::Error::Decode(e.into()))?;
        let (tp, fp): (i64, i64) = (r.try_get("tp")?, r.try_get("fp")?);
        let (score, why) = priority(state.risk_score, &state.level, tp, fp);
        let host = state.host_name.as_deref();
        let (score, why) = with_asset(score, why, host, host.and_then(|h| inventory.lookup(h)));
        out.push((state, score, why, tp, fp));
    }
    // priorité décroissante, puis la plus récente d'abord
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then(b.0.alert_ts.cmp(&a.0.alert_ts)));
    out.truncate(limit);
    Ok(out)
}

#[derive(Deserialize)]
pub struct Params {
    limit: Option<usize>,
}

/// File de travail ordonnée par priorité (alertes non closes)
pub async fn list(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<Params>,
) -> Response {
    if let Err(r) = require(&st, &headers, Role::Viewer, "GET /api/alerts/priority").await {
        return r;
    }
    match ranked(&st.db, &st.assets, p.limit.unwrap_or(50).clamp(1, 200)).await {
        Ok(v) => {
            let list: Vec<Value> = v
                .into_iter()
                .map(|(s, score, why, tp, fp)| {
                    let mut j = json!(s);
                    j["priority"] = json!(score);
                    j["priority_explain"] = json!(why);
                    j["rule_history"] = json!({"true_positive": tp, "false_positive_or_benign": fp, "days": HISTORY_DAYS});
                    j["asset"] = json!(s.host_name.as_deref().and_then(|h| st.assets.lookup(h))
                        .map(|a| json!({"name": a.name, "criticality": a.criticality, "owner": a.owner})));
                    j
                })
                .collect();
            Json(list).into_response()
        }
        Err(e) => db_error(db::Error::Db(e.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_history_priority_is_the_risk() {
        let (s, why) = priority(Some(85.0), "high", 0, 0);
        assert_eq!(s, 85.0);
        assert!(why.contains("aucun verdict"));
        // sans score de risque : poids du niveau
        assert_eq!(priority(None, "medium", 0, 0).0, 45.0);
    }

    #[test]
    fn confirmed_rules_rise_and_dismissed_rules_sink_but_never_vanish() {
        let confirmed = priority(Some(60.0), "medium", 9, 1).0;
        let dismissed = priority(Some(60.0), "medium", 0, 20).0;
        assert!(confirmed > 60.0 && confirmed <= 90.0, "{confirmed}");
        assert!((30.0..60.0).contains(&dismissed), "{dismissed}");
        // une règle souvent écartée, mais de risque élevé, passe encore devant
        // une règle confirmée de risque très faible
        assert!(priority(Some(90.0), "high", 0, 20).0 > priority(Some(25.0), "low", 20, 0).0);
    }

    #[test]
    fn asset_criticality_weights_the_priority() {
        let inv = Inventory::parse(
            "version: 1\nassets:\n  - {name: DC01, criticality: critical, hosts: [dc01]}\n  - {name: poste, criticality: low, hosts: [wks]}",
        )
        .unwrap();
        let (base, why) = priority(Some(60.0), "high", 0, 0);
        let (dc, why_dc) = with_asset(base, why.clone(), Some("DC01"), inv.lookup("DC01"));
        let (wks, _) = with_asset(base, why.clone(), Some("wks"), inv.lookup("wks"));
        let (unknown, why_u) = with_asset(base, why, Some("x"), inv.lookup("x"));
        assert_eq!((dc, wks, unknown), (90.0, 48.0, 60.0));
        assert!(why_dc.contains("criticité critique"), "{why_dc}");
        assert!(why_u.contains("non inventorié"), "{why_u}");
    }

    #[test]
    fn precision_is_smoothed() {
        assert_eq!(precision(0, 0), 0.5);
        assert!((precision(1, 0) - 2.0 / 3.0).abs() < 1e-6);
    }

    /// Base : les verdicts passés réordonnent la file, sans toucher aux alertes
    #[tokio::test]
    async fn verdicts_reorder_the_queue() {
        let Some(db) = crate::db::tests::TestDb::new().await else {
            return;
        };
        let pool = &db.pool;
        // deux règles, même risque ; la règle B a été souvent écartée
        for (i, (rule, status, verdict)) in [
            ("rule-a", "closed", Some("true_positive")),
            ("rule-a", "closed", Some("true_positive")),
            ("rule-b", "closed", Some("false_positive")),
            ("rule-b", "closed", Some("benign")),
            ("rule-b", "closed", Some("false_positive")),
            ("rule-a", "new", None),
            ("rule-b", "new", None),
        ]
        .into_iter()
        .enumerate()
        {
            sqlx::query(
                "INSERT INTO alert_state (alert_id, os_index, alert_ts, rule_id, rule_name, level, risk_score, \
                 message, status, verdict) VALUES ($1, 'siem-alerts-x', now() - make_interval(mins => $2), $3, $3, 'high', 60, 'm', $4, $5)",
            )
            .bind(uuid::Uuid::new_v4())
            .bind(i as i32)
            .bind(rule)
            .bind(status)
            .bind(verdict)
            .execute(pool)
            .await
            .unwrap();
        }
        let r = ranked(pool, &Inventory::default(), 10).await.unwrap();
        assert_eq!(r.len(), 2, "les alertes closes ne sont pas dans la file");
        assert_eq!(r[0].0.rule_id, "rule-a");
        assert_eq!((r[0].3, r[0].4), (2, 0));
        assert_eq!((r[1].3, r[1].4), (0, 3));
        assert!(r[0].1 > r[1].1 && r[1].1 > 0.0);
        assert!(r.iter().all(|x| x.0.status == "new"));
        db.drop().await;
    }
}
