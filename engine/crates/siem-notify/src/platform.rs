//! Alertes d'exploitation de la plateforme (lot 2).
//!
//! Prometheus évalue les règles de `config/prometheus/rules/*.rules.yml` ; siem-notify
//! interroge régulièrement son API (`/api/v1/alerts`) et notifie les changements :
//! une alerte qui passe à « firing », puis sa résolution. Pas d'Alertmanager : une
//! brique de moins (ADR-0002), et les mêmes canaux que les alertes de sécurité.
//!
//! Le texte des annotations vient de NOS règles, mais les valeurs de labels peuvent
//! venir des cibles (instance, job...) : tout est échappé comme pour les alertes.

use crate::render::{escape, level_color, truncate};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use siem_core::Level;
use std::collections::BTreeMap;
use std::time::Duration;

/// Couleur Discord d'une alerte résolue (vert).
const RESOLVED_COLOR: u32 = 0x2E_CC71;

/// Une alerte telle que renvoyée par l'API de Prometheus.
#[derive(Debug, Clone, PartialEq)]
pub struct PromAlert {
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub state: String,
    pub active_at: Option<DateTime<Utc>>,
}

impl PromAlert {
    pub fn name(&self) -> &str {
        self.labels.get("alertname").map_or("?", String::as_str)
    }

    /// critical -> Critical (email compris, avec EMAIL_MIN_LEVEL=high) ;
    /// warning et le reste -> Medium (journal et Discord).
    pub fn level(&self) -> Level {
        match self.labels.get("severity").map(String::as_str) {
            Some("critical") => Level::Critical,
            _ => Level::Medium,
        }
    }

    /// Identité stable : l'ensemble des labels (BTreeMap : ordre déterministe).
    fn key(&self) -> String {
        self.labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn annotation(&self, name: &str) -> &str {
        self.annotations.get(name).map_or("", String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Firing(PromAlert),
    Resolved(PromAlert),
}

impl Change {
    pub fn alert(&self) -> &PromAlert {
        match self {
            Change::Firing(a) | Change::Resolved(a) => a,
        }
    }
}

fn string_map(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

/// Lit la réponse de `GET /api/v1/alerts`.
pub fn parse_alerts(body: &Value) -> Result<Vec<PromAlert>> {
    if body["status"] != "success" {
        bail!("réponse de Prometheus en erreur : {}", body["error"]);
    }
    let alerts = body["data"]["alerts"]
        .as_array()
        .context("champ data.alerts absent")?;
    Ok(alerts
        .iter()
        .map(|a| PromAlert {
            labels: string_map(&a["labels"]),
            annotations: string_map(&a["annotations"]),
            state: a["state"].as_str().unwrap_or_default().to_owned(),
            active_at: a["activeAt"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc)),
        })
        .collect())
}

/// Suit les alertes en cours entre deux lectures. Seul l'état « firing » compte :
/// une alerte « pending » n'a pas encore tenu sa durée `for:`.
#[derive(Default)]
pub struct Tracker {
    firing: BTreeMap<String, PromAlert>,
}

impl Tracker {
    pub fn firing_count(&self) -> usize {
        self.firing.len()
    }

    /// Compare la lecture courante à la précédente : nouvelles alertes, puis résolues.
    pub fn update(&mut self, alerts: Vec<PromAlert>) -> Vec<Change> {
        let current: BTreeMap<String, PromAlert> = alerts
            .into_iter()
            .filter(|a| a.state == "firing")
            .map(|a| (a.key(), a))
            .collect();
        let mut changes: Vec<Change> = current
            .iter()
            .filter(|(k, _)| !self.firing.contains_key(*k))
            .map(|(_, a)| Change::Firing(a.clone()))
            .collect();
        changes.extend(
            self.firing
                .iter()
                .filter(|(k, _)| !current.contains_key(*k))
                .map(|(_, a)| Change::Resolved(a.clone())),
        );
        self.firing = current;
        changes
    }
}

/// Lit les alertes actives de Prometheus.
pub async fn fetch(http: &reqwest::Client, base_url: &str) -> Result<Vec<PromAlert>> {
    let url = format!("{}/api/v1/alerts", base_url.trim_end_matches('/'));
    let body: Value = http
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()?
        .json()
        .await
        .context("réponse de Prometheus illisible")?;
    parse_alerts(&body)
}

fn status_text(c: &Change) -> &'static str {
    match c {
        Change::Firing(_) => "EN COURS",
        Change::Resolved(_) => "RÉSOLU",
    }
}

pub fn discord_payload(c: &Change, prometheus_ui: &str) -> Value {
    let a = c.alert();
    let (marker, color) = match c {
        Change::Firing(_) => ("🛠️", level_color(a.level())),
        Change::Resolved(_) => ("✅", RESOLVED_COLOR),
    };
    let title = truncate(
        &format!(
            "{marker} [PLATEFORME][{}] {}",
            status_text(c),
            a.annotation("summary")
        ),
        256,
    );
    let mut fields = vec![
        json!({"name": "Alerte", "value": escape(a.name()), "inline": true}),
        json!({"name": "Sévérité", "value": escape(a.labels.get("severity").map_or("?", String::as_str)), "inline": true}),
    ];
    if let Some(since) = a.active_at {
        fields.push(json!({"name": "Depuis", "value": format!("{} UTC", since.format("%Y-%m-%d %H:%M:%S")), "inline": true}));
    }
    json!({
        "allowed_mentions": {"parse": []},
        "embeds": [{
            "title": escape(&title),
            "description": truncate(&escape(a.annotation("description")), 4096),
            "color": color,
            "fields": fields,
            "footer": {"text": format!("SIEM lab · exploitation · {}/alerts", prometheus_ui.trim_end_matches('/'))},
        }]
    })
}

pub fn email(c: &Change, prometheus_ui: &str) -> (String, String) {
    let a = c.alert();
    let subject: String = format!(
        "[SIEM lab][PLATEFORME][{}] {}",
        status_text(c),
        a.annotation("summary")
    )
    .chars()
    .filter(|c| !c.is_control())
    .take(200)
    .collect();
    let mut body = vec![
        a.annotation("description").to_owned(),
        String::new(),
        format!("Alerte    : {}", a.name()),
        format!(
            "Sévérité  : {}",
            a.labels.get("severity").map_or("?", String::as_str)
        ),
        format!("État      : {}", status_text(c)),
    ];
    if let Some(since) = a.active_at {
        body.push(format!(
            "Depuis    : {} UTC",
            since.format("%Y-%m-%d %H:%M:%S")
        ));
    }
    let others: Vec<String> = a
        .labels
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "alertname" | "severity"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if !others.is_empty() {
        body.push(format!("Labels    : {}", others.join(", ")));
    }
    body.push(String::new());
    body.push(format!(
        "Alertes en cours : {}/alerts",
        prometheus_ui.trim_end_matches('/')
    ));
    (subject, body.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(name: &str, severity: &str, state: &str, extra: &[(&str, &str)]) -> PromAlert {
        let mut labels = BTreeMap::from([
            ("alertname".to_owned(), name.to_owned()),
            ("severity".to_owned(), severity.to_owned()),
        ]);
        labels.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        PromAlert {
            labels,
            annotations: BTreeMap::from([
                ("summary".to_owned(), format!("résumé de {name}")),
                ("description".to_owned(), "détail".to_owned()),
            ]),
            state: state.to_owned(),
            active_at: None,
        }
    }

    #[test]
    fn parses_prometheus_alerts_api() {
        let body = json!({"status": "success", "data": {"alerts": [{
            "labels": {"alertname": "SiemServiceInjoignable", "severity": "critical", "job": "siem-engine"},
            "annotations": {"summary": "siem-engine ne répond plus"},
            "state": "firing",
            "activeAt": "2026-12-14T23:00:00.123456789Z",
            "value": "0e+00"
        }]}});
        let alerts = parse_alerts(&body).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].name(), "SiemServiceInjoignable");
        assert_eq!(alerts[0].level(), Level::Critical);
        assert_eq!(alerts[0].labels["job"], "siem-engine");
        assert!(alerts[0].active_at.is_some());
        assert!(parse_alerts(&json!({"status": "error", "error": "boom"})).is_err());
        assert!(parse_alerts(&json!({"status": "success", "data": {}})).is_err());
    }

    #[test]
    fn tracker_reports_firing_then_resolution_once() {
        let mut t = Tracker::default();
        let down = alert(
            "SiemServiceInjoignable",
            "critical",
            "firing",
            &[("job", "vector")],
        );
        let pending = alert("SiemCapteurReseauMuet", "warning", "pending", &[]);

        // pending : pas encore notifié
        assert!(t.update(vec![pending.clone()]).is_empty());
        // passage à firing : une notification
        assert_eq!(
            t.update(vec![down.clone(), pending.clone()]),
            vec![Change::Firing(down.clone())]
        );
        // toujours en cours : rien de nouveau
        assert!(t.update(vec![down.clone()]).is_empty());
        assert_eq!(t.firing_count(), 1);
        // disparue : résolution, une seule fois
        assert_eq!(t.update(vec![]), vec![Change::Resolved(down)]);
        assert!(t.update(vec![]).is_empty());
    }

    #[test]
    fn same_alert_on_two_targets_is_tracked_separately() {
        let mut t = Tracker::default();
        let a = alert(
            "SiemServiceInjoignable",
            "critical",
            "firing",
            &[("job", "vector")],
        );
        let b = alert(
            "SiemServiceInjoignable",
            "critical",
            "firing",
            &[("job", "siem-soar")],
        );
        assert_eq!(t.update(vec![a.clone(), b.clone()]).len(), 2);
        assert_eq!(t.update(vec![b]), vec![Change::Resolved(a)]);
    }

    #[test]
    fn severity_maps_to_notification_level() {
        assert_eq!(
            alert("x", "critical", "firing", &[]).level(),
            Level::Critical
        );
        assert_eq!(alert("x", "warning", "firing", &[]).level(), Level::Medium);
        assert_eq!(alert("x", "inconnu", "firing", &[]).level(), Level::Medium);
    }

    #[test]
    fn discord_payload_escapes_and_disables_mentions() {
        let a = alert(
            "SiemServiceInjoignable",
            "critical",
            "firing",
            &[("job", "@everyone")],
        );
        let mut hostile = a.clone();
        hostile.annotations.insert(
            "description".into(),
            "**gras** @everyone [lien](http://x)".into(),
        );
        let p = discord_payload(&Change::Firing(hostile), "http://localhost:9090");
        assert_eq!(p["allowed_mentions"]["parse"], json!([]));
        let d = p["embeds"][0]["description"].as_str().unwrap();
        assert!(
            d.contains("\\*\\*gras\\*\\*") && d.contains("\\@everyone") && d.contains("\\[lien\\]")
        );
        assert!(
            p["embeds"][0]["title"]
                .as_str()
                .unwrap()
                .contains("EN COURS")
        );
        let r = discord_payload(&Change::Resolved(a), "http://localhost:9090");
        assert_eq!(r["embeds"][0]["color"], RESOLVED_COLOR);
    }

    #[test]
    fn email_has_status_and_labels() {
        let a = alert(
            "SiemEcritureDesAlertesEnEchec",
            "critical",
            "firing",
            &[("output", "opensearch")],
        );
        let (subject, body) = email(&Change::Resolved(a), "http://localhost:9090/");
        assert_eq!(
            subject,
            "[SIEM lab][PLATEFORME][RÉSOLU] résumé de SiemEcritureDesAlertesEnEchec"
        );
        assert!(body.contains("Labels    : output=opensearch"));
        assert!(body.contains("http://localhost:9090/alerts"));
    }

    #[tokio::test]
    async fn fetch_reads_the_alerts_endpoint() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/alerts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "success",
                "data": {"alerts": [{"labels": {"alertname": "A", "severity": "warning"}, "annotations": {}, "state": "firing"}]}
            })))
            .mount(&server)
            .await;
        let alerts = fetch(&reqwest::Client::new(), &server.uri()).await.unwrap();
        assert_eq!(alerts[0].name(), "A");
        // Prometheus injoignable : une erreur, pas une liste vide (sinon tout « résoudrait »)
        assert!(
            fetch(&reqwest::Client::new(), "http://127.0.0.1:9")
                .await
                .is_err()
        );
    }
}
