//! Fournisseurs testés contre des API SIMULÉES (wiremock) : aucun accès réseau,
//! aucun quota réel consommé. Vérifie aussi le cache, les quotas et la
//! confidentialité (une IP privée ne sort jamais).

use serde_json::json;
use siem_core::{Alert, EcsEvent, Level, RuleMatch};
use siem_intel::{AbuseIpDb, LocalIocs, Misp, Otx, Provider, ProviderSlot, ThreatIntel};
use std::time::Duration;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PUBLIC_BAD: &str = "185.220.101.1";
const PUBLIC_CLEAN: &str = "1.1.1.1";

fn abuse(server: &MockServer) -> Provider {
    Provider::AbuseIpDb(AbuseIpDb {
        http: reqwest::Client::new(),
        base_url: server.uri(),
        api_key: "cle-test".into(),
        min_score: 50,
    })
}

async fn abuse_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/check"))
        .and(query_param("ipAddress", PUBLIC_BAD))
        .and(header("Key", "cle-test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"data": {"abuseConfidenceScore": 100, "totalReports": 1234, "countryCode": "DE"}}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/check"))
        .and(query_param("ipAddress", PUBLIC_CLEAN))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data": {"abuseConfidenceScore": 0, "totalReports": 0}})),
        )
        .mount(&server)
        .await;
    server
}

fn intel(providers: Vec<ProviderSlot>) -> ThreatIntel {
    ThreatIntel::new(
        LocalIocs::default(),
        providers,
        Duration::from_secs(3600),
        Duration::from_secs(600),
    )
}

#[tokio::test]
async fn abuseipdb_verdicts_and_cache() {
    let server = abuse_server().await;
    let ti = intel(vec![
        ProviderSlot::new(abuse(&server), 100, Duration::from_secs(3600)).unwrap(),
    ]);

    let v = ti
        .lookup(PUBLIC_BAD.parse().unwrap())
        .await
        .expect("malveillante");
    assert_eq!(v.provider, "abuseipdb");
    assert_eq!(v.confidence, "High");
    assert!(v.description.unwrap().contains("1234 signalement"));
    assert!(ti.lookup(PUBLIC_CLEAN.parse().unwrap()).await.is_none());

    // Deuxième passage : servi par le cache (positif ET négatif), sans requête
    let before = server.received_requests().await.unwrap().len();
    assert!(ti.lookup(PUBLIC_BAD.parse().unwrap()).await.is_some());
    assert!(ti.lookup(PUBLIC_CLEAN.parse().unwrap()).await.is_none());
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before,
        "le cache évite de consommer le quota"
    );
    // et le verdict positif est désormais disponible hors ligne, pour les événements
    assert!(ti.check_offline(PUBLIC_BAD.parse().unwrap()).is_some());
}

#[tokio::test]
async fn private_and_documentation_ips_never_leave() {
    let server = abuse_server().await;
    let ti = intel(vec![
        ProviderSlot::new(abuse(&server), 100, Duration::from_secs(3600)).unwrap(),
    ]);
    for ip in ["10.0.0.5", "172.19.0.2", "203.0.113.77", "fd00::1"] {
        assert!(ti.lookup(ip.parse().unwrap()).await.is_none());
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "aucune adresse interne envoyée"
    );
}

#[tokio::test]
async fn local_quota_skips_provider_without_blocking() {
    let server = abuse_server().await;
    // 1 requête autorisée par heure
    let ti = intel(vec![
        ProviderSlot::new(abuse(&server), 1, Duration::from_secs(3600)).unwrap(),
    ]);
    assert!(ti.lookup(PUBLIC_CLEAN.parse().unwrap()).await.is_none());
    // quota épuisé : la deuxième IP n'est pas interrogée (et pas jugée)
    assert!(ti.lookup(PUBLIC_BAD.parse().unwrap()).await.is_none());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn http_429_is_an_error_not_a_clean_verdict() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;
    let ti = intel(vec![
        ProviderSlot::new(abuse(&server), 100, Duration::from_secs(3600)).unwrap(),
    ]);
    assert!(ti.lookup(PUBLIC_BAD.parse().unwrap()).await.is_none());
    // pas de mise en cache négatif après une erreur : on redemandera
    assert!(ti.lookup(PUBLIC_BAD.parse().unwrap()).await.is_none());
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn otx_pulses_and_misp_attributes() {
    let otx_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/indicators/IPv4/{PUBLIC_BAD}/general"
        )))
        .and(header("X-OTX-API-KEY", "k"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"pulse_info": {"count": 7}})))
        .mount(&otx_server)
        .await;
    let otx = Provider::Otx(Otx {
        http: reqwest::Client::new(),
        base_url: otx_server.uri(),
        api_key: "k".into(),
        min_pulses: 1,
    });
    let v = otx
        .lookup(PUBLIC_BAD.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (v.provider.as_str(), v.confidence.as_str()),
        ("otx", "High")
    );

    let misp_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/attributes/restSearch"))
        .and(header("Authorization", "misp-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"response": {"Attribute": [{"event_id": "42", "value": PUBLIC_BAD, "Event": {"info": "Campagne de bruteforce"}}]}}),
        ))
        .mount(&misp_server)
        .await;
    let misp = Provider::Misp(Misp {
        http: reqwest::Client::new(),
        base_url: misp_server.uri(),
        api_key: "misp-key".into(),
    });
    let v = misp
        .lookup(PUBLIC_BAD.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.description.as_deref(), Some("Campagne de bruteforce"));
    assert!(v.reference.unwrap().ends_with("/events/view/42"));
}

#[tokio::test]
async fn alert_and_event_enrichment_with_local_iocs() {
    let local = LocalIocs::from_yaml(
        "indicators:\n  - value: 203.0.113.77\n    description: attaquant du lab\n",
    )
    .unwrap();
    let ti = ThreatIntel::new(
        local,
        vec![],
        Duration::from_secs(60),
        Duration::from_secs(60),
    );

    // Événement : annoté AVANT les règles Sigma
    let mut ev = json!({"source": {"ip": "203.0.113.77"}, "destination": {"ip": "10.0.0.1"}});
    assert!(ti.annotate_event(&mut ev));
    assert_eq!(ev["siem"]["intel"]["status"], "match");
    assert_eq!(ev["siem"]["intel"]["matched_fields"], json!(["source.ip"]));

    // Alerte : threat.enrichments au format ECS
    let m = RuleMatch {
        rule_id: "r".into(),
        title: "t".into(),
        description: None,
        level: Level::High,
        tags: vec![],
        author: None,
        references: vec![],
        matched_selections: vec![],
    };
    let mut alert = Alert::from_match(
        &m,
        &EcsEvent::from_value(&ev).unwrap(),
        &ev,
        "1",
        chrono::Utc::now(),
    );
    ti.enrich_alert(&mut alert).await;
    assert_eq!(alert.threat.enrichments.len(), 1);
    assert_eq!(alert.threat.enrichments[0].matched.field, "source.ip");
    assert_eq!(alert.threat.enrichments[0].indicator.provider, "local");
}

/// Lot 8 : domaines (sous-domaines compris) et empreintes SHA-256 annotés ;
/// indicateur expiré ignoré.
#[tokio::test]
async fn domains_hashes_and_expired_indicators() {
    let h = "c".repeat(64);
    let local = LocalIocs::from_yaml(&format!(
        "indicators:\n  - value: c2.example\n    type: domain\n  - value: {h}\n    type: sha256\n  - value: 203.0.113.9\n    valid_until: 2020-01-01\n"
    ))
    .unwrap();
    let ti = ThreatIntel::new(
        local,
        vec![],
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let mut dns = json!({"dns": {"question": {"name": "beacon.c2.example"}}, "source": {"ip": "203.0.113.9"}});
    assert!(ti.annotate_event(&mut dns));
    assert_eq!(
        dns["siem"]["intel"]["matched_fields"],
        json!(["dns.question.name"])
    );
    assert_eq!(
        dns["siem"]["intel"]["indicators"][0]["domain"],
        "beacon.c2.example"
    );
    let mut file = json!({"file": {"hash": {"sha256": h.to_uppercase()}}});
    assert!(ti.annotate_event(&mut file));
    assert_eq!(
        file["siem"]["intel"]["matched_fields"],
        json!(["file.hash.sha256"])
    );
    // IP expirée seule : aucune annotation
    let mut old = json!({"source": {"ip": "203.0.113.9"}});
    assert!(!ti.annotate_event(&mut old));
}
