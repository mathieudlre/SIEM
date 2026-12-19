//! Journal d'audit en ajout seul, chaîné par hachage (ADR-0008, étape 1).
//!
//! Chaque fait (connexion, décision, action automatique...) est un **nouvel**
//! enregistrement, jamais une mise à jour. Chaque enregistrement contient
//! l'empreinte du précédent (`prev_hash`) et la sienne :
//!
//! `hash = SHA-256(prev_hash || "\n" || JSON canonique de l'enregistrement sans "hash")`
//!
//! Le JSON canonique trie les clés (`serde_json` sans `preserve_order`) : la
//! vérification ([`verify`]) se fait directement sur les documents relus dans
//! OpenSearch, sans dépendre de la structure Rust. Modifier, supprimer ou
//! intercaler un enregistrement casse la chaîne à cet endroit.
//!
//! Stockage ([`Store`]) : index `siem-audit`, écrit avec `_create` (jamais
//! d'écrasement) par un compte qui n'a que le droit `create_doc`.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tracing::info;

pub const INDEX: &str = "siem-audit";
/// `prev_hash` du premier enregistrement
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Service,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    Failure,
    /// Refus d'autorisation (rôle insuffisant, quatre yeux, compte verrouillé)
    Denied,
}

/// Fait à journaliser, avant chaînage
#[derive(Debug, Clone)]
pub struct Entry {
    pub actor: String,
    pub actor_type: ActorType,
    pub action: String,
    pub outcome: Outcome,
    pub object_type: String,
    pub object_id: String,
    pub details: Value,
}

impl Entry {
    pub fn new(
        actor: &str,
        actor_type: ActorType,
        action: &str,
        outcome: Outcome,
        object: (&str, &str),
    ) -> Self {
        Entry {
            actor: actor.into(),
            actor_type,
            action: action.into(),
            outcome,
            object_type: object.0.into(),
            object_id: object.1.into(),
            details: json!({}),
        }
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    /// Chaîne figée à la création (format stable, relu à l'identique)
    #[serde(rename = "@timestamp")]
    pub at: String,
    pub actor: String,
    pub actor_type: ActorType,
    pub action: String,
    pub outcome: Outcome,
    pub object_type: String,
    pub object_id: String,
    pub details: Value,
    pub prev_hash: String,
    pub hash: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Empreinte d'un document (avec ou sans son champ `hash`, ignoré)
pub fn hash_of(doc: &Value) -> Result<String> {
    let mut content = doc.clone();
    let obj = content
        .as_object_mut()
        .context("enregistrement : objet JSON attendu")?;
    obj.remove("hash");
    let prev = obj
        .get("prev_hash")
        .and_then(Value::as_str)
        .context("prev_hash manquant")?
        .to_owned();
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(serde_json::to_string(&content)?.as_bytes());
    Ok(hex(&h.finalize()))
}

/// Enregistrement suivant de la chaîne
pub fn chain(entry: Entry, seq: u64, prev_hash: &str, at: DateTime<Utc>) -> Result<Record> {
    let mut r = Record {
        seq,
        at: at.to_rfc3339_opts(SecondsFormat::Micros, true),
        actor: entry.actor,
        actor_type: entry.actor_type,
        action: entry.action,
        outcome: entry.outcome,
        object_type: entry.object_type,
        object_id: entry.object_id,
        details: entry.details,
        prev_hash: prev_hash.into(),
        hash: String::new(),
    };
    r.hash = hash_of(&serde_json::to_value(&r)?)?;
    Ok(r)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    pub seq: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub count: u64,
    /// Empreinte du dernier enregistrement valide (à comparer à une ancre externe)
    pub head: String,
    pub first_break: Option<Break>,
}

/// Vérifie une chaîne relue, triée par `seq` croissant. S'arrête à la première rupture.
pub fn verify<'a>(docs: impl IntoIterator<Item = &'a Value>) -> Report {
    let mut prev = GENESIS.to_owned();
    let mut count = 0u64;
    for doc in docs {
        let expected = count + 1;
        let seq = doc["seq"].as_u64().unwrap_or(0);
        let fail = |reason: String| Report {
            count,
            head: prev.clone(),
            first_break: Some(Break { seq, reason }),
        };
        if seq != expected {
            return fail(format!(
                "numéro {seq} au lieu de {expected} (enregistrement supprimé ou intercalé)"
            ));
        }
        if doc["prev_hash"].as_str() != Some(prev.as_str()) {
            return fail("prev_hash ne correspond pas à l'enregistrement précédent".into());
        }
        let recomputed = match hash_of(doc) {
            Ok(h) => h,
            Err(e) => return fail(format!("{e:#}")),
        };
        if doc["hash"].as_str() != Some(recomputed.as_str()) {
            return fail("contenu modifié : l'empreinte ne correspond plus".into());
        }
        prev = recomputed;
        count = expected;
    }
    Report {
        count,
        head: prev,
        first_break: None,
    }
}

/// Accès à l'index `siem-audit` d'OpenSearch
pub struct Store {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
    index: String,
    /// (dernier numéro, dernière empreinte) ; un seul écrivain par processus
    head: tokio::sync::Mutex<Option<(u64, String)>>,
}

impl Store {
    pub fn new(url: &str, user: &str, password: &str, ca_pem: Option<&[u8]>) -> Result<Self> {
        let mut b = reqwest::Client::builder().timeout(Duration::from_secs(15));
        if let Some(pem) = ca_pem {
            b = b.tls_certs_only([reqwest::Certificate::from_pem(pem)?]);
        }
        Ok(Store {
            http: b.build()?,
            url: url.trim_end_matches('/').into(),
            user: user.into(),
            password: password.into(),
            index: INDEX.into(),
            head: tokio::sync::Mutex::new(None),
        })
    }

    /// Autre index (copie de contrôle, tests) ; par défaut `siem-audit`
    pub fn with_index(mut self, index: &str) -> Self {
        self.index = index.into();
        self
    }

    async fn search(&self, body: Value) -> Result<Vec<Value>> {
        let resp = self
            .http
            .post(format!("{}/{}/_search", self.url, self.index))
            .basic_auth(&self.user, Some(&self.password))
            .json(&body)
            .send()
            .await
            .context("lecture du journal d'audit")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        if !resp.status().is_success() {
            bail!(
                "journal d'audit : HTTP {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        let v: Value = resp.json().await?;
        Ok(v["hits"]["hits"]
            .as_array()
            .map(|h| h.iter().map(|x| x["_source"].clone()).collect())
            .unwrap_or_default())
    }

    async fn read_head(&self) -> Result<(u64, String)> {
        let last = self
            .search(json!({"size": 1, "sort": [{"seq": "desc"}], "query": {"match_all": {}}}))
            .await?;
        Ok(match last.first() {
            Some(d) => (
                d["seq"].as_u64().context("seq illisible")?,
                d["hash"].as_str().context("hash illisible")?.to_owned(),
            ),
            None => (0, GENESIS.to_owned()),
        })
    }

    /// Ajoute un enregistrement à la chaîne. `_create` : un numéro déjà pris est
    /// refusé (409) au lieu d'être écrasé ; on relit alors la tête et on réessaie.
    pub async fn append(&self, entry: Entry) -> Result<Record> {
        let mut head = self.head.lock().await;
        for _ in 0..3 {
            let (seq, prev) = match head.as_ref() {
                Some(h) => h.clone(),
                None => self.read_head().await?,
            };
            let record = chain(entry.clone(), seq + 1, &prev, Utc::now())?;
            let resp = self
                .http
                .put(format!(
                    "{}/{}/_create/{}",
                    self.url, self.index, record.seq
                ))
                .basic_auth(&self.user, Some(&self.password))
                .json(&record)
                .send()
                .await
                .context("écriture du journal d'audit")?;
            if resp.status() == reqwest::StatusCode::CONFLICT {
                *head = None; // un autre écrivain : relire la tête
                continue;
            }
            if !resp.status().is_success() {
                *head = None;
                bail!(
                    "journal d'audit : HTTP {} {}",
                    resp.status(),
                    resp.text().await.unwrap_or_default()
                );
            }
            *head = Some((record.seq, record.hash.clone()));
            // ancre hors de l'index : la tête de chaîne part aussi dans le journal du service
            info!(audit_seq = record.seq, audit_head = %record.hash, action = %record.action, actor = %record.actor, "audit");
            return Ok(record);
        }
        bail!("journal d'audit : conflits répétés sur le numéro d'enregistrement")
    }

    /// Toute la chaîne, triée par `seq` (pages de 500)
    pub async fn fetch_all(&self) -> Result<Vec<Value>> {
        let mut out: Vec<Value> = vec![];
        loop {
            let mut body =
                json!({"size": 500, "sort": [{"seq": "asc"}], "query": {"match_all": {}}});
            if let Some(last) = out.last() {
                body["search_after"] = json!([last["seq"]]);
            }
            let page = self.search(body).await?;
            if page.is_empty() {
                return Ok(out);
            }
            out.extend(page);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(n: u64) -> Vec<Value> {
        let mut prev = GENESIS.to_owned();
        let at = DateTime::parse_from_rfc3339("2026-12-17T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        (1..=n)
            .map(|seq| {
                let e = Entry::new(
                    "alice",
                    ActorType::Human,
                    "soar.approve",
                    Outcome::Success,
                    ("soar_action", &format!("a{seq}")),
                )
                .details(json!({"note": "é", "n": seq, "z": 1.5}));
                let r = chain(e, seq, &prev, at).unwrap();
                prev = r.hash.clone();
                serde_json::to_value(&r).unwrap()
            })
            .collect()
    }

    #[test]
    fn intact_chain_is_valid() {
        let docs = build(5);
        let r = verify(&docs);
        assert_eq!(r.count, 5);
        assert_eq!(r.first_break, None);
        assert_eq!(r.head, docs[4]["hash"].as_str().unwrap());
        assert_eq!(verify(&[]).head, GENESIS);
    }

    #[test]
    fn json_round_trip_keeps_the_hash() {
        // ce que renvoie OpenSearch : le _source tel qu'écrit, relu par serde_json
        let docs = build(3);
        let text = serde_json::to_string(&docs).unwrap();
        let back: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(verify(&back).first_break, None);
    }

    #[test]
    fn modification_is_detected() {
        let mut docs = build(5);
        docs[2]["actor"] = json!("mallory");
        let r = verify(&docs);
        assert_eq!(r.count, 2);
        let b = r.first_break.unwrap();
        assert_eq!(b.seq, 3);
        assert!(b.reason.contains("modifié"), "{}", b.reason);
        // même si l'attaquant recalcule l'empreinte de l'enregistrement modifié,
        // l'enregistrement suivant ne le désigne plus
        let mut docs = build(5);
        docs[2]["details"]["note"] = json!("autre");
        docs[2]["hash"] = json!(hash_of(&docs[2]).unwrap());
        let b = verify(&docs).first_break.unwrap();
        assert_eq!(b.seq, 4);
        assert!(b.reason.contains("prev_hash"), "{}", b.reason);
    }

    #[test]
    fn deletion_and_insertion_are_detected() {
        let mut docs = build(5);
        docs.remove(1);
        let b = verify(&docs).first_break.unwrap();
        assert!(b.reason.contains("au lieu de 2"), "{}", b.reason);
        let mut docs = build(3);
        let extra = docs[1].clone();
        docs.insert(2, extra);
        assert!(verify(&docs).first_break.is_some());
    }

    #[test]
    fn records_serialize_with_expected_fields() {
        let d = &build(1)[0];
        for f in [
            "seq",
            "@timestamp",
            "actor",
            "actor_type",
            "action",
            "outcome",
            "object_type",
            "object_id",
            "details",
            "prev_hash",
            "hash",
        ] {
            assert!(d.get(f).is_some(), "{f}");
        }
        assert_eq!(d["actor_type"], "human");
        assert_eq!(d["@timestamp"], "2026-12-17T10:00:00.000000Z");
        assert_eq!(d["prev_hash"], GENESIS);
    }

    #[tokio::test]
    async fn append_uses_create_and_retries_after_a_conflict() {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let os = MockServer::start().await;
        // index vide
        Mock::given(method("POST"))
            .and(path("/siem-audit/_search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hits": {"hits": []}})))
            .up_to_n_times(1)
            .mount(&os)
            .await;
        // 1er essai : le numéro 1 est déjà pris (409)...
        Mock::given(method("PUT"))
            .and(path("/siem-audit/_create/1"))
            .respond_with(ResponseTemplate::new(409))
            .up_to_n_times(1)
            .mount(&os)
            .await;
        // ... la tête relue est 1, on écrit le 2
        let existing = &build(1)[0];
        Mock::given(method("POST"))
            .and(path("/siem-audit/_search"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"hits": {"hits": [{"_source": existing}]}})),
            )
            .mount(&os)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex("^/siem-audit/_create/2$"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&os)
            .await;
        let store = Store::new(&os.uri(), "siem-soar", "x", None).unwrap();
        let r = store
            .append(Entry::new(
                "siem-soar",
                ActorType::Service,
                "soar.propose",
                Outcome::Success,
                ("soar_action", "x"),
            ))
            .await
            .unwrap();
        assert_eq!(r.seq, 2);
        assert_eq!(r.prev_hash, existing["hash"].as_str().unwrap());
        // la chaîne formée reste vérifiable
        let both = [existing.clone(), serde_json::to_value(&r).unwrap()];
        assert_eq!(verify(&both).first_break, None);
    }
}
