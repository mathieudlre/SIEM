//! Masquage optionnel des notifications (lot 9, modèle de menace : données
//! sensibles envoyées à Discord ou par email).
//!
//! `NOTIFY_MASK_FIELDS` liste les champs à masquer (`user.name`, `host.name`,
//! `source.ip`, `destination.ip`, `process.command_line`). Une valeur masquée
//! devient un PSEUDONYME stable (`user-3fa2c1d0`) : la même valeur donne le même
//! pseudonyme d'une notification à l'autre (on suit une attaque sans exposer la
//! personne), sans pouvoir remonter à la valeur sans la clé `NOTIFY_MASK_SALT`.
//! La ligne de commande est remplacée par « [masquée] ». Les alertes dans
//! OpenSearch ne sont PAS modifiées : seul ce qui sort vers un canal l'est.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

use crate::grouping::Notification;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    User,
    Host,
    SourceIp,
    DestinationIp,
    CommandLine,
}

pub struct Masker {
    fields: Vec<Field>,
    salt: Vec<u8>,
}

impl Masker {
    /// `spec` : liste séparée par des virgules ; vide = pas de masquage
    pub fn parse(spec: &str, salt: &str) -> Result<Option<Self>> {
        let mut fields = vec![];
        for f in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            fields.push(match f {
                "user.name" => Field::User,
                "host.name" => Field::Host,
                "source.ip" => Field::SourceIp,
                "destination.ip" => Field::DestinationIp,
                "process.command_line" => Field::CommandLine,
                other => bail!(
                    "NOTIFY_MASK_FIELDS : champ inconnu {other} (user.name, host.name, source.ip, destination.ip, process.command_line)"
                ),
            });
        }
        if fields.is_empty() {
            return Ok(None);
        }
        Ok(Some(Masker {
            fields,
            salt: salt.as_bytes().to_vec(),
        }))
    }

    fn pseudonym(&self, kind: &str, value: &str) -> String {
        let mut h = Sha256::new();
        h.update(&self.salt);
        h.update(b"\x00");
        h.update(value.as_bytes());
        let d = h.finalize();
        format!("{kind}-{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
    }

    pub fn apply(&self, n: &mut Notification) {
        let mut replaced: Vec<(String, String)> = vec![];
        let a = &mut n.sample;
        for f in &self.fields {
            match f {
                Field::User => {
                    if let Some(u) = a.user.as_mut()
                        && let Some(name) = u.name.take()
                    {
                        let p = self.pseudonym("user", &name);
                        replaced.push((name, p.clone()));
                        u.name = Some(p);
                    }
                }
                Field::Host => {
                    if let Some(h) = a.host.as_mut()
                        && let Some(name) = h.name.take()
                    {
                        let p = self.pseudonym("host", &name);
                        replaced.push((name, p.clone()));
                        h.name = Some(p);
                    }
                }
                Field::SourceIp => {
                    if let Some(ip) = a.source.as_mut().and_then(|s| s.ip.take()) {
                        replaced.push((ip.to_string(), self.pseudonym("ip", &ip.to_string())));
                    }
                }
                Field::DestinationIp => {
                    if let Some(ip) = a.destination.as_mut().and_then(|d| d.ip.take()) {
                        replaced.push((ip.to_string(), self.pseudonym("ip", &ip.to_string())));
                    }
                }
                Field::CommandLine => {
                    if let Some(p) = a.process.as_mut()
                        && let Some(c) = p.command_line.as_mut()
                    {
                        *c = "[masquée]".into();
                    }
                }
            }
        }
        // valeurs reprises dans les textes (message, entité, threat intel)
        replaced.sort_by_key(|(orig, _)| std::cmp::Reverse(orig.len()));
        for (orig, p) in &replaced {
            if orig.is_empty() {
                continue;
            }
            a.message = a.message.replace(orig, p);
            n.entity = n.entity.replace(orig, p);
            for e in &mut a.threat.enrichments {
                e.indicator.ip = e.indicator.ip.replace(orig, p);
            }
        }
    }
}
