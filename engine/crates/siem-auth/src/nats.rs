//! Connexion des services à NATS en TLS mutuel (ADR-0007).
//!
//! Variables d'environnement, toutes les trois ou aucune :
//! - `NATS_CA_FILE` : CA du lab, qui a signé le certificat du serveur NATS ;
//! - `NATS_CERT_FILE` / `NATS_KEY_FILE` : certificat client du service.
//!
//! Le serveur NATS exige un certificat client (`verify: true`) : un service sans
//! ces variables est refusé par le serveur. L'absence de TLS n'est donc acceptée
//! côté client que pour les tests et le développement contre un NATS local.

use anyhow::{Result, bail};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsTls {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl NatsTls {
    /// Lit la configuration via `get` (testable sans toucher à l'environnement).
    /// `Ok(None)` si aucune variable n'est définie ; erreur si la configuration est
    /// partielle ou si un fichier est absent.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let var = |n: &str| get(n).filter(|v| !v.trim().is_empty());
        let (ca, cert, key) = (
            var("NATS_CA_FILE"),
            var("NATS_CERT_FILE"),
            var("NATS_KEY_FILE"),
        );
        let tls = match (ca, cert, key) {
            (None, None, None) => return Ok(None),
            (Some(ca), Some(cert), Some(key)) => NatsTls {
                ca: ca.into(),
                cert: cert.into(),
                key: key.into(),
            },
            _ => bail!("TLS NATS : définir NATS_CA_FILE, NATS_CERT_FILE et NATS_KEY_FILE ensemble"),
        };
        for f in [&tls.ca, &tls.cert, &tls.key] {
            if !f.is_file() {
                bail!("TLS NATS : fichier introuvable : {}", f.display());
            }
        }
        Ok(Some(tls))
    }

    pub fn from_env() -> Result<Option<Self>> {
        Self::from_lookup(|n| std::env::var(n).ok())
    }

    /// TLS obligatoire, CA du lab, certificat client
    pub fn apply(&self, opts: async_nats::ConnectOptions) -> async_nats::ConnectOptions {
        opts.require_tls(true)
            .add_root_certificates(self.ca.clone())
            .add_client_certificate(self.cert.clone(), self.key.clone())
    }
}

/// Fournisseur cryptographique du processus (aws-lc). async-nats construit sa
/// configuration TLS avec le fournisseur par défaut de rustls ; or ring et aws-lc
/// sont tous deux compilés dans le workspace, et rustls refuse alors de choisir
/// (panique à la première connexion TLS). Sans effet s'il est déjà installé.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Options de connexion d'un service : nom, utilisateur et mot de passe, TLS
/// mutuel si configuré, reconnexion dès le premier essai.
pub fn connect_options(
    name: &str,
    user: String,
    password: String,
) -> Result<(async_nats::ConnectOptions, bool)> {
    install_crypto_provider();
    let opts = async_nats::ConnectOptions::new()
        .name(name)
        .user_and_password(user, password)
        .retry_on_initial_connect();
    Ok(match NatsTls::from_env()? {
        Some(tls) => (tls.apply(opts), true),
        None => (opts, false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn the_process_crypto_provider_is_installed() {
        install_crypto_provider();
        install_crypto_provider(); // idempotent
        // ce que fait async-nats (API dépréciée, reproduite volontairement) : panique
        // s'il n'y a pas de fournisseur par défaut
        #[allow(deprecated)]
        let _ = rustls::ClientConfig::builder();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[test]
    fn no_variables_means_no_tls() {
        assert_eq!(NatsTls::from_lookup(lookup(&[])).unwrap(), None);
        assert_eq!(
            NatsTls::from_lookup(lookup(&[("NATS_CA_FILE", " ")])).unwrap(),
            None
        );
    }

    #[test]
    fn partial_configuration_or_missing_file_is_an_error() {
        let err = NatsTls::from_lookup(lookup(&[("NATS_CA_FILE", "/x/ca.crt")]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("ensemble"), "{err}");
        let err = NatsTls::from_lookup(lookup(&[
            ("NATS_CA_FILE", "/introuvable/ca.crt"),
            ("NATS_CERT_FILE", "/introuvable/client.crt"),
            ("NATS_KEY_FILE", "/introuvable/client.key"),
        ]))
        .unwrap_err()
        .to_string();
        assert!(err.contains("introuvable"), "{err}");
    }

    #[test]
    fn complete_configuration_is_accepted() {
        let dir = std::env::temp_dir().join(format!("siem-auth-nats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in ["ca.crt", "client.crt", "client.key"] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let p = |f: &str| dir.join(f).to_string_lossy().into_owned();
        let tls = NatsTls::from_lookup(lookup(&[
            ("NATS_CA_FILE", &p("ca.crt")),
            ("NATS_CERT_FILE", &p("client.crt")),
            ("NATS_KEY_FILE", &p("client.key")),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(tls.cert, dir.join("client.crt"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
