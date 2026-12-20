//! Briques d'authentification partagées par les services HTTP du SIEM
//! (`siem-soar`, `lab-agent`, puis `siem-api` : ADR-0005 et ADR-0006).
//!
//! - [`secret_eq`] : compare un secret fourni par un client au secret attendu,
//!   en temps constant, **y compris vis-à-vis de la longueur** ;
//! - [`basic_credentials`] : décode un en-tête `Authorization: Basic …` ;
//! - [`tls`] (fonctionnalité `tls`) : serveur HTTPS à certificat client obligatoire ;
//! - [`nats`] (fonctionnalité `nats`) : connexion à NATS en TLS mutuel ;
//! - [`users`] (fonctionnalité `users`) : comptes Argon2id, rôles, sessions, limitation des essais.
//! - [`gate`] (fonctionnalité `users`) : porte d'entrée commune des services web
//!   (identification par jeton ou cookie, connexion, annuaire relu à chaud).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[cfg(feature = "users")]
pub mod gate;
#[cfg(feature = "nats")]
pub mod nats;
#[cfg(feature = "serve")]
pub mod serve;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "users")]
pub mod users;

/// Vrai si `provided` est égal à `expected`.
///
/// Les deux valeurs sont d'abord hachées (SHA-256) : la comparaison porte toujours
/// sur 32 octets, quel que soit le secret, et ne révèle donc ni la longueur du
/// secret attendu ni la longueur du préfixe correct. La comparaison des
/// empreintes est faite en temps constant (`subtle`).
pub fn secret_eq(provided: &str, expected: &str) -> bool {
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.ct_eq(&b).into()
}

/// Décode la partie base64 d'un en-tête Basic (`Basic <base64(utilisateur:mot de passe)>`,
/// sans le préfixe) en `(utilisateur, mot de passe)`. Le mot de passe peut contenir `:`.
/// `None` si le base64 ou l'UTF-8 sont invalides, ou s'il n'y a pas de `:`.
pub fn basic_credentials(b64: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(b64.trim()).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_eq_accepts_only_the_exact_secret() {
        assert!(secret_eq(
            "un-jeton-de-test-assez-long",
            "un-jeton-de-test-assez-long"
        ));
        assert!(!secret_eq(
            "un-jeton-de-test-assez-lonG",
            "un-jeton-de-test-assez-long"
        ));
        // préfixe correct mais plus court, ou plus long : refusés
        assert!(!secret_eq("un-jeton", "un-jeton-de-test-assez-long"));
        assert!(!secret_eq(
            "un-jeton-de-test-assez-long+",
            "un-jeton-de-test-assez-long"
        ));
        assert!(!secret_eq("", "un-jeton-de-test-assez-long"));
    }

    #[test]
    fn basic_credentials_decoding() {
        // "alice:secret"
        assert_eq!(
            basic_credentials("YWxpY2U6c2VjcmV0"),
            Some(("alice".into(), "secret".into()))
        );
        // "bob:a:b" : le mot de passe garde ses deux-points
        assert_eq!(
            basic_credentials("Ym9iOmE6Yg=="),
            Some(("bob".into(), "a:b".into()))
        );
        // nom vide accepté (la signature sera remplacée par « analyste »)
        assert_eq!(
            basic_credentials("OnNlY3JldA=="),
            Some((String::new(), "secret".into()))
        );
    }

    #[test]
    fn basic_credentials_rejects_malformed_input() {
        assert_eq!(basic_credentials("pas du base64 !"), None);
        assert_eq!(basic_credentials("c2Fuc2RldXhwb2ludHM="), None); // "sansdeuxpoints"
        assert_eq!(basic_credentials("//79"), None); // octets non UTF-8
        assert_eq!(basic_credentials(""), None);
    }
}
