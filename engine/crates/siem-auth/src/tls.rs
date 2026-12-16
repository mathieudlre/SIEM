//! Serveur HTTPS à certificat client obligatoire (TLS mutuel), signé par la CA
//! du lab (ADR-0007). Utilisé par `lab-agent`.
//!
//! Deux contrôles successifs :
//! 1. pendant la poignée de main TLS : le client DOIT présenter un certificat
//!    signé par la CA du lab, valide, à usage « clientAuth » ([`server_config`]) ;
//! 2. après la poignée de main : ce certificat doit porter l'identité attendue
//!    dans son `subjectAltName` DNS ([`peer_is`]), par exemple `siem-soar`. Sans
//!    ce second contrôle, n'importe quel service du SIEM (moteur, Vector...)
//!    pourrait appeler l'agent avec son propre certificat.

use anyhow::{Context, Result};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ServerConfig, WebPkiClientVerifier};
use std::path::Path;
use std::sync::Arc;

/// Fournisseur cryptographique explicite (aws-lc) : ring est aussi présent dans le
/// workspace (async-nats), et rustls refuse alors de choisir seul.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Lit tous les certificats d'un fichier PEM.
pub fn certs_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .context("certificat PEM illisible")?;
    anyhow::ensure!(!certs.is_empty(), "aucun certificat dans le PEM");
    Ok(certs)
}

/// Configuration serveur : TLS 1.2+ ; certificat client obligatoire et signé par
/// `ca_pem`. Les arguments sont des contenus PEM (voir [`server_config_from_files`]).
pub fn server_config(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<ServerConfig> {
    let mut roots = RootCertStore::empty();
    for ca in certs_from_pem(ca_pem).context("CA")? {
        roots.add(ca).context("certificat de CA refusé")?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .context("vérificateur de certificats clients")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).context("clé privée PEM illisible")?;
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs_from_pem(cert_pem).context("certificat serveur")?, key)
        .context("certificat et clé du serveur incohérents")
}

/// [`server_config`] à partir de fichiers (montés depuis le volume `certs`).
pub fn server_config_from_files(ca: &Path, cert: &Path, key: &Path) -> Result<ServerConfig> {
    let read = |p: &Path| std::fs::read(p).with_context(|| format!("lecture de {}", p.display()));
    server_config(&read(ca)?, &read(cert)?, &read(key)?)
}

/// Vrai si le certificat du client (le premier de la chaîne présentée) porte
/// `name` dans son `subjectAltName` DNS. La chaîne a déjà été vérifiée pendant la
/// poignée de main ; on ne contrôle ici que l'identité.
pub fn peer_is(peer_certs: Option<&[CertificateDer<'_>]>, name: &str) -> bool {
    let Some(leaf) = peer_certs.and_then(|c| c.first()) else {
        return false;
    };
    let (Ok(cert), Ok(name)) = (
        webpki::EndEntityCert::try_from(leaf),
        ServerName::try_from(name),
    ) else {
        return false;
    };
    cert.verify_is_valid_for_subject_name(&name).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct Ca {
        pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    fn ca(name: &str) -> Ca {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Ca {
            pem: cert.pem(),
            issuer: Issuer::new(p, key),
        }
    }

    /// (certificat PEM, clé PEM) signés par `ca`, avec `dns` en subjectAltName
    fn leaf(ca: &Ca, dns: &str, eku: ExtendedKeyUsagePurpose) -> (String, String) {
        let mut p = CertificateParams::new(vec![dns.to_owned()]).unwrap();
        p.extended_key_usages = vec![eku];
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// Poignée de main complète en mémoire ; renvoie le résultat côté serveur
    /// (Ok(identité acceptée ?)) ou l'erreur TLS.
    async fn handshake(
        server: ServerConfig,
        lab_ca: &Ca,
        client_cert: Option<(String, String)>,
        expected: &str,
    ) -> std::result::Result<bool, String> {
        let mut roots = RootCertStore::empty();
        roots
            .add(certs_from_pem(lab_ca.pem.as_bytes()).unwrap()[0].clone())
            .unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let client = match client_cert {
            Some((c, k)) => builder
                .with_client_auth_cert(
                    certs_from_pem(c.as_bytes()).unwrap(),
                    PrivateKeyDer::from_pem_slice(k.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let connector = TlsConnector::from(Arc::new(client));
        let name = ServerName::try_from("victim-linux").unwrap();
        let client_side = tokio::spawn(async move {
            // TLS 1.3 : le refus du certificat client arrive après la fin de la poignée
            // de main côté client ; on écrit puis on lit pour le constater.
            let mut s = connector.connect(name, c_io).await.ok()?;
            s.write_all(b"ping").await.ok()?;
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.ok()
        });
        let accepted = acceptor.accept(s_io).await.map_err(|e| e.to_string());
        let result = match accepted {
            Ok(mut s) => {
                let ok = peer_is(s.get_ref().1.peer_certificates(), expected);
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
                s.write_all(b"pong").await.map_err(|e| e.to_string())?;
                Ok(ok)
            }
            Err(e) => Err(e),
        };
        let _ = client_side.await;
        result
    }

    fn agent_server(lab: &Ca) -> ServerConfig {
        let (c, k) = leaf(lab, "victim-linux", ExtendedKeyUsagePurpose::ServerAuth);
        server_config(lab.pem.as_bytes(), c.as_bytes(), k.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn requires_a_client_certificate_from_the_lab_ca_with_the_expected_name() {
        let lab = ca("SIEM lab CA (test)");
        let soar = leaf(&lab, "siem-soar", ExtendedKeyUsagePurpose::ClientAuth);
        // bon certificat, bonne identité
        assert_eq!(
            handshake(agent_server(&lab), &lab, Some(soar), "siem-soar").await,
            Ok(true)
        );
        // sans certificat client : refus pendant la poignée de main
        let err = handshake(agent_server(&lab), &lab, None, "siem-soar")
            .await
            .unwrap_err();
        assert!(err.contains("certificate"), "{err}");
        // certificat d'une autre autorité : refus pendant la poignée de main
        let other = ca("Autre CA");
        let foreign = leaf(&other, "siem-soar", ExtendedKeyUsagePurpose::ClientAuth);
        assert!(
            handshake(agent_server(&lab), &lab, Some(foreign), "siem-soar")
                .await
                .is_err()
        );
        // certificat du lab mais d'un autre service : TLS accepté, identité refusée
        let engine = leaf(&lab, "siem-engine", ExtendedKeyUsagePurpose::ClientAuth);
        assert_eq!(
            handshake(agent_server(&lab), &lab, Some(engine), "siem-soar").await,
            Ok(false)
        );
    }

    #[test]
    fn peer_is_without_certificate_or_with_garbage() {
        assert!(!peer_is(None, "siem-soar"));
        assert!(!peer_is(Some(&[]), "siem-soar"));
        let garbage = [CertificateDer::from(vec![1u8, 2, 3])];
        assert!(!peer_is(Some(&garbage), "siem-soar"));
    }

    #[test]
    fn invalid_pem_is_reported() {
        assert!(certs_from_pem(b"pas un certificat").is_err());
        let lab = ca("SIEM lab CA (test)");
        let (c, _) = leaf(&lab, "victim-linux", ExtendedKeyUsagePurpose::ServerAuth);
        let (_, other_key) = leaf(&lab, "victim-linux", ExtendedKeyUsagePurpose::ServerAuth);
        // clé qui ne correspond pas au certificat
        assert!(server_config(lab.pem.as_bytes(), c.as_bytes(), other_key.as_bytes()).is_err());
    }
}
