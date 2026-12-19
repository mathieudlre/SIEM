//! Comptes nominatifs, rôles, sessions et limitation des essais (lot 4, ADR-0006).
//!
//! - Fichier d'utilisateurs YAML **hors git** (secret Docker `siem_users`) :
//!   mots de passe hachés en **Argon2id**, jetons d'API (pour `siemctl`)
//!   enregistrés par leur empreinte SHA-256 : un jeton est un secret aléatoire de
//!   256 bits, un hachage rapide suffit (contrairement à un mot de passe).
//! - Quatre rôles hiérarchiques : `viewer` < `analyst` < `responder` < `admin`.
//! - Sessions navigateur : jeton aléatoire, conservé côté serveur par son empreinte.
//! - Limitation des essais : verrouillage temporaire après des échecs répétés.
//!
//! ```yaml
//! users:
//!   - name: alice
//!     role: responder
//!     password_hash: "$argon2id$v=19$m=19456,t=2,p=1$..."
//!     api_token_sha256: "9f86d0..."   # facultatif (siemctl user add le génère)
//! ```

use anyhow::{Context, Result, bail};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Lire alertes, incidents, actions
    Viewer,
    /// + statut, assignation, commentaires (lots 6 et 7)
    Analyst,
    /// + approuver, refuser, défaire une action de réponse
    Responder,
    /// + configuration ; ne peut pas approuver seul une action sensible
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Responder => "responder",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "viewer" => Role::Viewer,
            "analyst" => Role::Analyst,
            "responder" => Role::Responder,
            "admin" => Role::Admin,
            _ => bail!("rôle inconnu : {s} (viewer, analyst, responder, admin)"),
        })
    }

    /// Vrai si ce rôle a au moins les droits de `needed`
    pub fn allows(self, needed: Role) -> bool {
        self >= needed
    }
}

/// Utilisateur authentifié : c'est cette identité, jamais un nom saisi, qui signe
/// les décisions et le journal d'audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub role: Role,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserEntry {
    pub name: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl UsersFile {
    pub fn parse(yaml: &str) -> Result<Self> {
        if yaml.trim().is_empty() {
            return Ok(UsersFile::default());
        }
        serde_saphyr::from_str(yaml).context("fichier d'utilisateurs invalide")
    }

    /// YAML du fichier. Les valeurs sont sûres à écrire telles quelles : noms
    /// validés, rôles fixes, hachés PHC et empreintes hexadécimales (ni `"` ni `\`).
    pub fn to_yaml(&self) -> Result<String> {
        let mut out = String::from(
            "# Comptes du SIEM (ADR-0006) : géré par « siemctl user », NE PAS versionner.\nusers:\n",
        );
        if self.users.is_empty() {
            return Ok(out.replace("users:\n", "users: []\n"));
        }
        for u in &self.users {
            let safe = |s: &str| !s.contains(['"', '\\', '\n']);
            if !valid_name(&u.name)
                || !u.password_hash.as_deref().is_none_or(safe)
                || !u.api_token_sha256.as_deref().is_none_or(safe)
            {
                bail!("valeur invalide pour le compte {:?}", u.name);
            }
            out.push_str(&format!(
                "  - name: {}\n    role: {}\n",
                u.name,
                u.role.as_str()
            ));
            if let Some(h) = &u.password_hash {
                out.push_str(&format!("    password_hash: \"{h}\"\n"));
            }
            if let Some(t) = &u.api_token_sha256 {
                out.push_str(&format!("    api_token_sha256: \"{t}\"\n"));
            }
            if u.disabled {
                out.push_str("    disabled: true\n");
            }
        }
        Ok(out)
    }
}

/// Nom de compte : lettres minuscules, chiffres, `.`, `_`, `-` ; 1 à 64 caractères.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

/// Haché Argon2id (paramètres par défaut de la crate : m=19 Mio, t=2, p=1,
/// recommandation OWASP), sel aléatoire, au format PHC.
pub fn hash_password(password: &str) -> Result<String> {
    if password.chars().count() < 12 {
        bail!("mot de passe trop court (12 caractères minimum)");
    }
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hachage Argon2id : {e}"))?
        .to_string())
}

/// Empreinte SHA-256 (hexadécimal) d'un jeton d'API ou de session
pub fn token_sha256(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Secret aléatoire de 256 bits, en hexadécimal, préfixé (repérable dans un
/// fichier ou un journal s'il fuit).
pub fn random_token(prefix: &str) -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("aléa système : {e}"))?;
    Ok(format!(
        "{prefix}{}",
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// Nouveau jeton d'API : (jeton à remettre une seule fois à l'utilisateur, empreinte à enregistrer)
pub fn new_api_token() -> Result<(String, String)> {
    let token = random_token("siem_")?;
    let sha = token_sha256(&token);
    Ok((token, sha))
}

/// Haché factice : vérifié quand le compte n'existe pas, pour que le temps de
/// réponse ne révèle pas quels comptes existent.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2llbS1sYWItZHVtbXk$6tqkI5U2kq6b3m3vRYIBNjcT0ApB6XbS7Bv6vjv3OMs";

pub struct Directory {
    users: HashMap<String, UserEntry>,
    /// empreinte du jeton -> nom
    tokens: HashMap<String, String>,
}

impl Directory {
    pub fn parse(yaml: &str) -> Result<Self> {
        let file = UsersFile::parse(yaml)?;
        let mut users = HashMap::new();
        let mut tokens = HashMap::new();
        for u in file.users {
            if !valid_name(&u.name) {
                bail!("nom de compte invalide : {:?}", u.name);
            }
            if let Some(h) = &u.password_hash {
                let parsed = PasswordHash::new(h)
                    .map_err(|e| anyhow::anyhow!("{} : haché illisible ({e})", u.name))?;
                if parsed.algorithm.as_str() != "argon2id" {
                    bail!("{} : seul Argon2id est accepté", u.name);
                }
            }
            if let Some(t) = &u.api_token_sha256 {
                if t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!(
                        "{} : api_token_sha256 doit faire 64 caractères hexadécimaux",
                        u.name
                    );
                }
                if tokens
                    .insert(t.to_ascii_lowercase(), u.name.clone())
                    .is_some()
                {
                    bail!("{} : jeton d'API déjà attribué", u.name);
                }
            }
            let name = u.name.clone();
            if users.insert(name.clone(), u).is_some() {
                bail!("compte en double : {name}");
            }
        }
        Ok(Directory { users, tokens })
    }

    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("lecture de {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    fn active(&self, name: &str) -> Option<&UserEntry> {
        self.users.get(name).filter(|u| !u.disabled)
    }

    /// Vérifie un mot de passe. Temps constant vis-à-vis de l'existence du compte.
    pub fn verify_password(&self, name: &str, password: &str) -> Option<User> {
        let entry = self.active(name);
        let hash = entry
            .and_then(|u| u.password_hash.as_deref())
            .unwrap_or(DUMMY_HASH);
        let ok = PasswordHash::new(hash).is_ok_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        });
        match (ok, entry) {
            (true, Some(u)) if u.password_hash.is_some() => Some(User {
                name: u.name.clone(),
                role: u.role,
            }),
            _ => None,
        }
    }

    /// Compte actif `name`, avec son rôle ACTUEL (une session ouverte avant une
    /// suppression ou un changement de rôle est réévaluée à chaque requête)
    pub fn find(&self, name: &str) -> Option<User> {
        self.active(name).map(|u| User {
            name: u.name.clone(),
            role: u.role,
        })
    }

    /// Identifie l'utilisateur d'un jeton d'API
    pub fn verify_token(&self, token: &str) -> Option<User> {
        let name = self.tokens.get(&token_sha256(token))?;
        self.active(name).map(|u| User {
            name: u.name.clone(),
            role: u.role,
        })
    }
}

/// Verrouillage temporaire après `max_failures` échecs en `window`.
/// Clés conseillées : `user:<nom>` et `ip:<adresse>`.
pub struct LoginLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    state: Mutex<HashMap<String, Attempts>>,
}

#[derive(Clone, Copy)]
struct Attempts {
    failures: u32,
    first: Instant,
    locked_until: Option<Instant>,
}

impl LoginLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        LoginLimiter {
            max_failures,
            window,
            lockout,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// `Err(durée restante)` si la clé est verrouillée
    pub fn check(&self, key: &str, now: Instant) -> std::result::Result<(), Duration> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match state.get(key).and_then(|a| a.locked_until) {
            Some(until) if until > now => Err(until - now),
            _ => Ok(()),
        }
    }

    /// Enregistre un échec ; renvoie vrai si la clé vient d'être verrouillée
    pub fn failure(&self, key: &str, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // ménage : la table ne grossit pas indéfiniment (clés choisies par l'attaquant)
        if state.len() > 10_000 {
            let window = self.window;
            state.retain(|_, a| {
                now.duration_since(a.first) < window || a.locked_until.is_some_and(|u| u > now)
            });
        }
        let a = state.entry(key.to_owned()).or_insert(Attempts {
            failures: 0,
            first: now,
            locked_until: None,
        });
        if a.locked_until.is_some_and(|u| u <= now) || now.duration_since(a.first) >= self.window {
            *a = Attempts {
                failures: 0,
                first: now,
                locked_until: None,
            };
        }
        a.failures += 1;
        if a.failures >= self.max_failures && a.locked_until.is_none() {
            a.locked_until = Some(now + self.lockout);
            return true;
        }
        false
    }

    pub fn success(&self, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

/// Sessions navigateur en mémoire : jeton aléatoire remis dans un cookie,
/// conservé côté serveur par son empreinte. Durée absolue `ttl`. Perdues au
/// redémarrage du service (il suffit de se reconnecter).
pub struct Sessions {
    ttl: Duration,
    map: Mutex<HashMap<String, (User, Instant)>>,
}

impl Sessions {
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn create(&self, user: User, now: Instant) -> Result<String> {
        let token = random_token("")?;
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, exp)| *exp > now);
        map.insert(token_sha256(&token), (user, now + self.ttl));
        Ok(token)
    }

    pub fn get(&self, token: &str, now: Instant) -> Option<User> {
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&token_sha256(token))
            .filter(|(_, exp)| *exp > now)
            .map(|(u, _)| u.clone())
    }

    pub fn remove(&self, token: &str) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token_sha256(token));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> (Directory, String) {
        let hash = hash_password("mot-de-passe-de-test").unwrap();
        let (token, sha) = new_api_token().unwrap();
        let yaml = format!(
            "users:\n  - name: alice\n    role: responder\n    password_hash: \"{hash}\"\n    api_token_sha256: \"{sha}\"\n  - name: victor\n    role: viewer\n    password_hash: \"{hash}\"\n  - name: ancien\n    role: admin\n    password_hash: \"{hash}\"\n    disabled: true\n"
        );
        (Directory::parse(&yaml).unwrap(), token)
    }

    #[test]
    fn users_file_round_trip() {
        let (token, sha) = new_api_token().unwrap();
        let file = UsersFile {
            users: vec![
                UserEntry {
                    name: "alice".into(),
                    role: Role::Responder,
                    password_hash: Some(hash_password("mot-de-passe-de-test").unwrap()),
                    api_token_sha256: Some(sha),
                    disabled: false,
                },
                UserEntry {
                    name: "bob".into(),
                    role: Role::Viewer,
                    password_hash: None,
                    api_token_sha256: None,
                    disabled: true,
                },
            ],
        };
        let yaml = file.to_yaml().unwrap();
        let d = Directory::parse(&yaml).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d.verify_token(&token).unwrap().name, "alice");
        assert!(d.verify_password("alice", "mot-de-passe-de-test").is_some());
        assert_eq!(UsersFile::parse(&yaml).unwrap().users.len(), 2);
        assert!(
            Directory::parse(&UsersFile::default().to_yaml().unwrap())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn roles_are_ordered() {
        assert!(Role::Admin.allows(Role::Responder));
        assert!(Role::Responder.allows(Role::Viewer));
        assert!(!Role::Viewer.allows(Role::Responder));
        assert!(!Role::Analyst.allows(Role::Responder));
        assert_eq!(Role::parse("responder").unwrap(), Role::Responder);
        assert!(Role::parse("root").is_err());
    }

    #[test]
    fn passwords_and_tokens() {
        let (d, token) = directory();
        assert_eq!(
            d.verify_password("alice", "mot-de-passe-de-test"),
            Some(User {
                name: "alice".into(),
                role: Role::Responder
            })
        );
        assert_eq!(d.verify_password("alice", "mauvais-mot-de-passe"), None);
        assert_eq!(d.verify_password("inconnu", "mot-de-passe-de-test"), None);
        // le haché factice (compte inconnu) est un haché Argon2id valide : même coût
        assert!(PasswordHash::new(DUMMY_HASH).is_ok());
        // compte désactivé
        assert_eq!(d.verify_password("ancien", "mot-de-passe-de-test"), None);
        assert_eq!(d.verify_token(&token).unwrap().name, "alice");
        assert_eq!(d.verify_token("siem_faux"), None);
        assert!(hash_password("court").is_err());
    }

    #[test]
    fn hashes_are_argon2id_and_salted() {
        let a = hash_password("mot-de-passe-de-test").unwrap();
        let b = hash_password("mot-de-passe-de-test").unwrap();
        assert!(a.starts_with("$argon2id$"));
        assert_ne!(a, b, "sel aléatoire");
    }

    #[test]
    fn invalid_files_are_refused() {
        assert!(Directory::parse("").unwrap().is_empty());
        assert!(Directory::parse("users: []").unwrap().is_empty());
        for bad in [
            "users:\n  - name: Alice\n    role: viewer\n",
            "users:\n  - name: a\n    role: root\n",
            "users:\n  - name: a\n    role: viewer\n    password_hash: md5\n",
            "users:\n  - name: a\n    role: viewer\n    api_token_sha256: abc\n",
            "users:\n  - name: a\n    role: viewer\n  - name: a\n    role: admin\n",
            "users:\n  - name: a\n    role: viewer\n    inconnu: 1\n",
        ] {
            assert!(Directory::parse(bad).is_err(), "{bad}");
        }
        // un haché bcrypt (ou autre) est refusé : Argon2id seulement
        let bcrypt = "users:\n  - name: a\n    role: viewer\n    password_hash: \"$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\"\n";
        assert!(Directory::parse(bcrypt).is_err());
    }

    #[test]
    fn limiter_locks_then_releases() {
        let l = LoginLimiter::new(3, Duration::from_secs(60), Duration::from_secs(300));
        let t0 = Instant::now();
        assert!(!l.failure("user:alice", t0));
        assert!(!l.failure("user:alice", t0));
        assert!(l.check("user:alice", t0).is_ok());
        assert!(l.failure("user:alice", t0), "3e échec : verrouillage");
        assert!(l.check("user:alice", t0 + Duration::from_secs(10)).is_err());
        assert!(
            l.check("user:bob", t0).is_ok(),
            "les autres clés ne sont pas touchées"
        );
        assert!(l.check("user:alice", t0 + Duration::from_secs(301)).is_ok());
        // échecs espacés de plus que la fenêtre : pas de verrouillage
        let l = LoginLimiter::new(2, Duration::from_secs(60), Duration::from_secs(300));
        l.failure("ip:x", t0);
        assert!(!l.failure("ip:x", t0 + Duration::from_secs(61)));
        // un succès remet le compteur à zéro
        l.success("ip:x");
        assert!(!l.failure("ip:x", t0 + Duration::from_secs(62)));
    }

    #[test]
    fn sessions_expire_and_can_be_removed() {
        let s = Sessions::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let u = User {
            name: "alice".into(),
            role: Role::Responder,
        };
        let tok = s.create(u.clone(), t0).unwrap();
        assert_eq!(tok.len(), 64);
        assert_eq!(s.get(&tok, t0), Some(u.clone()));
        assert_eq!(s.get(&tok, t0 + Duration::from_secs(61)), None);
        let tok = s.create(u, t0).unwrap();
        s.remove(&tok);
        assert_eq!(s.get(&tok, t0), None);
        assert_eq!(s.get("inconnu", t0), None);
    }
}
