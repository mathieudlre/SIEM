//! Porte d'entrée commune des services web du SIEM (siem-soar, siem-api) :
//! annuaire relu à chaud, sessions, limitation des essais, identification d'une
//! requête par jeton d'API ou cookie de session. Sans dépendance au framework
//! web : chaque service fait le lien avec ses en-têtes et son journal d'audit.

use crate::users::{Directory, LoginLimiter, Sessions, User};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Nom du cookie de session
pub const COOKIE: &str = "siem_session";
/// Cookie qui efface la session côté navigateur
pub const CLEAR_COOKIE: &str = "siem_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";

pub struct Gate {
    directory: RwLock<Arc<Directory>>,
    pub sessions: Sessions,
    pub limiter: LoginLimiter,
}

/// Issue d'une tentative de connexion
#[derive(Debug)]
pub enum Login {
    /// Compte ou adresse verrouillés : aucune vérification faite
    Locked,
    /// Identifiants refusés ; `locked_now` : ce refus déclenche le verrouillage
    Refused { locked_now: bool },
    /// Session ouverte : cookie à poser
    Opened { user: User, cookie: String },
}

/// Nom de compte tel qu'il sera journalisé : borné, minuscules, caractères sûrs
pub fn clean_name(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Jeton de session lu dans un ou plusieurs en-têtes `Cookie`
pub fn session_token<'a>(cookie_headers: impl IntoIterator<Item = &'a str>) -> Option<String> {
    cookie_headers
        .into_iter()
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            c.trim()
                .strip_prefix(&format!("{COOKIE}="))
                .map(str::to_owned)
        })
        .filter(|t| !t.is_empty())
}

impl Gate {
    /// 8 h de session ; 5 échecs en 15 min verrouillent 15 min (compte et adresse)
    pub fn new(directory: Directory) -> Self {
        Gate {
            directory: RwLock::new(Arc::new(directory)),
            sessions: Sessions::new(Duration::from_secs(8 * 3600)),
            limiter: LoginLimiter::new(5, Duration::from_secs(900), Duration::from_secs(900)),
        }
    }

    pub fn directory(&self) -> Arc<Directory> {
        self.directory
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn replace_directory(&self, d: Directory) {
        *self.directory.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(d);
    }

    /// Identité d'une requête : jeton d'API (`Authorization: Bearer`) ou cookie
    /// de session. Pour une session, le compte est relu dans l'annuaire : une
    /// suppression ou un changement de rôle s'applique aussitôt.
    pub fn identify<'a>(
        &self,
        authorization: Option<&str>,
        cookie_headers: impl IntoIterator<Item = &'a str>,
    ) -> Option<User> {
        if let Some(token) = authorization.and_then(|a| a.strip_prefix("Bearer ")) {
            return self.directory().verify_token(token.trim());
        }
        let user =
            session_token(cookie_headers).and_then(|t| self.sessions.get(&t, Instant::now()))?;
        self.directory().find(&user.name)
    }

    /// Ferme la session désignée par les cookies ; renvoie son utilisateur
    pub fn logout<'a>(&self, cookie_headers: impl IntoIterator<Item = &'a str>) -> Option<User> {
        let token = session_token(cookie_headers)?;
        let user = self.sessions.get(&token, Instant::now());
        self.sessions.remove(&token);
        user
    }

    /// Tentative de connexion. Argon2id est volontairement coûteux : appeler
    /// depuis `spawn_blocking` dans un service asynchrone.
    pub fn login(&self, name: &str, password: &str, source: &str) -> Login {
        let now = Instant::now();
        let (user_key, ip_key) = (format!("user:{name}"), format!("ip:{source}"));
        if self.limiter.check(&user_key, now).is_err() || self.limiter.check(&ip_key, now).is_err()
        {
            return Login::Locked;
        }
        let Some(user) = self.directory().verify_password(name, password) else {
            let locked_now =
                self.limiter.failure(&user_key, now) | self.limiter.failure(&ip_key, now);
            if locked_now {
                warn!(user = %name, source, "connexion : verrouillage après des échecs répétés");
            }
            return Login::Refused { locked_now };
        };
        self.limiter.success(&user_key);
        match self.sessions.create(user.clone(), now) {
            Ok(token) => {
                info!(user = %user.name, role = user.role.as_str(), "connexion");
                Login::Opened {
                    cookie: format!(
                        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
                        self.sessions.ttl().as_secs()
                    ),
                    user,
                }
            }
            Err(e) => {
                error!("session : {e:#}");
                Login::Refused { locked_now: false }
            }
        }
    }
}

/// Fichier d'utilisateurs ; absent ou invalide : aucun compte actif
pub fn load_users(path: &Path) -> Directory {
    match Directory::load(path) {
        Ok(d) => {
            if d.is_empty() {
                warn!(file = %path.display(), "aucun compte : créer des comptes avec « siemctl user add »");
            } else {
                info!(file = %path.display(), comptes = d.len(), "comptes chargés");
            }
            d
        }
        Err(e) => {
            error!("fichier d'utilisateurs : {e:#} ; aucun compte actif");
            Directory::parse("").expect("annuaire vide")
        }
    }
}

/// Relit le fichier d'utilisateurs quand il change (toutes les 10 s)
pub async fn watch_users(path: PathBuf, gate: Arc<Gate>) {
    let stamp = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut last = stamp(&path);
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        let now = stamp(&path);
        if now != last {
            last = now;
            gate.replace_directory(load_users(&path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::{Role, hash_password, new_api_token};

    fn gate() -> (Gate, String) {
        let h = hash_password("mot-de-passe-de-test").unwrap();
        let (t, sha) = new_api_token().unwrap();
        let yaml = format!(
            "users:\n  - name: rita\n    role: responder\n    password_hash: \"{h}\"\n    api_token_sha256: \"{sha}\"\n"
        );
        (Gate::new(Directory::parse(&yaml).unwrap()), t)
    }

    #[test]
    fn cookie_parsing_and_name_cleaning() {
        assert_eq!(
            session_token(["a=1; siem_session=abc ; b=2"]),
            Some("abc".into())
        );
        assert_eq!(
            session_token(["x=1", "siem_session=def"]),
            Some("def".into())
        );
        assert_eq!(session_token(["siem_session="]), None);
        assert_eq!(session_token(Vec::<&str>::new()), None);
        assert_eq!(clean_name("  Rita<script> "), "ritascript");
        assert_eq!(clean_name(&"a".repeat(100)).len(), 64);
    }

    #[test]
    fn login_session_identify_logout() {
        let (g, token) = gate();
        assert!(matches!(
            g.login("rita", "faux", "10.0.0.1"),
            Login::Refused { locked_now: false }
        ));
        let Login::Opened { user, cookie } = g.login("rita", "mot-de-passe-de-test", "10.0.0.1")
        else {
            panic!("connexion refusée")
        };
        assert_eq!(user.role, Role::Responder);
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        let pair = cookie.split(';').next().unwrap();
        assert_eq!(g.identify(None, [pair]).unwrap().name, "rita");
        assert_eq!(
            g.identify(Some(&format!("Bearer {token}")), [])
                .unwrap()
                .name,
            "rita"
        );
        assert_eq!(
            g.identify(Some("Bearer siem_faux"), [pair]),
            None,
            "un Bearer faux ne retombe pas sur le cookie"
        );
        // compte retiré de l'annuaire : la session ne vaut plus rien
        g.replace_directory(Directory::parse("").unwrap());
        assert_eq!(g.identify(None, [pair]), None);
        assert_eq!(g.logout([pair]).unwrap().name, "rita");
    }

    #[test]
    fn repeated_failures_lock() {
        let (g, _) = gate();
        for _ in 0..5 {
            g.login("rita", "faux", "10.0.0.2");
        }
        assert!(matches!(
            g.login("rita", "mot-de-passe-de-test", "10.0.0.3"),
            Login::Locked
        ));
    }
}
