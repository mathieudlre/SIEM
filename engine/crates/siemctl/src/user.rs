//! `siemctl user` : comptes nominatifs du SIEM (ADR-0006), dans le fichier
//! d'utilisateurs (`secrets/siem-users.yml`, hors git), lu par siem-soar.
//!
//! Le mot de passe est lu sans écho au terminal (ou dans SIEM_NEW_PASSWORD pour
//! les scripts) et n'est écrit que haché en Argon2id. Le jeton d'API n'est
//! affiché qu'une fois ; seul son SHA-256 est conservé.

use anyhow::{Context, Result, bail};
use siem_auth::users::{Role, UserEntry, UsersFile, hash_password, new_api_token, valid_name};
use std::path::Path;

fn read(path: &Path) -> Result<UsersFile> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "lecture de {} (le créer avec ./scripts/init_env.ps1)",
            path.display()
        )
    })?;
    UsersFile::parse(&text)
}

fn write(path: &Path, file: &UsersFile) -> Result<()> {
    std::fs::write(path, file.to_yaml()?).with_context(|| format!("écriture de {}", path.display()))
}

fn password() -> Result<String> {
    if let Ok(p) = std::env::var("SIEM_NEW_PASSWORD") {
        return Ok(p);
    }
    let p = rpassword::prompt_password("Mot de passe (12 caractères minimum) : ")?;
    let again = rpassword::prompt_password("Confirmation : ")?;
    if p != again {
        bail!("les deux saisies diffèrent");
    }
    Ok(p)
}

/// Crée le compte, ou le remplace (nouveau mot de passe, nouveau jeton, nouveau rôle).
pub fn add(path: &Path, name: &str, role: &str, with_token: bool) -> Result<()> {
    if !valid_name(name) {
        bail!("nom invalide : minuscules, chiffres, . _ - (64 caractères au plus)");
    }
    let role = Role::parse(role)?;
    let mut file = read(path)?;
    let hash = hash_password(&password()?)?;
    let token = if with_token {
        Some(new_api_token()?)
    } else {
        None
    };
    let entry = UserEntry {
        name: name.to_owned(),
        role,
        password_hash: Some(hash),
        api_token_sha256: token.as_ref().map(|(_, sha)| sha.clone()),
        disabled: false,
    };
    let replaced = file.users.iter().any(|u| u.name == name);
    file.users.retain(|u| u.name != name);
    file.users.push(entry);
    write(path, &file)?;
    eprintln!(
        "compte {name} ({}) {} ; siem-soar le prend en compte sous 10 s",
        role.as_str(),
        if replaced { "remplacé" } else { "créé" }
    );
    if let Some((t, _)) = token {
        eprintln!("jeton d'API (affiché une seule fois, à garder secret) :");
        println!("{t}");
    }
    Ok(())
}

pub fn remove(path: &Path, name: &str) -> Result<()> {
    let mut file = read(path)?;
    let before = file.users.len();
    file.users.retain(|u| u.name != name);
    if file.users.len() == before {
        bail!("compte inconnu : {name}");
    }
    write(path, &file)?;
    eprintln!("compte {name} supprimé ; ses sessions et son jeton sont refusés sous 10 s");
    Ok(())
}

pub fn list(path: &Path) -> Result<()> {
    let file = read(path)?;
    if file.users.is_empty() {
        println!("aucun compte");
    }
    for u in &file.users {
        println!(
            "{:<24} {:<10} mot de passe : {:<3} jeton : {:<3}{}",
            u.name,
            u.role.as_str(),
            if u.password_hash.is_some() {
                "oui"
            } else {
                "non"
            },
            if u.api_token_sha256.is_some() {
                "oui"
            } else {
                "non"
            },
            if u.disabled { "  (désactivé)" } else { "" }
        );
    }
    Ok(())
}
