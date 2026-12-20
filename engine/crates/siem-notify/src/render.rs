//! Mise en forme des notifications : Discord (embed) et email (texte).
//!
//! Le contenu d'une alerte vient en partie de l'ATTAQUANT : nom d'utilisateur,
//! ligne de commande, User-Agent... Chaque valeur est donc échappée (pas
//! d'injection de mise en forme Markdown), débarrassée des caractères de
//! contrôle et tronquée aux limites de Discord. Les mentions (@everyone...)
//! sont en plus désactivées au niveau de l'API (allowed_mentions).

use crate::grouping::{Notification, NotificationKind};
use serde_json::{Value, json};
use siem_core::Level;

/// Limites de l'API Discord (caractères)
const TITLE_MAX: usize = 256;
const DESCRIPTION_MAX: usize = 4096;
const FIELD_VALUE_MAX: usize = 1024;

pub fn level_color(level: Level) -> u32 {
    match level {
        Level::Critical => 0x8B_0000,
        Level::High => 0xE7_4C3C,
        Level::Medium => 0xF3_9C12,
        Level::Low => 0x34_98DB,
        Level::Informational => 0x95_A5A6,
    }
}

fn level_marker(level: Level) -> &'static str {
    match level {
        Level::Critical | Level::High => "🟥",
        Level::Medium => "🟧",
        Level::Low | Level::Informational => "🟦",
    }
}

/// Échappe le Markdown de Discord et retire les caractères de contrôle.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() && c != '\n' {
            continue;
        }
        if matches!(
            c,
            '\\' | '*'
                | '_'
                | '~'
                | '`'
                | '|'
                | '>'
                | '#'
                | '['
                | ']'
                | '('
                | ')'
                | '-'
                | '@'
                | ':'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Tronque à `max` caractères (et non octets : l'UTF-8 peut faire plusieurs octets).
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

fn field(name: &str, value: String, inline: bool) -> Option<Value> {
    (!value.trim().is_empty()).then(
        || json!({"name": name, "value": truncate(&value, FIELD_VALUE_MAX), "inline": inline}),
    )
}

/// Tactiques et techniques ATT&CK sur une ligne : "Credential Access · T1110 Brute Force".
fn attack_line(n: &Notification) -> String {
    let t = &n.sample.threat;
    let tactics = t.tactic.name.join(", ");
    let techniques: Vec<String> = t
        .technique
        .subtechnique
        .id
        .iter()
        .zip(&t.technique.subtechnique.name)
        .map(|(id, name)| format!("{id} {name}"))
        .chain(
            t.technique
                .id
                .iter()
                .zip(&t.technique.name)
                .filter(|(id, _)| {
                    !t.technique
                        .subtechnique
                        .id
                        .iter()
                        .any(|s| s.starts_with(id.as_str()))
                })
                .map(|(id, name)| format!("{id} {name}")),
        )
        .collect();
    match (tactics.is_empty(), techniques.is_empty()) {
        (true, true) => String::new(),
        (false, true) => tactics,
        (true, false) => techniques.join(", "),
        (false, false) => format!("{tactics} · {}", techniques.join(", ")),
    }
}

pub fn discord_payload(n: &Notification, dashboards_url: &str) -> Value {
    let a = &n.sample;
    let title = truncate(
        &format!(
            "{} [{}] {}",
            level_marker(n.level),
            n.level.as_str().to_uppercase(),
            a.rule.name
        ),
        TITLE_MAX,
    );
    let description = match n.kind {
        NotificationKind::New => {
            let mut d = escape(&a.message);
            if n.count > 1 {
                d.push_str(&format!("\n\n**{} occurrences regroupées**", n.count));
            }
            d
        }
        NotificationKind::Update => format!(
            "**+{} nouvelle(s) occurrence(s)** ({} au total depuis {} UTC)\n{}",
            n.count,
            n.total,
            n.first_seen.format("%H:%M:%S"),
            escape(&a.message)
        ),
    };
    let user = a
        .user
        .as_ref()
        .and_then(|u| u.name.clone())
        .unwrap_or_default();
    let host = a
        .host
        .as_ref()
        .and_then(|h| h.name.clone())
        .unwrap_or_default();
    let src = a
        .source
        .as_ref()
        .and_then(|s| s.ip)
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    let intel: Vec<String> = a
        .threat
        .enrichments
        .iter()
        .map(|e| {
            format!(
                "{} : {} ({}){}",
                e.indicator.ip,
                e.indicator.provider,
                e.indicator.confidence,
                e.indicator
                    .description
                    .as_deref()
                    .map(|d| format!(" — {d}"))
                    .unwrap_or_default()
            )
        })
        .collect();
    let fields: Vec<Value> = [
        field("Entité", escape(&n.entity), true),
        field("Risque", format!("{}/100", n.max_risk), true),
        field(
            "Occurrences",
            format!("{} (total {})", n.count, n.total),
            true,
        ),
        field("ATT&CK", escape(&attack_line(n)), false),
        field("Hôte", escape(&host), true),
        field("Utilisateur", escape(&user), true),
        field("Source", escape(&src), true),
        field(
            "Commande",
            a.process
                .as_ref()
                .and_then(|p| p.command_line.as_deref())
                .map(|c| format!("`{}`", c.replace('`', "'")))
                .unwrap_or_default(),
            false,
        ),
        field("Threat intel", escape(&intel.join("\n")), false),
        field(
            "Pourquoi ce score",
            escape(&a.siem.risk_factors.join("\n")),
            false,
        ),
        field(
            "Période",
            format!(
                "{} → {} UTC",
                n.first_seen.format("%d/%m %H:%M:%S"),
                n.last_seen.format("%H:%M:%S")
            ),
            false,
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    json!({
        "username": "SIEM lab",
        // Aucune mention ne doit pinger qui que ce soit, quel que soit le contenu
        "allowed_mentions": {"parse": []},
        "embeds": [{
            "title": title,
            "url": format!("{}/app/dashboards#/view/siem-overview", dashboards_url.trim_end_matches('/')),
            "description": truncate(&description, DESCRIPTION_MAX),
            "color": level_color(n.level),
            "fields": fields,
            "timestamp": n.last_seen.to_rfc3339(),
            "footer": {"text": truncate(&format!("règle {} · alerte {}", a.rule.id, a.event.id), 2048)}
        }]
    })
}

/// Email : sujet + corps en texte brut (pas d'HTML : rien à échapper côté client).
pub fn email(n: &Notification, dashboards_url: &str) -> (String, String) {
    let a = &n.sample;
    let prefix = if n.kind == NotificationKind::Update {
        "[Mise à jour] "
    } else {
        ""
    };
    let subject: String = format!(
        "{prefix}[SIEM lab][{}] {} — {}",
        n.level.as_str().to_uppercase(),
        a.rule.name,
        n.entity
    )
    .chars()
    .filter(|c| !c.is_control())
    .take(200)
    .collect();
    let mut body = vec![
        a.message.clone(),
        String::new(),
        format!("Règle        : {} ({})", a.rule.name, a.rule.id),
        format!("Niveau       : {}   Risque : {}/100", n.level, n.max_risk),
        format!("Entité       : {}", n.entity),
        format!("Occurrences  : {} (total {})", n.count, n.total),
        format!(
            "Période      : {} -> {} UTC",
            n.first_seen.format("%d/%m/%Y %H:%M:%S"),
            n.last_seen.format("%H:%M:%S")
        ),
    ];
    let attack = attack_line(n);
    if !attack.is_empty() {
        body.push(format!("ATT&CK       : {attack}"));
    }
    for f in &a.siem.risk_factors {
        body.push(format!("  - {f}"));
    }
    body.push(String::new());
    body.push(format!(
        "Dashboards : {}/app/dashboards#/view/siem-overview",
        dashboards_url.trim_end_matches('/')
    ));
    body.push(format!("Alerte     : {}", a.event.id));
    (subject, body.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grouping::NotificationKind;
    use chrono::Utc;
    use serde_json::json;
    use siem_core::{Alert, EcsEvent, RuleMatch};

    fn notif(user: &str, cmd: &str) -> Notification {
        let raw = json!({"user": {"name": user}, "process": {"command_line": cmd}, "source": {"ip": "203.0.113.77"}, "host": {"name": "DC01"}});
        let m = RuleMatch {
            rule_id: "r1".into(),
            title: "Connexion réussie après un bruteforce".into(),
            description: None,
            level: Level::High,
            tags: vec!["attack.credential-access".into(), "attack.t1110".into()],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let mut a = Alert::from_match(
            &m,
            &EcsEvent::from_value(&raw).unwrap(),
            &raw,
            "1",
            Utc::now(),
        );
        a.event.risk_score = 95.0;
        a.siem.risk_factors = vec!["niveau high : +75".into()];
        Notification {
            kind: NotificationKind::New,
            entity: "source.ip=203.0.113.77".into(),
            count: 3,
            total: 3,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            level: Level::High,
            max_risk: 95.0,
            sample: a,
        }
    }

    #[test]
    fn discord_payload_is_complete_and_never_pings() {
        let p = discord_payload(&notif("alice", "id"), "http://localhost:5601");
        assert_eq!(p["allowed_mentions"]["parse"], json!([]));
        let e = &p["embeds"][0];
        assert_eq!(e["color"], 0xE7_4C3C);
        assert!(
            e["title"]
                .as_str()
                .unwrap()
                .contains("[HIGH] Connexion réussie après un bruteforce")
        );
        assert!(
            e["description"]
                .as_str()
                .unwrap()
                .contains("3 occurrences regroupées")
        );
        let names: Vec<&str> = e["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(
            names.contains(&"Risque")
                && names.contains(&"Pourquoi ce score")
                && names.contains(&"ATT&CK")
        );
        assert!(
            e["url"]
                .as_str()
                .unwrap()
                .ends_with("/app/dashboards#/view/siem-overview")
        );
    }

    #[test]
    fn attacker_controlled_values_are_neutralised() {
        // Nom d'utilisateur choisi par l'attaquant : mention, Markdown, caractère de contrôle
        let p = discord_payload(
            &notif("@everyone **PWNED** [lien](http://x)\u{0007}", "a`b"),
            "http://x",
        );
        let user = p["embeds"][0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "Utilisateur")
            .unwrap()["value"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(user.starts_with("\\@everyone \\*\\*PWNED"), "{user}");
        assert!(!user.contains('\u{0007}'));
        assert!(user.contains("\\[lien\\]\\(http\\:"), "{user}");
    }

    #[test]
    fn long_values_are_truncated_to_discord_limits() {
        let long = "A".repeat(5000);
        let p = discord_payload(&notif("u", &long), "http://x");
        for f in p["embeds"][0]["fields"].as_array().unwrap() {
            assert!(f["value"].as_str().unwrap().chars().count() <= FIELD_VALUE_MAX);
        }
        assert_eq!(
            truncate("éééé", 3),
            "éé…",
            "tronque en caractères, pas en octets"
        );
    }

    #[test]
    fn email_has_subject_and_readable_body() {
        let (subject, body) = email(&notif("alice", "id"), "http://localhost:5601");
        assert!(subject.starts_with(
            "[SIEM lab][HIGH] Connexion réussie après un bruteforce — source.ip=203.0.113.77"
        ));
        assert!(body.contains("Risque : 95/100"));
        assert!(body.contains("  - niveau high : +75"));
    }

    /// Lot 9 : masquage des champs sensibles avant envoi
    #[test]
    fn masked_notifications_hide_people_addresses_and_commands() {
        let m = crate::mask::Masker::parse("user.name,source.ip,process.command_line", "clé")
            .unwrap()
            .unwrap();
        let mut n = notif("alice.martin", "net user administrator S3cret!");
        m.apply(&mut n);
        let text = discord_payload(&n, "http://localhost:5601").to_string()
            + &email(&n, "http://localhost:5601").1;
        for secret in ["alice.martin", "203.0.113.77", "S3cret!"] {
            assert!(!text.contains(secret), "{secret} visible");
        }
        assert!(text.contains("user-") && text.contains("ip-") && text.contains("[masquée]"));
        // pseudonyme stable pour une même clé, différent pour une autre clé
        let mut again = notif("alice.martin", "x");
        m.apply(&mut again);
        assert_eq!(again.sample.user, n.sample.user);
        let other = crate::mask::Masker::parse("user.name", "autre")
            .unwrap()
            .unwrap();
        let mut o = notif("alice.martin", "x");
        other.apply(&mut o);
        assert_ne!(o.sample.user, n.sample.user);
        // aucun champ : pas de masquage ; champ inconnu : refusé
        assert!(crate::mask::Masker::parse("", "k").unwrap().is_none());
        assert!(crate::mask::Masker::parse("user.email", "k").is_err());
    }
}
