//! Opérations de réponse : validation stricte des entrées et construction des
//! commandes. Les commandes sont lancées SANS shell (arguments séparés) : une
//! entrée hostile ne peut pas injecter de commande.

use std::net::IpAddr;

/// Table et sets nftables gérés par le firewall du lab (lab/firewall/ruleset.nft).
pub const FW_TABLE: &str = "lab_fw";
pub const QUARANTINE_TABLE: &str = "lab_quarantine";
/// Port de l'API de l'agent (doit rester joignable pendant l'isolement)
pub const AGENT_PORT: u16 = 7070;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: &'static str,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl Cmd {
    fn new(program: &'static str, args: &[&str]) -> Self {
        Cmd {
            program,
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: None,
        }
    }
}

/// Nom de compte POSIX raisonnable : refuse tout ce qui pourrait passer pour
/// une option ("-r") ou contenir un séparateur.
pub fn validate_user(user: &str) -> Result<(), String> {
    let ok = !user.is_empty()
        && user.len() <= 32
        && user
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && user
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.'));
    if ok {
        Ok(())
    } else {
        Err(format!("nom de compte refusé : {user:?}"))
    }
}

pub fn validate_ip(ip: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("adresse IP invalide : {ip:?}"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err(format!("adresse non bloquable : {ip}"));
    }
    Ok(ip)
}

fn set_for(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "blocklist4"
    } else {
        "blocklist6"
    }
}

/// Ajoute l'IP à la liste de blocage, avec expiration automatique (timeout nftables).
pub fn block_ip(ip: IpAddr, duration_secs: u64) -> Cmd {
    let element = format!("{{ {ip} timeout {duration_secs}s }}");
    Cmd::new(
        "nft",
        &["add", "element", "inet", FW_TABLE, set_for(ip), &element],
    )
}

pub fn unblock_ip(ip: IpAddr) -> Cmd {
    let element = format!("{{ {ip} }}");
    Cmd::new(
        "nft",
        &["delete", "element", "inet", FW_TABLE, set_for(ip), &element],
    )
}

pub fn list_blocklist() -> Cmd {
    Cmd::new(
        "nft",
        &["-j", "list", "set", "inet", FW_TABLE, "blocklist4"],
    )
}

/// Verrouille le mot de passe (usermod -L) ; les sessions ouvertes sont tuées à part.
pub fn lock_user(user: &str) -> Cmd {
    Cmd::new("usermod", &["-L", "--", user])
}

pub fn unlock_user(user: &str) -> Cmd {
    Cmd::new("usermod", &["-U", "--", user])
}

pub fn kill_sessions(user: &str) -> Cmd {
    Cmd::new("pkill", &["-KILL", "-u", user])
}

/// Isolement réseau (quarantaine) : tout est refusé, sauf la boucle locale (DNS de
/// Docker), l'API de l'agent pour les adresses de gestion (le SOAR, pour pouvoir
/// lever l'isolement) et l'envoi des logs.
/// PAS de « ct state established accept » général : les sessions DÉJÀ OUVERTES de
/// l'attaquant (SSH...) doivent être coupées elles aussi, paquet par paquet.
/// Table séparée, priorité plus haute que lab_fw : elle s'applique en premier.
pub fn isolate(management: &[IpAddr], log_collectors: &[IpAddr]) -> Cmd {
    let mgmt = ip_set(management);
    let logs = ip_set(log_collectors);
    let ruleset = format!(
        "table inet {QUARANTINE_TABLE}\n\
         delete table inet {QUARANTINE_TABLE}\n\
         table inet {QUARANTINE_TABLE} {{\n\
         \x20 chain input {{\n\
         \x20   type filter hook input priority filter - 10; policy drop;\n\
         \x20   iif \"lo\" accept\n\
         \x20   ip saddr {mgmt} tcp dport {AGENT_PORT} accept\n\
         \x20   ip saddr {logs} ct state established,related accept\n\
         \x20   log group 1 prefix \"FW-QUARANTINE\" drop\n\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority filter - 10; policy drop;\n\
         \x20   oif \"lo\" accept\n\
         \x20   ip daddr {mgmt} tcp sport {AGENT_PORT} accept\n\
         \x20   ip daddr {logs} accept\n\
         \x20   log group 1 prefix \"FW-QUARANTINE\" drop\n\
         \x20 }}\n\
         }}\n"
    );
    Cmd {
        program: "nft",
        args: vec!["-f".into(), "-".into()],
        stdin: Some(ruleset),
    }
}

pub fn release() -> Cmd {
    Cmd::new("nft", &["delete", "table", "inet", QUARANTINE_TABLE])
}

fn ip_set(ips: &[IpAddr]) -> String {
    let v4: Vec<String> = ips
        .iter()
        .filter(|i| i.is_ipv4())
        .map(ToString::to_string)
        .collect();
    if v4.is_empty() {
        // ensemble vide impossible en nftables : adresse qui ne correspond à rien
        "{ 192.0.2.255 }".into()
    } else {
        format!("{{ {} }}", v4.join(", "))
    }
}

/// Trace de l'action dans le syslog de l'hôte : le SIEM voit aussi la réponse.
pub fn syslog(message: &str) -> Cmd {
    Cmd::new(
        "logger",
        &["-t", "lab-agent", "-p", "authpriv.notice", "--", message],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_account_names_are_refused() {
        for bad in [
            "",
            "-r",
            "root;rm -rf /",
            "a b",
            "Alice",
            "../etc",
            "x".repeat(40).as_str(),
            "$(id)",
        ] {
            assert!(validate_user(bad).is_err(), "{bad:?} aurait dû être refusé");
        }
        for good in ["alice", "svc-backup2", "_daemon", "dev.alice"] {
            assert!(validate_user(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn ip_validation_refuses_loopback_and_garbage() {
        assert!(validate_ip("203.0.113.77").is_ok());
        assert!(validate_ip("2001:db8::1").is_ok());
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "224.0.0.1",
            "1.2.3.4; flush ruleset",
            "{ 1.1.1.1 }",
        ] {
            assert!(validate_ip(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_are_argument_lists_not_shell_strings() {
        let c = block_ip("203.0.113.77".parse().unwrap(), 3600);
        assert_eq!(c.program, "nft");
        assert_eq!(
            c.args,
            [
                "add",
                "element",
                "inet",
                "lab_fw",
                "blocklist4",
                "{ 203.0.113.77 timeout 3600s }"
            ]
        );
        assert_eq!(
            unblock_ip("2001:db8::1".parse().unwrap()).args[4],
            "blocklist6"
        );
        // "--" : un nom commençant par "-" ne pourrait pas devenir une option
        assert_eq!(lock_user("alice").args, ["-L", "--", "alice"]);
    }

    #[test]
    fn quarantine_keeps_management_and_log_channels() {
        let c = isolate(
            &["172.19.0.9".parse().unwrap()],
            &["172.19.0.4".parse().unwrap()],
        );
        let rules = c.stdin.unwrap();
        assert!(rules.contains("policy drop"));
        assert!(rules.contains("ip saddr { 172.19.0.9 } tcp dport 7070 accept"));
        assert!(rules.contains("ip daddr { 172.19.0.4 } accept"));
        assert!(
            rules.contains("delete table inet lab_quarantine"),
            "idempotent : réappliquer remplace"
        );
        assert!(
            !rules.contains("\n    ct state established"),
            "aucune session existante ne survit à l'isolement"
        );
        assert!(
            rules.contains("ip daddr { 172.19.0.9 } tcp sport 7070 accept"),
            "réponses de l'agent au SOAR"
        );
    }
}
