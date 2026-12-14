//! Quelles adresses peut-on envoyer à un service de threat intel externe ?
//! Seulement les adresses publiques routables : une adresse interne n'a aucun
//! intérêt pour AbuseIPDB et révélerait la topologie du réseau à un tiers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))        // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)            // documentation 192.0.2.0/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)         // documentation 198.51.100.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)          // documentation 203.0.113.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))        // tests de performance 198.18.0.0/15
        || o[0] >= 240) // réservé 240.0.0.0/4
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00                          // adresses locales uniques fc00::/7
        || (s[0] & 0xffc0) == 0xfe80                          // lien local fe80::/10
        || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation 2001:db8::/32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_and_documentation_addresses_are_never_public() {
        for ip in [
            "10.0.0.1",
            "172.19.0.2",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.10",
            "198.51.100.23",
            "203.0.113.77",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::25",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} ne doit pas sortir");
        }
    }

    #[test]
    fn routable_addresses_are_public() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "185.220.101.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
