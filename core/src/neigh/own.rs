//! Addresses of this PC, adapter by adapter: IPv4 and IPv6 with prefix length, kind,
//! origin (manual, DHCP, SLAAC, link-local) and lifetimes. Pure functions on the raw
//! reading (`RawOwn`), tested with fake readings; the reading itself is in the backends
//! (`GetUnicastIpAddressTable` on Windows, `/proc/net/if_inet6` on Linux).

use super::{fmt_mac, scope6};
use crate::http::analyze::{check, Check};
use crate::{t, tf};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnOrigin {
    Manual,
    Dhcp,
    /// IPv6 autoconfiguration from the prefix announced by a router.
    Slaac,
    /// fe80::/10 or 169.254.0.0/16 created by the system.
    LinkLocal,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnState {
    Preferred,
    /// Still valid, no longer used for new connections.
    Deprecated,
    /// Duplicate address detection in progress.
    Tentative,
    /// Duplicate address detection failed: another device uses it.
    Duplicate,
    Other,
}

#[derive(Debug, Clone)]
pub struct RawOwn {
    pub iface: u32,
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub origin: OwnOrigin,
    pub state: OwnState,
    /// Seconds; `None` = no expiry.
    pub valid_s: Option<u32>,
    pub preferred_s: Option<u32>,
    /// Temporary (privacy) address, if the system says so.
    pub temporary: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct OwnAddr {
    pub ip: String,
    pub prefix_len: u8,
    /// Network with the prefix: 2001:db8:1::/64, 192.0.2.0/24.
    pub network: String,
    /// "" for IPv4, otherwise as in the neighbours (link-local, unique local, global, other).
    pub scope: &'static str,
    /// manual, DHCP, DHCPv6, SLAAC, link-local, other.
    pub origin: &'static str,
    /// preferred, deprecated, tentative, duplicate, other.
    pub state: &'static str,
    pub valid_s: Option<u32>,
    pub preferred_s: Option<u32>,
    pub temporary: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct OwnIface {
    pub name: String,
    pub mac: String,
    pub v4: Vec<OwnAddr>,
    pub v6: Vec<OwnAddr>,
}

fn network(ip: IpAddr, len: u8) -> String {
    match ip {
        IpAddr::V4(a) => {
            let len = len.min(32);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            format!("{}/{len}", Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let len = len.min(128);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            format!("{}/{len}", Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

fn origin_name(o: OwnOrigin, v6: bool) -> &'static str {
    match (o, v6) {
        (OwnOrigin::Manual, _) => t!("manuale", "manual"),
        (OwnOrigin::Dhcp, false) => "DHCP",
        (OwnOrigin::Dhcp, true) => "DHCPv6",
        (OwnOrigin::Slaac, _) => "SLAAC",
        (OwnOrigin::LinkLocal, _) => "link-local",
        (OwnOrigin::Other, _) => t!("altro", "other"),
    }
}

fn state_name(s: OwnState) -> &'static str {
    match s {
        OwnState::Preferred => "preferred",
        OwnState::Deprecated => "deprecated",
        OwnState::Tentative => "tentative",
        OwnState::Duplicate => "duplicate",
        OwnState::Other => "other",
    }
}

/// Sort order of IPv6 addresses: global, unique local, link-local, other; deprecated last.
fn rank6(a: &OwnAddr) -> (u8, u8) {
    let s = match a.ip.parse::<Ipv6Addr>().map(|x| x.segments()[0]) {
        Ok(x) if x & 0xe000 == 0x2000 => 0,
        Ok(x) if x & 0xfe00 == 0xfc00 => 1,
        Ok(x) if x & 0xffc0 == 0xfe80 => 2,
        _ => 3,
    };
    (s, u8::from(a.state != "preferred"))
}

/// Groups the addresses by adapter. Loopback is left out.
pub fn build_own(
    own: &[RawOwn],
    names: &HashMap<u32, String>,
    macs: &HashMap<u32, [u8; 6]>,
) -> Vec<OwnIface> {
    let mut by: BTreeMap<String, OwnIface> = BTreeMap::new();
    for o in own {
        if o.ip.is_loopback() || o.ip.is_unspecified() {
            continue;
        }
        let name = names
            .get(&o.iface)
            .cloned()
            .unwrap_or_else(|| tf!("scheda {}", "adapter {}", o.iface));
        let e = by.entry(name.clone()).or_insert_with(|| OwnIface {
            name,
            mac: macs.get(&o.iface).map(|m| fmt_mac(*m)).unwrap_or_default(),
            v4: vec![],
            v6: vec![],
        });
        let a = OwnAddr {
            ip: o.ip.to_string(),
            prefix_len: o.prefix_len,
            network: network(o.ip, o.prefix_len),
            scope: match o.ip {
                IpAddr::V4(_) => "",
                IpAddr::V6(v) => scope6(&v),
            },
            origin: origin_name(o.origin, o.ip.is_ipv6()),
            state: state_name(o.state),
            valid_s: o.valid_s,
            preferred_s: o.preferred_s,
            temporary: o.temporary,
        };
        if o.ip.is_ipv4() {
            e.v4.push(a);
        } else {
            e.v6.push(a);
        }
    }
    let mut out: Vec<OwnIface> = by.into_values().collect();
    for i in &mut out {
        i.v4.sort_by_key(|a| a.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX));
        i.v6.sort_by(|a, b| rank6(a).cmp(&rank6(b)).then_with(|| a.ip.cmp(&b.ip)));
    }
    // adapters with a global IPv6 or an IPv4 first, then by name
    out.sort_by_key(|i| {
        (
            i.v6.iter().all(|a| rank6(a).0 != 0) && i.v4.is_empty(),
            i.name.clone(),
        )
    });
    out
}

/// Checks on the addresses of this PC.
pub fn own_checks(own: &[OwnIface], routers: usize) -> Vec<Check> {
    let mut v = vec![];
    if own.is_empty() {
        return v;
    }
    for i in own {
        for a in i.v4.iter().chain(&i.v6).filter(|a| a.state == "duplicate") {
            v.push(check(
                t!("Questo PC", "This PC"),
                "err",
                t!("Indirizzo duplicato", "Duplicate address"),
                tf!(
                    "{} su {}: un altro dispositivo usa lo stesso indirizzo",
                    "{} on {}: another device uses the same address",
                    a.ip,
                    i.name
                ),
            ));
        }
    }
    let global: Vec<&OwnAddr> = own
        .iter()
        .flat_map(|i| &i.v6)
        .filter(|a| rank6(a).0 == 0 && a.state == "preferred")
        .collect();
    if !global.is_empty() {
        v.push(check(
            t!("Questo PC", "This PC"),
            "ok",
            t!("IPv6 globale", "Global IPv6"),
            global
                .iter()
                .map(|a| format!("{} ({})", a.ip, a.origin))
                .collect::<Vec<_>>()
                .join(", "),
        ));
    } else if routers > 0 {
        v.push(check(
            t!("Questo PC", "This PC"),
            "warn",
            t!("IPv6 globale", "Global IPv6"),
            t!(
                "c'è un router IPv6 ma questo PC non ha un indirizzo globale: controlla il prefisso annunciato (flag A) o il DHCPv6",
                "there is an IPv6 router but this PC has no global address: check the announced prefix (A flag) or DHCPv6"
            ),
        ));
    } else {
        v.push(check(
            t!("Questo PC", "This PC"),
            "info",
            t!("IPv6 globale", "Global IPv6"),
            t!(
                "nessun indirizzo IPv6 globale: la rete usa solo IPv4 o solo indirizzi locali",
                "no global IPv6 address: the network uses only IPv4 or only local addresses"
            ),
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(iface: u32, ip: &str, len: u8, origin: OwnOrigin, state: OwnState) -> RawOwn {
        RawOwn {
            iface,
            ip: ip.parse().unwrap(),
            prefix_len: len,
            origin,
            state,
            valid_s: Some(86400),
            preferred_s: Some(14400),
            temporary: false,
        }
    }

    fn sample() -> Vec<RawOwn> {
        vec![
            o(
                4,
                "fe80::1c2d:3e4f:5a6b:7c8d",
                64,
                OwnOrigin::LinkLocal,
                OwnState::Preferred,
            ),
            o(
                4,
                "2001:db8:1:0:1c2d:3e4f:5a6b:7c8d",
                64,
                OwnOrigin::Slaac,
                OwnState::Preferred,
            ),
            o(
                4,
                "2001:db8:1:0:aaaa:bbbb:cccc:dddd",
                64,
                OwnOrigin::Slaac,
                OwnState::Deprecated,
            ),
            o(
                4,
                "fd00:12:34::84",
                64,
                OwnOrigin::Dhcp,
                OwnState::Preferred,
            ),
            o(4, "192.0.2.84", 24, OwnOrigin::Dhcp, OwnState::Preferred),
            o(1, "127.0.0.1", 8, OwnOrigin::Other, OwnState::Preferred),
            o(1, "::1", 128, OwnOrigin::Other, OwnState::Preferred),
            o(9, "fe80::9", 64, OwnOrigin::LinkLocal, OwnState::Preferred),
        ]
    }

    fn names() -> HashMap<u32, String> {
        HashMap::from([(4, "Ethernet".into()), (9, "VirtualBox".into())])
    }

    #[test]
    fn raggruppati_e_ordinati() {
        let macs = HashMap::from([(4, [0x3c, 0x52, 0x82, 0, 0, 2])]);
        let r = build_own(&sample(), &names(), &macs);
        // loopback left out; the adapter with addresses first
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].name, "Ethernet");
        assert_eq!(r[0].mac, "3c:52:82:00:00:02");
        assert_eq!(r[0].v4[0].network, "192.0.2.0/24");
        assert_eq!(r[0].v4[0].origin, "DHCP");
        let v6: Vec<&str> = r[0].v6.iter().map(|a| a.ip.as_str()).collect();
        assert_eq!(
            v6,
            [
                "2001:db8:1:0:1c2d:3e4f:5a6b:7c8d",
                "2001:db8:1:0:aaaa:bbbb:cccc:dddd",
                "fd00:12:34::84",
                "fe80::1c2d:3e4f:5a6b:7c8d"
            ]
        );
        assert_eq!(r[0].v6[0].network, "2001:db8:1::/64");
        assert_eq!(r[0].v6[0].origin, "SLAAC");
        assert_eq!(r[0].v6[1].state, "deprecated");
        assert_eq!(r[0].v6[2].origin, "DHCPv6");
        assert_eq!(r[0].v6[2].scope, "locale unica");
        assert_eq!(r[1].name, "VirtualBox");
        assert_eq!(r[1].mac, "");
    }

    #[test]
    fn controlli() {
        let r = build_own(&sample(), &names(), &HashMap::new());
        let c = own_checks(&r, 1);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].status, "ok");
        assert!(c[0]
            .detail
            .contains("2001:db8:1:0:1c2d:3e4f:5a6b:7c8d (SLAAC)"));
        // the deprecated address is not listed
        assert!(!c[0].detail.contains("aaaa"));
        // router present, no global address: warning
        let only_ll = vec![o(
            4,
            "fe80::1",
            64,
            OwnOrigin::LinkLocal,
            OwnState::Preferred,
        )];
        let c = own_checks(&build_own(&only_ll, &names(), &HashMap::new()), 1);
        assert_eq!(c[0].status, "warn");
        let c = own_checks(&build_own(&only_ll, &names(), &HashMap::new()), 0);
        assert_eq!(c[0].status, "info");
        let dup = vec![o(
            4,
            "2001:db8:1::5",
            64,
            OwnOrigin::Manual,
            OwnState::Duplicate,
        )];
        let c = own_checks(&build_own(&dup, &names(), &HashMap::new()), 0);
        assert_eq!(c[0].status, "err");
        assert!(c[0].detail.contains("2001:db8:1::5 su Ethernet"));
    }

    #[test]
    fn in_inglese() {
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        let dup = vec![
            o(
                4,
                "2001:db8:1::5",
                64,
                OwnOrigin::Manual,
                OwnState::Duplicate,
            ),
            o(4, "192.0.2.5", 24, OwnOrigin::Manual, OwnState::Preferred),
        ];
        let r = build_own(&dup, &names(), &HashMap::new());
        assert_eq!(r[0].v4[0].origin, "manual");
        let c = own_checks(&r, 0);
        assert!(c[0].detail.contains("another device") && !c[0].detail.contains("dispositivo"));
        assert_eq!(c[0].area, "This PC");
    }
}
