//! Linux backend (development and tests): only the kernel ARP table, plus the
//! IPv6 addresses of this PC from `/proc/net/if_inet6`.

use super::{NState, OwnOrigin, OwnState, ProbeInfo, Raw, RawNeighbor, RawOwn};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

/// `/proc/net/if_inet6`: address, index, prefix length, scope, flags, name (hex fields).
pub(crate) fn parse_if_inet6(text: &str) -> (Vec<RawOwn>, HashMap<u32, String>) {
    let (mut own, mut names) = (vec![], HashMap::new());
    for l in text.lines() {
        let p: Vec<&str> = l.split_whitespace().collect();
        if p.len() < 6 || p[0].len() != 32 {
            continue;
        }
        let (Ok(a), Ok(idx), Ok(len), Ok(flags)) = (
            u128::from_str_radix(p[0], 16),
            u32::from_str_radix(p[1], 16),
            u8::from_str_radix(p[2], 16),
            u32::from_str_radix(p[4], 16),
        ) else {
            continue;
        };
        let ip = Ipv6Addr::from(a);
        // IFA_F_PERMANENT 0x80 (configured), DADFAILED 0x08, DEPRECATED 0x20, TENTATIVE 0x40, TEMPORARY 0x01
        let origin = if ip.segments()[0] & 0xffc0 == 0xfe80 {
            OwnOrigin::LinkLocal
        } else if flags & 0x80 != 0 {
            OwnOrigin::Manual
        } else {
            OwnOrigin::Slaac
        };
        let state = if flags & 0x08 != 0 {
            OwnState::Duplicate
        } else if flags & 0x40 != 0 {
            OwnState::Tentative
        } else if flags & 0x20 != 0 {
            OwnState::Deprecated
        } else {
            OwnState::Preferred
        };
        own.push(RawOwn {
            iface: idx,
            ip: IpAddr::V6(ip),
            prefix_len: len,
            origin,
            state,
            valid_s: None,
            preferred_s: None,
            temporary: flags & 0x01 != 0,
        });
        names.insert(idx, p[5].to_string());
    }
    (own, names)
}

pub fn read() -> Option<Raw> {
    let t = crate::icmp::neighbors_v4()?;
    let mut neighbors: Vec<RawNeighbor> = t
        .into_iter()
        .map(|(ip, mac)| RawNeighbor {
            ip: IpAddr::V4(ip),
            mac: Some(mac),
            state: NState::Reachable,
            iface: 0,
            is_router: false,
        })
        .collect();
    neighbors.sort_by_key(|n| n.ip);
    let (own, ifaces) = std::fs::read_to_string("/proc/net/if_inet6")
        .map(|t| parse_if_inet6(&t))
        .unwrap_or_default();
    Some(Raw {
        neighbors,
        own,
        ifaces,
        source: "linux-arp",
        notes: vec![crate::t!(
            "Su Linux si legge solo la tabella ARP IPv4.",
            "On Linux only the IPv4 ARP table is read."
        )
        .into()],
        ..Raw::default()
    })
}

pub fn probe() -> ProbeInfo {
    ProbeInfo {
        note: crate::t!(
            "L'echo a ff02::1 è disponibile solo su Windows.",
            "The ff02::1 echo is only available on Windows."
        )
        .into(),
        ..ProbeInfo::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indirizzi_ipv6_del_pc() {
        let t = "00000000000000000000000000000001 01 80 10 80       lo\n\
                 20010db8000100000000000000000084 02 40 00 00     eth0\n\
                 20010db80001000012345678abcdef01 02 40 00 21     eth0\n\
                 fe800000000000001c2d3e4ffe5a6b7c 02 40 20 80     eth0\n";
        let (own, names) = parse_if_inet6(t);
        assert_eq!(own.len(), 4);
        assert_eq!(names[&2], "eth0");
        assert_eq!(own[1].ip, "2001:db8:1::84".parse::<IpAddr>().unwrap());
        assert_eq!(
            (own[1].prefix_len, own[1].origin, own[1].state),
            (64, OwnOrigin::Slaac, OwnState::Preferred)
        );
        assert!(own[2].temporary && own[2].state == OwnState::Deprecated);
        assert_eq!(own[3].origin, OwnOrigin::LinkLocal);
    }
}
