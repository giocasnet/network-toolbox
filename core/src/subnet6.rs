//! IPv6 subnet calculator.
//!
//! Counts can reach 2^128, which does not fit in `u128` nor in a JavaScript number: every count is
//! returned as a decimal string, and the UI formats it with `BigInt`.

use crate::{t, tf, Result};
use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

/// Subnets listed in the response at most (the total is in `sub_count`).
pub const MAX_ROWS: usize = 256;

/// Most reverse zones listed: a prefix not on a nibble boundary needs up to 8 of them.
const MAX_ZONES: usize = 8;

#[derive(Debug, Deserialize)]
pub struct Subnet6Req {
    pub cidr: String,
    /// Prefix of the subdivision: empty = automatic (next nibble boundary, up to /64), 0 = none.
    #[serde(default, deserialize_with = "crate::util::opt_u32")]
    pub split: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct Subnet6Result {
    pub version: u8,
    /// Network with prefix, compressed (`2001:db8::/48`).
    pub cidr: String,
    pub network: String,
    /// Network address with all 32 hex digits (`2001:0db8:0000:…`).
    pub expanded: String,
    pub prefix: u8,
    pub netmask: String,
    pub first: String,
    pub last: String,
    /// Address as written (without the zone, e.g. `%12`).
    pub host_ip: String,
    /// Number of addresses (decimal) and the same as a power of two.
    pub total: String,
    pub host_bits: u8,
    /// Number of /64 networks contained (decimal); absent for prefixes longer than /64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nets64: Option<String>,
    /// Address type, ready to show, and whether it is routed on the Internet.
    pub kind: String,
    pub global: bool,
    /// Reverse DNS zones (`ip6.arpa`) that cover the network.
    pub reverse_zones: Vec<String>,
    /// Number of zones (also those not listed).
    pub zone_count: u32,
    /// First `MAX_ROWS` subnets of the subdivision.
    pub subnets: Vec<Sub6Row>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_prefix: Option<u8>,
    /// Number of subnets of the subdivision (decimal, also those not listed); "0" without one.
    pub sub_count: String,
}

#[derive(Debug, Serialize)]
pub struct Sub6Row {
    pub cidr: String,
    pub first: String,
    pub last: String,
    /// Addresses (decimal).
    pub total: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nets64: Option<String>,
}

/// 2^n as a decimal string, also for n = 128 (which does not fit in `u128`).
pub fn pow2(n: u32) -> String {
    match n {
        0..=127 => (1u128 << n).to_string(),
        _ => "340282366920938463463374607431768211456".into(),
    }
}

/// All 8 groups with 4 digits.
pub fn expanded(ip: Ipv6Addr) -> String {
    ip.segments()
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Text of an address type: (Italian, English).
type Kind = (&'static str, &'static str);

/// Known ranges, most specific first. The bool says whether the range is routed on the Internet.
const RANGES: &[(&str, Kind, bool)] = &[
    (
        "::/128",
        ("Non specificato (::)", "Unspecified (::)"),
        false,
    ),
    ("::1/128", ("Loopback (::1)", "Loopback (::1)"), false),
    (
        "::ffff:0:0/96",
        ("IPv4 mappato in IPv6", "IPv4-mapped IPv6"),
        false,
    ),
    (
        "64:ff9b::/96",
        ("NAT64 (RFC 6052)", "NAT64 (RFC 6052)"),
        true,
    ),
    (
        "64:ff9b:1::/48",
        ("NAT64 locale (RFC 8215)", "Local NAT64 (RFC 8215)"),
        false,
    ),
    (
        "100::/64",
        ("Scarto (RFC 6666)", "Discard-only (RFC 6666)"),
        false,
    ),
    (
        "2001:db8::/32",
        ("Documentazione (RFC 3849)", "Documentation (RFC 3849)"),
        false,
    ),
    (
        "2001::/32",
        ("Teredo (RFC 4380)", "Teredo (RFC 4380)"),
        true,
    ),
    (
        "2001:2::/48",
        ("Benchmark (RFC 5180)", "Benchmarking (RFC 5180)"),
        false,
    ),
    (
        "3fff::/20",
        ("Documentazione (RFC 9637)", "Documentation (RFC 9637)"),
        false,
    ),
    ("2002::/16", ("6to4 (RFC 3056)", "6to4 (RFC 3056)"), true),
    (
        "2000::/3",
        ("Globale unicast (pubblica)", "Global unicast (public)"),
        true,
    ),
    (
        "fc00::/7",
        (
            "Unique local, ULA (privata, RFC 4193)",
            "Unique local, ULA (private, RFC 4193)",
        ),
        false,
    ),
    (
        "fe80::/10",
        ("Link-local (RFC 4291)", "Link-local (RFC 4291)"),
        false,
    ),
    (
        "fec0::/10",
        (
            "Site-local (deprecata, RFC 3879)",
            "Site-local (deprecated, RFC 3879)",
        ),
        false,
    ),
    ("ff00::/8", ("Multicast", "Multicast"), false),
];

/// Type of a network: the most specific known range that contains it whole.
fn kind(net: &Ipv6Net) -> (String, bool) {
    // the more specific ranges inside 2001::/32 and 2000::/3 come first in RANGES only by
    // prefix length: pick the longest range that contains the network
    let best = RANGES
        .iter()
        .filter_map(|(r, k, g)| {
            let r: Ipv6Net = r.parse().ok()?;
            r.contains(net).then_some((r.prefix_len(), k, *g))
        })
        .max_by_key(|(len, _, _)| *len);
    if let Some((_, k, g)) = best {
        let text = if crate::i18n::is_en() { k.1 } else { k.0 };
        return (text.to_string(), g);
    }
    // a network wider than a known range, or reserved space
    let wider = RANGES.iter().any(|(r, _, _)| {
        r.parse::<Ipv6Net>()
            .map(|r| net.contains(&r))
            .unwrap_or(false)
    });
    let text = if wider {
        t!(
            "Comprende più tipi di indirizzi",
            "Spans several address types"
        )
    } else {
        t!("Riservato (IETF)", "Reserved (IETF)")
    };
    (text.to_string(), false)
}

/// Reverse zones of a network: one per nibble boundary, or 2^(4 - prefix % 4) of them at the next
/// boundary (only the first `MAX_ZONES` are listed).
fn reverse_zones(net: &Ipv6Net) -> (Vec<String>, u32) {
    let p = net.prefix_len() as u32;
    let nibbles = p.div_ceil(4);
    let count = 1u32 << (nibbles * 4 - p);
    let base = u128::from(net.network());
    let zones = (0..count.min(MAX_ZONES as u32))
        .map(|i| {
            let v = base | (i as u128).checked_shl(128 - nibbles * 4).unwrap_or(0);
            let hex = format!("{v:032x}");
            let mut parts: Vec<String> = hex[..nibbles as usize]
                .chars()
                .rev()
                .map(String::from)
                .collect();
            parts.push("ip6.arpa".into());
            parts.join(".")
        })
        .collect();
    (zones, count)
}

/// `address/prefix` or `address prefix`, with an optional zone (`fe80::1%12/64`).
fn parse(cidr: &str) -> Result<(Ipv6Addr, u8)> {
    let parts: Vec<&str> = cidr
        .split(|c: char| c == '/' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let [addr, len] = parts[..] else {
        return Err(t!(
            "Formato non valido. Usa: indirizzo/prefisso (es: 2001:db8:abcd::/48)",
            "Invalid format. Use: address/prefix (e.g. 2001:db8:abcd::/48)"
        )
        .into());
    };
    let bare = addr.split('%').next().unwrap_or(addr);
    let host_ip: Ipv6Addr = bare.parse().map_err(|_| {
        if bare.parse::<std::net::Ipv4Addr>().is_ok() {
            tf!(
                "{addr} è un indirizzo IPv4: scegli IPv4 in alto",
                "{addr} is an IPv4 address: choose IPv4 at the top"
            )
        } else {
            tf!(
                "Indirizzo IPv6 non valido: {addr}",
                "Invalid IPv6 address: {addr}"
            )
        }
    })?;
    if len.contains(':') || len.contains('.') {
        return Err(t!(
            "In IPv6 si usa solo il prefisso (es: /64), non la maschera",
            "IPv6 uses only the prefix (e.g. /64), not a mask"
        )
        .into());
    }
    let p: u8 = len
        .parse()
        .map_err(|_| tf!("Prefisso non valido: {len}", "Invalid prefix: {len}"))?;
    if p > 128 {
        return Err(t!(
            "Il prefisso deve essere tra 0 e 128",
            "The prefix must be between 0 and 128"
        )
        .into());
    }
    Ok((host_ip, p))
}

fn nets64(prefix: u8) -> Option<String> {
    (prefix <= 64).then(|| pow2(64 - prefix as u32))
}

fn row(n: Ipv6Net) -> Sub6Row {
    Sub6Row {
        cidr: n.to_string(),
        first: n.network().to_string(),
        last: n.broadcast().to_string(),
        total: pow2(128 - n.prefix_len() as u32),
        nets64: nets64(n.prefix_len()),
    }
}

/// Automatic subdivision: the next nibble boundary, only for networks wider than /64.
pub fn auto_split(prefix: u8) -> Option<u8> {
    (prefix < 64).then(|| (prefix / 4 + 1) * 4)
}

pub fn run(req: Subnet6Req) -> Result<Subnet6Result> {
    let (host_ip, prefix) = parse(req.cidr.trim())?;
    let net = Ipv6Net::new(host_ip, prefix)
        .map_err(|_| {
            t!(
                "Il prefisso deve essere tra 0 e 128",
                "The prefix must be between 0 and 128"
            )
            .to_string()
        })?
        .trunc();
    let sub_prefix = match req.split {
        None => auto_split(prefix),
        Some(0) => None,
        Some(sp) if sp > prefix as u32 && sp <= 128 => Some(sp as u8),
        Some(sp) => {
            return Err(tf!(
                "Suddivisione non valida: /{sp} (da /{} a /128 per una /{prefix})",
                "Invalid subdivision: /{sp} (/{} to /128 for a /{prefix})",
                prefix as u32 + 1
            ))
        }
    };
    let (subnets, sub_count) = match sub_prefix {
        Some(sp) => (
            net.subnets(sp)
                .map(|s| s.take(MAX_ROWS).map(row).collect())
                .unwrap_or_default(),
            pow2((sp - prefix) as u32),
        ),
        None => (vec![], "0".into()),
    };
    let (kind, global) = kind(&net);
    let (reverse_zones, zone_count) = reverse_zones(&net);
    Ok(Subnet6Result {
        version: 6,
        cidr: net.to_string(),
        network: net.network().to_string(),
        expanded: expanded(net.network()),
        prefix,
        netmask: net.netmask().to_string(),
        first: net.network().to_string(),
        last: net.broadcast().to_string(),
        host_ip: host_ip.to_string(),
        total: pow2(128 - prefix as u32),
        host_bits: 128 - prefix,
        nets64: nets64(prefix),
        kind,
        global,
        reverse_zones,
        zone_count,
        subnets,
        sub_prefix,
        sub_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req(s: &str, split: Option<u32>) -> Subnet6Req {
        Subnet6Req {
            cidr: s.into(),
            split,
        }
    }
    fn c(s: &str) -> Subnet6Result {
        run(req(s, None)).unwrap()
    }

    #[test]
    fn calcoli() {
        let r = c("2001:db8:abcd:12::1/48");
        assert_eq!(r.cidr, "2001:db8:abcd::/48");
        assert_eq!(r.host_ip, "2001:db8:abcd:12::1");
        assert_eq!(r.expanded, "2001:0db8:abcd:0000:0000:0000:0000:0000");
        assert_eq!(r.netmask, "ffff:ffff:ffff::");
        assert_eq!(
            (r.first.as_str(), r.last.as_str()),
            ("2001:db8:abcd::", "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff")
        );
        assert_eq!(r.total, "1208925819614629174706176");
        assert_eq!(r.host_bits, 80);
        assert_eq!(r.nets64.as_deref(), Some("65536"));
        assert_eq!(r.kind, "Documentazione (RFC 3849)");
        assert!(!r.global);
        assert_eq!(r.reverse_zones, ["d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa"]);
        let r = c("2001:db8::/64");
        assert_eq!(r.total, "18446744073709551616");
        assert_eq!(r.nets64.as_deref(), Some("1"));
        let r = c("2001:db8::1/128");
        assert_eq!((r.total.as_str(), r.nets64), ("1", None));
        assert_eq!(r.first, r.last);
        assert_eq!(c("::/0").total, "340282366920938463463374607431768211456");
        assert_eq!(c("::/0").reverse_zones, ["ip6.arpa"]);
        // the zone of a link-local address is accepted and dropped
        let r = c("fe80::1%12/64");
        assert_eq!(
            (r.cidr.as_str(), r.host_ip.as_str()),
            ("fe80::/64", "fe80::1")
        );
    }

    #[test]
    fn tipi() {
        for (n, k, g) in [
            ("2a00:1450::/32", "Globale unicast (pubblica)", true),
            (
                "fd12:3456:789a::/48",
                "Unique local, ULA (privata, RFC 4193)",
                false,
            ),
            ("fe80::/64", "Link-local (RFC 4291)", false),
            ("fec0::/10", "Site-local (deprecata, RFC 3879)", false),
            ("ff02::1/128", "Multicast", false),
            ("::1/128", "Loopback (::1)", false),
            ("::/128", "Non specificato (::)", false),
            ("::ffff:192.0.2.1/128", "IPv4 mappato in IPv6", false),
            ("2001:0:4136::/48", "Teredo (RFC 4380)", true),
            ("2001:db8:1::/48", "Documentazione (RFC 3849)", false),
            ("3fff:1::/32", "Documentazione (RFC 9637)", false),
            ("2002:c000:0201::/48", "6to4 (RFC 3056)", true),
            ("64:ff9b::/96", "NAT64 (RFC 6052)", true),
            ("::/0", "Comprende più tipi di indirizzi", false),
            ("4000::/3", "Riservato (IETF)", false),
        ] {
            let r = c(n);
            assert_eq!((r.kind.as_str(), r.global), (k, g), "{n}");
        }
    }

    #[test]
    fn zone_inverse() {
        let r = c("2001:db8:abcd:1200::/56");
        assert_eq!(r.reverse_zones, ["2.1.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa"]);
        // /50: four zones at /52
        let r = c("2001:db8:abcd:4000::/50");
        assert_eq!(r.zone_count, 4);
        assert_eq!(
            r.reverse_zones,
            [
                "4.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa",
                "5.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa",
                "6.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa",
                "7.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa"
            ]
        );
        // /125: eight zones, the address ones
        let r = c("2001:db8::8/125");
        assert_eq!((r.zone_count, r.reverse_zones.len()), (8, 8));
        assert!(r.reverse_zones[7].starts_with("f.0.0.0."));
        // /1: eight zones, all listed
        assert_eq!(c("::/1").zone_count, 8);
    }

    #[test]
    fn suddivisione() {
        // automatic: next nibble
        let r = c("2001:db8:abcd::/48");
        assert_eq!((r.sub_prefix, r.sub_count.as_str()), (Some(52), "16"));
        assert_eq!(r.subnets.len(), 16);
        let s = &r.subnets[1];
        assert_eq!(s.cidr, "2001:db8:abcd:1000::/52");
        assert_eq!(
            (s.first.as_str(), s.last.as_str()),
            (
                "2001:db8:abcd:1000::",
                "2001:db8:abcd:1fff:ffff:ffff:ffff:ffff"
            )
        );
        assert_eq!(s.nets64.as_deref(), Some("4096"));
        assert_eq!(auto_split(50), Some(52));
        assert_eq!(auto_split(60), Some(64));
        // /64 and longer: no automatic subdivision
        let r = c("2001:db8::/64");
        assert_eq!(
            (r.sub_prefix, r.sub_count.as_str(), r.subnets.len()),
            (None, "0", 0)
        );
        // chosen prefix, many: only the first MAX_ROWS listed
        let r = run(req("2001:db8::/32", Some(64))).unwrap();
        assert_eq!(
            (r.sub_count.as_str(), r.subnets.len()),
            ("4294967296", MAX_ROWS)
        );
        assert_eq!(r.subnets[255].cidr, "2001:db8:0:ff::/64");
        let r = run(req("::/0", Some(128))).unwrap();
        assert_eq!(r.sub_count, "340282366920938463463374607431768211456");
        assert_eq!(r.subnets[2].total, "1");
        // /127 point-to-point
        let r = run(req("2001:db8::/126", Some(127))).unwrap();
        assert_eq!(r.subnets[1].cidr, "2001:db8::2/127");
        assert_eq!(r.subnets[1].total, "2");
        // none
        let r = run(req("2001:db8::/48", Some(0))).unwrap();
        assert_eq!((r.sub_prefix, r.subnets.len()), (None, 0));
        for sp in [48, 40, 129] {
            let e = run(req("2001:db8::/48", Some(sp))).unwrap_err();
            assert_eq!(
                e,
                format!("Suddivisione non valida: /{sp} (da /49 a /128 per una /48)")
            );
        }
        // from the UI: empty string = automatic, number as text
        let r: Subnet6Req = serde_json::from_str(r#"{"cidr":"2001:db8::/48","split":""}"#).unwrap();
        assert_eq!(run(r).unwrap().sub_prefix, Some(52));
        let r: Subnet6Req =
            serde_json::from_str(r#"{"cidr":"2001:db8::/48","split":"56"}"#).unwrap();
        assert_eq!(run(r).unwrap().sub_count, "256");
    }

    #[test]
    fn errori() {
        let e = |s: &str| run(req(s, None)).unwrap_err();
        assert!(e("2001:db8::").starts_with("Formato non valido. Usa: indirizzo/prefisso"));
        assert_eq!(e("2001:db8::/129"), "Il prefisso deve essere tra 0 e 128");
        assert_eq!(e("2001:db8::/x"), "Prefisso non valido: x");
        assert_eq!(e("2001:zz8::/48"), "Indirizzo IPv6 non valido: 2001:zz8::");
        assert_eq!(
            e("192.0.2.0/24"),
            "192.0.2.0 è un indirizzo IPv4: scegli IPv4 in alto"
        );
        assert_eq!(
            e("2001:db8:: ffff:ffff::"),
            "In IPv6 si usa solo il prefisso (es: /64), non la maschera"
        );
    }

    #[test]
    fn english_messages() {
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        let e = |s: &str| run(req(s, None)).unwrap_err();
        assert!(e("2001:db8::").starts_with("Invalid format. Use: address/prefix"));
        assert_eq!(e("2001:db8::/129"), "The prefix must be between 0 and 128");
        assert_eq!(e("2001:db8::/x"), "Invalid prefix: x");
        assert_eq!(
            e("192.0.2.0/24"),
            "192.0.2.0 is an IPv4 address: choose IPv4 at the top"
        );
        assert_eq!(
            e("2001:db8:: ffff::"),
            "IPv6 uses only the prefix (e.g. /64), not a mask"
        );
        let s = run(req("2001:db8::/48", Some(40))).unwrap_err();
        assert_eq!(s, "Invalid subdivision: /40 (/49 to /128 for a /48)");
        assert_eq!(c("fd00::/8").kind, "Unique local, ULA (private, RFC 4193)");
        assert_eq!(c("::/0").kind, "Spans several address types");
        assert_eq!(c("2001:db8::/32").kind, "Documentation (RFC 3849)");
        for t in [&s, &c("fd00::/8").kind] {
            assert!(!t.contains("Suddivisione") && !t.contains("privata"));
        }
    }
}
