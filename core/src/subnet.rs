//! IPv4 subnet calculator.

use crate::{t, tf, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Subnets listed in the response at most (the total is in `sub_count`).
pub const MAX_ROWS: usize = 256;

#[derive(Debug, Deserialize)]
pub struct SubnetReq {
    pub cidr: String,
    /// Prefix of the subdivision: empty = automatic (prefix + 2, up to /30), 0 = none.
    #[serde(default, deserialize_with = "crate::util::opt_u32")]
    pub split: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct SubnetResult {
    pub network: String,
    pub broadcast: String,
    pub netmask: String,
    pub wildcard: String,
    pub prefix: u8,
    pub total_hosts: u64,
    pub usable_hosts: u64,
    pub first_host: String,
    pub last_host: String,
    pub host_ip: String,
    pub is_private: bool,
    pub version: u8,
    pub cidr: String,
    /// First `MAX_ROWS` subnets of the subdivision.
    pub subnets: Vec<SubRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_prefix: Option<u8>,
    /// Number of subnets of the subdivision (also those not listed).
    pub sub_count: u64,
}

#[derive(Debug, Serialize)]
pub struct SubRow {
    pub cidr: String,
    pub first_host: String,
    pub last_host: String,
    pub broadcast: String,
    pub usable_hosts: u64,
}

fn private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (o[0] == 100 && (64..128).contains(&o[1]))
}

/// First host, last host and usable hosts (/31 and /32 have no network and broadcast).
fn hosts(net: &Ipv4Net) -> (Ipv4Addr, Ipv4Addr, u64) {
    let total = 1u64 << (32 - net.prefix_len() as u32);
    if net.prefix_len() >= 31 {
        (net.network(), net.broadcast(), total)
    } else {
        (
            Ipv4Addr::from(u32::from(net.network()) + 1),
            Ipv4Addr::from(u32::from(net.broadcast()) - 1),
            total - 2,
        )
    }
}

/// `address/prefix`, `address/mask` or `address mask`: address as written and prefix.
fn parse(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let parts: Vec<&str> = cidr
        .split(|c: char| c == '/' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let [addr, len] = parts[..] else {
        return Err(t!(
            "Formato non valido. Usa: IP/prefisso o IP maschera (es: 192.0.2.0/24 o 192.0.2.0 255.255.255.0)",
            "Invalid format. Use: IP/prefix or IP mask (e.g. 192.0.2.0/24 or 192.0.2.0 255.255.255.0)"
        )
        .into());
    };
    let host_ip: Ipv4Addr = addr
        .parse()
        .map_err(|_| tf!("Indirizzo non valido: {addr}", "Invalid address: {addr}"))?;
    if len.contains('.') {
        let m: Ipv4Addr = len
            .parse()
            .map_err(|_| tf!("Maschera non valida: {len}", "Invalid mask: {len}"))?;
        let p = crate::sweep::mask_prefix(m).ok_or_else(|| {
            tf!(
                "Maschera non valida: {len} (i bit a 1 devono essere contigui, es. 255.255.255.0 o 255.255.252.0)",
                "Invalid mask: {len} (the 1 bits must be contiguous, e.g. 255.255.255.0 or 255.255.252.0)"
            )
        })?;
        return Ok((host_ip, p));
    }
    let p: u8 = len
        .parse()
        .map_err(|_| tf!("Prefisso non valido: {len}", "Invalid prefix: {len}"))?;
    if p > 32 {
        return Err(t!(
            "Il prefisso deve essere tra 0 e 32",
            "The prefix must be between 0 and 32"
        )
        .into());
    }
    Ok((host_ip, p))
}

fn row(n: Ipv4Net) -> SubRow {
    let (first, last, usable) = hosts(&n);
    SubRow {
        cidr: n.to_string(),
        first_host: first.to_string(),
        last_host: last.to_string(),
        broadcast: n.broadcast().to_string(),
        usable_hosts: usable,
    }
}

pub fn run(req: SubnetReq) -> Result<SubnetResult> {
    let (host_ip, prefix) = parse(req.cidr.trim())?;
    let net = Ipv4Net::new(host_ip, prefix)
        .map_err(|_| {
            t!(
                "Il prefisso deve essere tra 0 e 32",
                "The prefix must be between 0 and 32"
            )
            .to_string()
        })?
        .trunc();

    let total = 1u64 << (32 - prefix as u32);
    let (first, last, usable) = hosts(&net);
    let sub_prefix = match req.split {
        None if prefix < 30 => Some((prefix + 2).min(30)),
        None | Some(0) => None,
        Some(sp) if sp > prefix as u32 && sp <= 32 => Some(sp as u8),
        Some(sp) => {
            return Err(tf!(
                "Suddivisione non valida: /{sp} (da /{} a /32 per una /{prefix})",
                "Invalid subdivision: /{sp} (/{} to /32 for a /{prefix})",
                prefix as u32 + 1
            ))
        }
    };
    let (subnets, sub_count) = match sub_prefix {
        Some(sp) => (
            net.subnets(sp)
                .map(|s| s.take(MAX_ROWS).map(row).collect())
                .unwrap_or_default(),
            1u64 << (sp - prefix),
        ),
        None => (vec![], 0),
    };

    Ok(SubnetResult {
        network: net.network().to_string(),
        broadcast: net.broadcast().to_string(),
        netmask: net.netmask().to_string(),
        wildcard: net.hostmask().to_string(),
        prefix,
        total_hosts: total,
        usable_hosts: usable,
        first_host: first.to_string(),
        last_host: last.to_string(),
        host_ip: host_ip.to_string(),
        is_private: private(net.network()),
        version: 4,
        cidr: net.to_string(),
        subnets,
        sub_prefix,
        sub_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req(s: &str, split: Option<u32>) -> SubnetReq {
        SubnetReq {
            cidr: s.into(),
            split,
        }
    }
    fn c(s: &str) -> SubnetResult {
        run(req(s, None)).unwrap()
    }

    #[test]
    fn calcoli() {
        let r = c("172.16.24.0/21");
        assert_eq!(
            (r.network.as_str(), r.broadcast.as_str()),
            ("172.16.24.0", "172.16.31.255")
        );
        assert_eq!(r.usable_hosts, 2046);
        assert_eq!(r.wildcard, "0.0.7.255");
        assert_eq!((r.subnets.len(), r.sub_count), (4, 4));
        assert_eq!(r.sub_prefix, Some(23));
        let s = &r.subnets[1];
        assert_eq!(s.cidr, "172.16.26.0/23");
        assert_eq!(
            (s.first_host.as_str(), s.last_host.as_str()),
            ("172.16.26.1", "172.16.27.254")
        );
        assert_eq!(
            (s.broadcast.as_str(), s.usable_hosts),
            ("172.16.27.255", 510)
        );
        assert!(r.is_private);
        let r = c("192.0.2.130/24");
        assert_eq!(r.cidr, "192.0.2.0/24");
        assert_eq!(r.host_ip, "192.0.2.130");
        assert_eq!(
            (r.first_host.as_str(), r.last_host.as_str()),
            ("192.0.2.1", "192.0.2.254")
        );
        let r = c("10.0.0.1/31");
        assert_eq!(r.usable_hosts, 2);
        assert_eq!((r.subnets.len(), r.sub_prefix, r.sub_count), (0, None, 0));
        let r = c("8.8.8.8/32");
        assert_eq!((r.usable_hosts, r.is_private), (1, false));
        assert_eq!(c("0.0.0.0/0").total_hosts, 1 << 32);
        assert!(run(req("172.16.24.0", None)).is_err());
        assert!(run(req("172.16.24.0/33", None)).is_err());
    }

    #[test]
    fn maschera() {
        for s in [
            "172.16.24.10 255.255.252.0",
            "172.16.24.10/255.255.252.0",
            "  172.16.24.10   255.255.252.0 ",
            "172.16.24.10 / 22",
        ] {
            let r = c(s);
            assert_eq!((r.cidr.as_str(), r.prefix), ("172.16.24.0/22", 22), "{s}");
            assert_eq!(r.host_ip, "172.16.24.10");
        }
        assert_eq!(c("192.0.2.1 255.255.255.255").prefix, 32);
        assert_eq!(c("192.0.2.1 0.0.0.0").prefix, 0);
        let e = run(req("172.16.24.0 255.255.25.0", None)).unwrap_err();
        assert!(
            e.starts_with("Maschera non valida: 255.255.25.0 (i bit"),
            "{e}"
        );
        let e = run(req("172.16.24.0 255.255.256.0", None)).unwrap_err();
        assert_eq!(e, "Maschera non valida: 255.255.256.0");
        assert!(run(req("172.16.24.0 255.255.255.0 x", None)).is_err());
    }

    #[test]
    fn suddivisione() {
        // chosen prefix
        let r = run(req("172.16.24.0/22", Some(24))).unwrap();
        assert_eq!(
            (r.sub_prefix, r.sub_count, r.subnets.len()),
            (Some(24), 4, 4)
        );
        assert_eq!(r.subnets[3].cidr, "172.16.27.0/24");
        assert_eq!(r.subnets[3].usable_hosts, 254);
        // none
        let r = run(req("172.16.24.0/22", Some(0))).unwrap();
        assert_eq!((r.sub_prefix, r.sub_count, r.subnets.len()), (None, 0, 0));
        // many: only the first MAX_ROWS are listed
        let r = run(req("10.0.0.0/8", Some(24))).unwrap();
        assert_eq!((r.sub_count, r.subnets.len()), (65536, MAX_ROWS));
        assert_eq!(r.subnets[255].cidr, "10.0.255.0/24");
        // /31 and /32 inside: no network and broadcast
        let r = run(req("192.0.2.0/30", Some(31))).unwrap();
        assert_eq!(r.subnets[1].first_host, "192.0.2.2");
        assert_eq!(r.subnets[1].usable_hosts, 2);
        let r = run(req("192.0.2.0/30", Some(32))).unwrap();
        assert_eq!((r.sub_count, r.subnets[3].usable_hosts), (4, 1));
        // the split must be longer than the prefix and at most 32
        for sp in [22, 20, 33] {
            let e = run(req("172.16.24.0/22", Some(sp))).unwrap_err();
            assert_eq!(
                e,
                format!("Suddivisione non valida: /{sp} (da /23 a /32 per una /22)")
            );
        }
        // from the UI: empty string = automatic, number as text
        let r: SubnetReq = serde_json::from_str(r#"{"cidr":"172.16.24.0/22","split":""}"#).unwrap();
        assert_eq!(run(r).unwrap().sub_prefix, Some(24));
        let r: SubnetReq =
            serde_json::from_str(r#"{"cidr":"172.16.24.0/22","split":"0"}"#).unwrap();
        assert_eq!(run(r).unwrap().sub_prefix, None);
        let r: SubnetReq = serde_json::from_str(r#"{"cidr":"172.16.24.0/22"}"#).unwrap();
        assert_eq!(run(r).unwrap().sub_prefix, Some(24));
    }

    #[test]
    fn english_messages() {
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        let e = |s: &str| run(req(s, None)).unwrap_err();
        assert!(e("172.16.24.0").starts_with("Invalid format. Use: IP/prefix or IP mask"));
        assert_eq!(e("x/24"), "Invalid address: x");
        assert_eq!(e("10.0.0.0/x"), "Invalid prefix: x");
        assert_eq!(e("10.0.0.0/33"), "The prefix must be between 0 and 32");
        let m = e("10.0.0.0 255.0.255.0");
        assert!(
            m.starts_with("Invalid mask: 255.0.255.0 (the 1 bits"),
            "{m}"
        );
        let s = run(req("10.0.0.0/8", Some(4))).unwrap_err();
        assert_eq!(s, "Invalid subdivision: /4 (/9 to /32 for a /8)");
        for t in [&m, &s] {
            assert!(
                !t.contains("Maschera") && !t.contains("Suddivisione") && !t.contains("bit a 1")
            );
        }
    }
}
