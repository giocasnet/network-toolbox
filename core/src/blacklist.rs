//! DNSBL check: the reversed IP is queried in every list through this PC's
//! DNS. Reply 127.0.0.x = listed; NXDOMAIN = clean;
//! 127.255.255.x = query refused (e.g. Spamhaus from public DNS).
//! IPv6: the 32 nibbles of the address reversed (RFC 5782 §2.4).

use crate::{dns, net, tf, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const LISTS: [(&str, &str); 9] = [
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("Barracuda", "b.barracudacentral.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Mailspike", "bl.mailspike.net"),
    ("PSBL", "psbl.surriel.com"),
    ("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
    ("DroneBL", "dnsbl.dronebl.org"),
    ("s5h", "all.s5h.net"),
    ("GBUdb", "truncate.gbudb.net"),
];

/// Lists that document IPv6 listings; for the others an IPv6 address not found
/// may simply be outside the list.
pub const LISTS_V6: [&str; 1] = ["zen.spamhaus.org"];

#[derive(Debug, Deserialize)]
pub struct BlacklistReq {
    pub host: String,
    /// Auto | IPv4 | IPv6 for the host name.
    #[serde(default, deserialize_with = "net::family")]
    pub family: net::Family,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListResult {
    pub list: String,
    pub zone: String,
    /// listed | clean | error
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct BlacklistResponse {
    pub host: String,
    pub ip: String,
    pub ptr: String,
    pub resolver: String,
    pub results: Vec<ListResult>,
}

/// Reversed address for the DNSBL query: octets for IPv4, the 32 nibbles for IPv6
/// (2001:db8::1 → 1.0.0.0…8.b.d.0.1.0.0.2).
pub fn reversed(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => v
            .octets()
            .iter()
            .rev()
            .flat_map(|b| [b & 0x0f, b >> 4])
            .map(|n| format!("{n:x}"))
            .collect::<Vec<_>>()
            .join("."),
    }
}

/// Public address, the only kind a blacklist can list.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(crate::http::is_internal(ip) || v.is_multicast() || v.octets()[0] >= 224)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // global unicast is 2000::/3; documentation 2001:db8::/32 is not public
            !crate::http::is_internal(ip)
                && (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

/// Classifies the return codes of a DNSBL.
pub fn classify(status: &str, codes: &[Ipv4Addr]) -> (&'static str, String) {
    if codes.is_empty() {
        return if status == "NXDOMAIN" || status == "NOERROR" {
            ("clean", String::new())
        } else {
            (
                "error",
                tf!(
                    "Nessuna risposta valida dalla lista ({status})",
                    "No valid response from the list ({status})"
                ),
            )
        };
    }
    let list = codes
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if codes.iter().any(|c| c.octets()[..3] == [127, 255, 255]) {
        return (
            "error",
            tf!(
                "Query rifiutata ({list}): la lista non accetta richieste dal DNS in uso",
                "Query refused ({list}): the list does not accept requests from the DNS in use"
            ),
        );
    }
    // DNSBLs reply with 127.0.0.0/8 codes: anything else (e.g. the IP of a courtesy
    // page from a DNS that resolves any name) does not mean "listed"
    if codes.iter().any(|c| c.octets()[0] != 127) {
        return (
            "error",
            tf!(
                "Risposta inattesa ({list}): non è un codice della lista (127.x.x.x); il DNS in uso risolve anche i nomi inesistenti?",
                "Unexpected response ({list}): not a list code (127.x.x.x); does the DNS in use also resolve non-existent names?"
            ),
        );
    }
    ("listed", list)
}

async fn check(
    rev: String,
    v6: bool,
    label: &str,
    zone: &str,
    servers: Vec<SocketAddr>,
) -> ListResult {
    let q = format!("{rev}.{zone}");
    let (state, mut detail) = match dns::lookup_a(&q, &servers).await {
        Ok((status, codes)) => classify(&status, &codes),
        Err(e) => ("error", tf!("Nessuna risposta: {e}", "No response: {e}")),
    };
    if state == "clean" && v6 && !LISTS_V6.contains(&zone) {
        detail = tf!(
            "La lista potrebbe non coprire gli indirizzi IPv6",
            "The list may not cover IPv6 addresses"
        );
    }
    if state == "listed" {
        let txt = dns::lookup_txt(&q, &servers).await.join(" ");
        if !txt.is_empty() {
            detail = format!("{detail} — {txt}");
        }
    }
    ListResult {
        list: label.into(),
        zone: zone.into(),
        state: state.into(),
        detail,
    }
}

pub async fn run(req: BlacklistReq) -> Result<BlacklistResponse> {
    let host = net::clean_host(&req.host)?;
    let ip = net::resolve(&host, req.family).await?;
    if !is_public(ip) {
        return Err(tf!(
            "{ip} non è un IP pubblico: le blacklist valgono solo per indirizzi pubblici",
            "{ip} is not a public IP: blacklists only apply to public addresses"
        ));
    }
    let sys = dns::system_dns()?;
    let rev = reversed(ip);
    // the PTR is looked up together with the lists, not afterwards
    let ptr = tokio::spawn(net::rdns(ip, Duration::from_secs(2)));
    let v6 = ip.is_ipv6();
    let jobs: Vec<_> = LISTS
        .iter()
        .map(|(label, zone)| tokio::spawn(check(rev.clone(), v6, label, zone, sys.servers.clone())))
        .collect();
    let mut results = Vec::new();
    for j in jobs {
        results.push(j.await.map_err(|e| e.to_string())?);
    }
    Ok(BlacklistResponse {
        host,
        ip: ip.to_string(),
        ptr: ptr.await.unwrap_or_default(),
        resolver: sys.servers[0].ip().to_string(),
        results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classificazione() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(classify("NXDOMAIN", &[]).0, "clean");
        assert_eq!(classify("SERVFAIL", &[]).0, "error");
        assert_eq!(classify("NOERROR", &[ip("127.0.0.2")]).0, "listed");
        let (s, d) = classify("NOERROR", &[ip("127.255.255.254")]);
        assert_eq!(s, "error");
        assert!(d.contains("rifiutata"));
        // code outside 127/8: not a listing
        let (s, d) = classify("NOERROR", &[ip("198.51.100.7")]);
        assert_eq!(s, "error");
        assert!(d.contains("inattesa"), "{d}");
        assert_eq!(
            classify("NOERROR", &[ip("127.0.0.2"), ip("127.0.0.4")]).0,
            "listed"
        );
        assert_eq!(reversed(IpAddr::V4(ip("185.10.20.30"))), "30.20.10.185");
    }

    #[test]
    fn indirizzo_ipv6_rovesciato() {
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            reversed(v6("2001:db8::567:89ab")),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
        );
        assert!(is_public(v6("2a00::1")));
        assert!(!is_public(v6("2001:db8::1")));
        assert!(!is_public(v6("fe80::1")));
        assert!(!is_public(v6("fd00::1")));
        assert!(!is_public(v6("::1")));
        assert!(!is_public(v6("ff02::1")));
        assert!(is_public(v6("198.51.100.7")));
        assert!(!is_public(v6("10.1.2.3")));
        assert!(!is_public(v6("224.0.0.1")));
    }

    #[test]
    fn classificazione_inglese() {
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let (_, d) = classify("SERVFAIL", &[]);
        assert!(
            d.contains("No valid response") && !d.contains("Nessuna"),
            "{d}"
        );
        let (_, d) = classify("NOERROR", &[ip("127.255.255.254")]);
        assert!(d.contains("refused") && !d.contains("rifiutata"), "{d}");
        let (_, d) = classify("NOERROR", &[ip("198.51.100.7")]);
        assert!(d.contains("Unexpected") && !d.contains("inattesa"), "{d}");
    }
}
