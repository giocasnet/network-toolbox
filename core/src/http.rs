//! HTTP headers: follows redirects one by one (so the chain is visible) and analyses the
//! security of the response: transport and HSTS, security headers, Content-Security-Policy,
//! cookies, CDN and headers that reveal the software (`analyze`). Certificates are verified;
//! if verification fails the request is repeated without it, but the step is marked as
//! unauthenticated. GET is used (some servers answer HEAD without cookies or without CSP):
//! only the headers are read and the connection is closed without downloading the body.

pub mod analyze;

use crate::{t, tf, Result};
use analyze::{check, Check, Cookie, Csp, ERR, INFO, OK, WARN};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MAX_REDIRECTS: usize = 6;
/// Wait for the `http://` probe: short, because a filtered port 80 never answers.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
pub struct HeadersReq {
    pub url: String,
    /// Auto | IPv4 | IPv6 for the connections (redirects included).
    #[serde(default, deserialize_with = "crate::net::family")]
    pub family: crate::net::Family,
}

#[derive(Debug, Serialize)]
pub struct HeadersResult {
    pub status_code: u16,
    pub status_text: String,
    /// Headers of the final response; cookie values are hidden
    pub headers: BTreeMap<String, String>,
    /// The whole chain is on HTTPS with a valid certificate
    pub authenticated: bool,
    pub redirects: Vec<String>,
    pub hops: Vec<Hop>,
    pub final_url: String,
    /// Cookies set by all steps of the chain (without value)
    pub cookies: Vec<Cookie>,
    /// Enforced policy, or the Report-Only one if it is the only one
    pub csp: Option<Csp>,
    /// All checks, in area order (the interface sorts them by severity)
    pub checks: Vec<Check>,
    /// Recognised CDN or proxy ("Cloudflare · MXP"), empty if none
    pub cdn: String,
}

/// "strict-transport-security" → "Strict-Transport-Security"
pub fn title_case(name: &str) -> String {
    name.split('-')
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub fn normalize_url(raw: &str) -> Result<reqwest::Url> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(t!("URL richiesto", "URL required").into());
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let url = reqwest::Url::parse(&with_scheme)
        .map_err(|_| tf!("URL non valido: {raw}", "Invalid URL: {raw}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(tf!("URL non valido: {raw}", "Invalid URL: {raw}"));
    }
    Ok(url)
}

/// A step of the redirect chain, with the transport state.
#[derive(Debug, Serialize, PartialEq)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    /// "https" (valid certificate), "https-invalid" (invalid: unauthenticated response), "http"
    pub transport: String,
    /// Reason why the certificate was not accepted
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tls_error: String,
    /// Time until the response headers
    pub time_ms: u64,
    /// On HTTPS: the response enables HSTS. `None` on HTTP, where the header does not count.
    pub hsts: Option<bool>,
    /// Cookies set by this step
    pub cookies: usize,
}

/// HTTP client: redirects followed by hand; `verify` = certificates verified (system store).
#[cfg(test)]
fn client(verify: bool) -> Result<reqwest::Client> {
    client_for(verify, crate::net::Family::Auto)
}

/// As `client`, limited to one address family: binding to the unspecified address of a
/// family makes the connector use only the addresses of that family.
fn client_for(verify: bool, fam: crate::net::Family) -> Result<reqwest::Client> {
    use crate::net::Family;
    use std::net::{Ipv4Addr, Ipv6Addr};
    let local = match fam {
        Family::Auto => None,
        Family::V4 => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Family::V6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    };
    reqwest::Client::builder()
        .local_address(local)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(!verify)
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("NetworkToolbox/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

/// Why a body was not read in full.
#[derive(Debug, PartialEq)]
pub enum BodyError {
    /// Over the limit (declared by `Content-Length` or actually received)
    TooLarge,
    /// The connection dropped or the server stopped sending
    Interrupted,
}

/// Reads a response body up to `max` bytes: a declared `Content-Length` over the limit is
/// refused before reading, and the count of what actually arrives is checked chunk by
/// chunk, so a large or endless body never ends up whole in memory.
pub async fn read_body(
    mut resp: reqwest::Response,
    max: usize,
) -> std::result::Result<Vec<u8>, BodyError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(BodyError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| BodyError::Interrupted)? {
        if body.len() + chunk.len() > max {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Headers of a response with normalised names; several values of the same header go
/// on separate lines. Cookie values never leave here.
fn header_map(h: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in h {
        let mut v = String::from_utf8_lossy(v.as_bytes()).to_string();
        if k == reqwest::header::SET_COOKIE {
            v = analyze::mask_cookie(&v);
        }
        out.entry(title_case(k.as_str()))
            .and_modify(|e| {
                e.push('\n');
                e.push_str(&v)
            })
            .or_insert(v);
    }
    out
}

/// The redirect chain with the headers of the final response.
struct Chain {
    hops: Vec<Hop>,
    cookies: Vec<Cookie>,
    status: reqwest::StatusCode,
    headers: BTreeMap<String, String>,
    url: reqwest::Url,
    /// Redirect that was not followed, with the reason (a check for the result)
    unfollowed: Option<Check>,
}

/// Addresses that belong to the PC or to a local or private network: loopback, private,
/// link-local, CGNAT, unique local IPv6, unspecified and broadcast.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(v4));
            }
            let s = v.segments()[0];
            v.is_loopback()
                || v.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
        }
    }
}

/// The host of `url` is (or resolves to) an internal address. A name that does not resolve
/// counts as external: the request will fail anyway.
async fn host_internal(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_internal(ip);
    }
    let d = host.trim_end_matches('.').to_ascii_lowercase();
    if d == "localhost" || d.ends_with(".localhost") {
        return true;
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let found = tokio::net::lookup_host((d.as_str(), port)).await;
    match found {
        Ok(mut addrs) => addrs.any(|a| is_internal(a.ip())),
        Err(_) => false,
    }
}

/// Address of the `http://` probe: only scheme, host and the root path. Path, query,
/// fragment and credentials of the typed address must not travel in clear text.
pub fn upgrade_url(url: &reqwest::Url) -> Option<reqwest::Url> {
    if url.scheme() != "https" || url.port().is_some() {
        return None;
    }
    reqwest::Url::parse(&format!("http://{}/", url.host_str()?)).ok()
}

async fn chain(
    url: reqwest::Url,
    verified: &reqwest::Client,
    unverified: &reqwest::Client,
) -> Result<Chain> {
    // an address typed by the user may be internal; a public site must not lead there by itself
    let internal_start = host_internal(&url).await;
    chain_with(url, verified, unverified, internal_start).await
}

async fn chain_with(
    mut url: reqwest::Url,
    verified: &reqwest::Client,
    unverified: &reqwest::Client,
    internal_start: bool,
) -> Result<Chain> {
    let now = crate::util::now_unix() as i64;
    let mut hops: Vec<Hop> = Vec::new();
    let mut cookies: Vec<Cookie> = Vec::new();
    let mut unfollowed = None;
    loop {
        let https = url.scheme() == "https";
        // First with the certificate verified; if the connection fails it is retried without
        // verification: if that succeeds, the problem was the certificate and the response is
        // not authenticated (anyone in between may have written it).
        let mut t0 = Instant::now();
        let (resp, transport, tls_error) = match verified.get(url.clone()).send().await {
            Ok(r) => (r, if https { "https" } else { "http" }, String::new()),
            Err(e) if https && !e.is_timeout() => {
                t0 = Instant::now();
                match unverified.get(url.clone()).send().await {
                    Ok(r) => (r, "https-invalid", root_cause(&e)),
                    Err(_) => return Err(describe(e)),
                }
            }
            Err(e) => return Err(describe(e)),
        };
        let time_ms = t0.elapsed().as_millis() as u64;
        let status = resp.status();
        let before = cookies.len();
        cookies.extend(
            resp.headers()
                .get_all(reqwest::header::SET_COOKIE)
                .iter()
                .filter_map(|v| {
                    analyze::parse_cookie(
                        &String::from_utf8_lossy(v.as_bytes()),
                        https,
                        hops.len(),
                        now,
                    )
                }),
        );
        let headers = header_map(resp.headers());
        hops.push(Hop {
            url: url.to_string(),
            status: status.as_u16(),
            transport: transport.into(),
            tls_error,
            time_ms,
            hsts: https.then(|| {
                headers
                    .get("Strict-Transport-Security")
                    .is_some_and(|v| analyze::hsts_active(v))
            }),
            cookies: cookies.len() - before,
        });
        if status.is_redirection() {
            if let Some(loc) = headers.get("Location") {
                if hops.len() > MAX_REDIRECTS {
                    return Err(t!("Troppi redirect", "Too many redirects").into());
                }
                let next = url
                    .join(loc)
                    .map_err(|_| tf!("Redirect non valido: {loc}", "Invalid redirect: {loc}"))?;
                let area = t!("Trasporto", "Transport");
                let name = t!("Redirect non seguito", "Redirect not followed");
                if transport == "https-invalid" {
                    // anyone in between may have written the Location header
                    unfollowed = Some(check(
                        area,
                        WARN,
                        name,
                        tf!(
                            "{next}: la risposta che lo indica non è autenticata",
                            "{next}: the response that points to it is not authenticated"
                        ),
                    ));
                } else if !internal_start && host_internal(&next).await {
                    unfollowed = Some(check(
                        area,
                        WARN,
                        name,
                        tf!(
                            "{next}: porta a un indirizzo locale o privato partendo da un sito pubblico. Per controllarlo, indicalo direttamente",
                            "{next}: leads to a local or private address from a public site. To check it, enter it directly"
                        ),
                    ));
                } else {
                    url = next;
                    continue;
                }
            }
        }
        return Ok(Chain {
            hops,
            cookies,
            status,
            headers,
            url,
            unfollowed,
        });
    }
}

/// A request to `http://…` (without following redirects) to see whether it leads to HTTPS.
pub async fn http_upgrade(c: &reqwest::Client, url: &reqwest::Url) -> Check {
    let name = t!("HTTP porta a HTTPS", "HTTP leads to HTTPS");
    let area = t!("Trasporto", "Transport");
    let t0 = Instant::now();
    let resp = match c.get(url.clone()).timeout(UPGRADE_TIMEOUT).send().await {
        Ok(r) => r,
        Err(_) => {
            return check(
                area,
                INFO,
                name,
                tf!(
                    "{url} non risponde (porta chiusa o filtrata)",
                    "{url} does not respond (port closed or filtered)"
                ),
            )
        }
    };
    let ms = t0.elapsed().as_millis();
    let status = resp.status();
    let target = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .filter(|_| status.is_redirection())
        .and_then(|loc| url.join(loc).ok());
    match target {
        Some(t) if t.scheme() == "https" => check(
            area,
            OK,
            name,
            format!("{url} → {} → {t} ({ms} ms)", status.as_u16()),
        ),
        Some(t) => check(
            area,
            WARN,
            name,
            tf!(
                "{url} → {} → {t}: il redirect resta su HTTP",
                "{url} → {} → {t}: the redirect stays on HTTP",
                status.as_u16()
            ),
        ),
        None => check(
            area,
            WARN,
            name,
            tf!(
                "{url} risponde {} in chiaro, senza redirect",
                "{url} answers {} in clear, without a redirect",
                status.as_u16()
            ),
        ),
    }
}

/// Transport checks derived from the chain: certificate, clear-text steps, HSTS.
fn transport_checks(c: &Chain) -> Vec<Check> {
    let mut out = Vec::new();
    let area = t!("Trasporto", "Transport");
    let hops = &c.hops;
    let last = hops.len() - 1;
    let step = |i: usize| {
        if i == last {
            t!("destinazione", "destination").to_string()
        } else {
            tf!("passo {}", "step {}", i + 1)
        }
    };

    if let Some(i) = hops.iter().position(|h| h.transport == "https-invalid") {
        out.push(check(
            area,
            ERR,
            t!("Certificato", "Certificate"),
            tf!(
                "non valido ({}): la risposta non è autenticata. {}",
                "invalid ({}): the response is not authenticated. {}",
                step(i),
                hops[i].tls_error
            ),
        ));
    } else if hops.iter().any(|h| h.transport == "https") {
        out.push(check(
            area,
            OK,
            t!("Certificato", "Certificate"),
            if hops.iter().filter(|h| h.transport == "https").count() > 1 {
                t!("valido su tutti i passi HTTPS", "valid on all HTTPS steps")
            } else {
                t!("valido", "valid")
            },
        ));
    }

    let down = (0..last).find(|&i| hops[i].transport != "http" && hops[i + 1].transport == "http");
    if let Some(i) = down {
        out.push(check(
            area,
            ERR,
            "Redirect",
            tf!(
                "da HTTPS a HTTP in chiaro ({}): {}",
                "from HTTPS to clear-text HTTP ({}): {}",
                step(i),
                hops[i + 1].url
            ),
        ));
    } else if hops[last].transport == "http" {
        out.push(check(
            area,
            ERR,
            t!("Trasporto", "Transport"),
            t!("HTTP in chiaro", "Clear-text HTTP"),
        ));
    } else if hops[0].transport == "http" {
        // the typed address was http://: the chain itself shows the switch to HTTPS
        let i = hops
            .iter()
            .position(|h| h.transport != "http")
            .unwrap_or(last);
        out.push(check(
            area,
            OK,
            t!("HTTP porta a HTTPS", "HTTP leads to HTTPS"),
            format!(
                "{} → {} → {}",
                hops[i - 1].url,
                hops[i - 1].status,
                hops[i].url
            ),
        ));
    }

    let value = c.headers.get("Strict-Transport-Security");
    match (hops[last].transport.as_str(), value) {
        ("http", Some(_)) => out.push(check(
            area,
            WARN,
            "HSTS",
            t!(
                "ignorato dai browser su HTTP (RFC 6797)",
                "ignored by browsers over HTTP (RFC 6797)"
            ),
        )),
        ("http", None) => {}
        (_, Some(v)) => {
            let (status, detail) = analyze::hsts(v);
            out.push(check(area, status, "HSTS", detail));
        }
        (_, None) => out.push(check(area, ERR, "HSTS", t!("assente", "missing"))),
    }
    // HSTS applies to the host that sends it: a redirect from another host must have its own
    let final_host = c.url.host_str().unwrap_or("");
    for (i, h) in hops.iter().enumerate().take(last) {
        let other = reqwest::Url::parse(&h.url)
            .ok()
            .is_some_and(|u| u.host_str() != Some(final_host));
        if other && h.hsts == Some(false) {
            out.push(check(
                area,
                WARN,
                t!("HSTS sui redirect", "HSTS on redirects"),
                tf!(
                    "assente su {} (passo {})",
                    "missing on {} (step {})",
                    h.url,
                    i + 1
                ),
            ));
        }
    }
    out
}

/// Full analysis of a chain already walked. `upgrade` = result of the `http://` probe.
fn analyze_chain(c: Chain, upgrade: Option<Check>) -> HeadersResult {
    let mut checks: Vec<Check> = Vec::new();
    checks.extend(upgrade);
    checks.extend(transport_checks(&c));
    checks.extend(c.unfollowed.clone());

    // Several CSP headers arrive on separate lines: the first one is analysed
    let policy = |name: &str| {
        c.headers.get(name).map(|v| {
            let all: Vec<&str> = v.split('\n').filter(|p| !p.trim().is_empty()).collect();
            (all.first().copied().unwrap_or("").to_string(), all.len())
        })
    };
    let (csp, csp_checks) = match (
        policy("Content-Security-Policy"),
        policy("Content-Security-Policy-Report-Only"),
    ) {
        (Some((p, n)), _) => {
            let (csp, ch) = analyze::parse_csp(&p, false, n);
            (Some(csp), ch)
        }
        (None, Some((p, n))) => {
            let (csp, ch) = analyze::parse_csp(&p, true, n);
            (Some(csp), ch)
        }
        (None, None) => (
            None,
            vec![check(
                "CSP",
                ERR,
                "Content-Security-Policy",
                t!("assente", "missing"),
            )],
        ),
    };
    // frame-ancestors only counts if the policy is enforced
    let frame_ancestors = csp
        .as_ref()
        .filter(|p| !p.report_only)
        .and_then(|p| p.directive("frame-ancestors"))
        .map(|d| {
            d.sources
                .iter()
                .map(|s| s.value.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        });
    checks.extend(analyze::header_checks(
        &c.headers,
        frame_ancestors.as_deref(),
    ));
    checks.extend(csp_checks);
    checks.extend(
        c.cookies
            .iter()
            .filter(|k| !k.note.is_empty())
            .map(|k| check("Cookie", k.status, &k.name, k.note.clone())),
    );
    checks.extend(analyze::server_checks(&c.headers));

    HeadersResult {
        status_code: c.status.as_u16(),
        status_text: c.status.canonical_reason().unwrap_or("").to_string(),
        authenticated: c.hops.iter().all(|h| h.transport == "https"),
        final_url: c.url.to_string(),
        redirects: c.hops.iter().map(|h| h.url.clone()).collect(),
        cdn: analyze::cdn(&c.headers).map(|(l, _)| l).unwrap_or_default(),
        headers: c.headers,
        hops: c.hops,
        cookies: c.cookies,
        csp,
        checks,
    }
}

pub async fn run(req: HeadersReq) -> Result<HeadersResult> {
    let url = normalize_url(&req.url)?;
    if req.family != crate::net::Family::Auto {
        // clear message if the host has no address of the chosen family
        if let Some(h) = url.host_str() {
            crate::net::resolve(h, req.family).await?;
        }
    }
    let verified = client_for(true, req.family)?;
    let unverified = client_for(false, req.family)?;
    // With an https:// address on the standard port, http://host/ is also tried, together
    // with the chain (a single request, without following the redirect).
    let plain = upgrade_url(&url);
    let upgrade = async {
        match &plain {
            Some(u) => Some(http_upgrade(&verified, u).await),
            None => None,
        }
    };
    let (c, upgrade) = tokio::join!(chain(url, &verified, &unverified), upgrade);
    Ok(analyze_chain(c?, upgrade))
}

fn describe(e: reqwest::Error) -> String {
    if e.is_timeout() {
        t!(
            "Timeout: il server non ha risposto entro 10 secondi",
            "Timeout: the server did not respond within 10 seconds"
        )
        .into()
    } else if e.is_connect() {
        tf!(
            "Connessione fallita: {}",
            "Connection failed: {}",
            root_cause(&e)
        )
    } else {
        root_cause(&e)
    }
}

fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut cur = e;
    while let Some(next) = cur.source() {
        cur = next;
    }
    cur.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn nomi_e_url() {
        assert_eq!(
            title_case("strict-transport-security"),
            "Strict-Transport-Security"
        );
        assert_eq!(title_case("x-frame-options"), "X-Frame-Options");
        assert_eq!(
            normalize_url("www.example.com").unwrap().as_str(),
            "https://www.example.com/"
        );
        assert!(normalize_url("ftp://x").is_err());
        assert!(normalize_url("").is_err());
    }

    /// Test HTTP server on 127.0.0.1: `reply(first line of the request)` gives the response.
    async fn serve(reply: impl Fn(&str) -> String + Send + 'static) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = reply(req.lines().next().unwrap_or(""));
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        port
    }

    fn find<'a>(r: &'a HeadersResult, name: &str) -> &'a Check {
        r.checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("manca {name}: {:?}", r.checks))
    }

    /// / → 301 /home (with a cookie), /home → 200 with cookies, CSP and CDN headers.
    /// GET is used, the cookies of all steps are collected and their values never leak.
    #[tokio::test]
    async fn catena_cookie_e_analisi() {
        let port = serve(|line| {
            if line.starts_with("GET / ") {
                "HTTP/1.1 301 Moved Permanently\r\nLocation: /home\r\nSet-Cookie: _track=SEGRETO0; SameSite=None\r\nContent-Length: 0\r\n\r\n".into()
            } else if line.starts_with("GET /home ") {
                "HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nSet-Cookie: sessionid=SEGRETO1; HttpOnly; SameSite=Lax\r\nSet-Cookie: lang=SEGRETO2; Max-Age=86400\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'\r\nCf-Ray: 8a1b2c3d4e5f6789-MXP\r\nServer: nginx/1.18.0\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 2\r\n\r\nok".into()
            } else {
                // HEAD or anything else: the test fails on the status
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".into()
            }
        })
        .await;
        let r = run(HeadersReq {
            family: Default::default(),
            url: format!("http://127.0.0.1:{port}/"),
        })
        .await
        .unwrap();
        assert_eq!(r.status_code, 200);
        assert_eq!(r.redirects.len(), 2);
        assert!(r.final_url.ends_with("/home"));
        assert!(!r.authenticated);
        assert_eq!(r.hops[0].status, 301);
        assert!(r
            .hops
            .iter()
            .all(|h| h.transport == "http" && h.hsts.is_none()));
        assert_eq!((r.hops[0].cookies, r.hops[1].cookies), (1, 2));

        // cookies of all steps, with the step that set them
        let names: Vec<(&str, usize)> =
            r.cookies.iter().map(|c| (c.name.as_str(), c.hop)).collect();
        assert_eq!(names, [("_track", 0), ("sessionid", 1), ("lang", 1)]);
        assert_eq!(r.cookies[2].lifetime, "1 giorno");
        assert_eq!(
            r.headers["Set-Cookie"],
            "sessionid=(nascosto); HttpOnly; SameSite=Lax\nlang=(nascosto); Max-Age=86400"
        );
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("SEGRETO"), "{json}");

        // checks: clear-text transport, HSTS ignored over HTTP, weak CSP, cookies, server, CDN
        assert_eq!(find(&r, "Trasporto").status, ERR);
        assert_eq!(find(&r, "HSTS").status, WARN);
        assert_eq!(find(&r, "script-src").status, ERR);
        assert_eq!(find(&r, "Protezione dai frame").status, OK);
        assert_eq!(find(&r, "_track").status, ERR);
        assert_eq!(find(&r, "sessionid").area, "Cookie");
        assert_eq!(find(&r, "Server").status, WARN);
        assert_eq!(r.cdn, "Cloudflare · MXP");
        assert_eq!(find(&r, "CDN").status, INFO);
        assert!(r.csp.as_ref().unwrap().directive("script-src").is_some());
        // non-standard port and http:// address: no separate http:// probe
        assert!(!r.checks.iter().any(|c| c.name == "HTTP porta a HTTPS"));
    }

    /// Without CSP: error; with Report-Only alone: warning, and frame-ancestors does not count.
    #[tokio::test]
    async fn csp_assente_e_report_only() {
        let port = serve(|line| {
            if line.starts_with("GET /ro ") {
                "HTTP/1.1 200 OK\r\nContent-Security-Policy-Report-Only: default-src 'self'; frame-ancestors 'none'; base-uri 'none'\r\nContent-Length: 0\r\n\r\n".into()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()
            }
        })
        .await;
        let r = run(HeadersReq {
            family: Default::default(),
            url: format!("http://127.0.0.1:{port}/"),
        })
        .await
        .unwrap();
        assert!(r.csp.is_none());
        assert_eq!(find(&r, "Content-Security-Policy").status, ERR);
        assert!(r.cookies.is_empty() && r.cdn.is_empty());

        let r = run(HeadersReq {
            family: Default::default(),
            url: format!("http://127.0.0.1:{port}/ro"),
        })
        .await
        .unwrap();
        assert!(r.csp.as_ref().unwrap().report_only);
        assert_eq!(find(&r, "Content-Security-Policy").status, WARN);
        assert_eq!(find(&r, "Protezione dai frame").status, ERR);
    }

    /// The http:// probe: redirect to HTTPS, redirect that stays on HTTP, clear-text
    /// response, closed port.
    #[tokio::test]
    async fn http_porta_a_https() {
        let port = serve(|line| {
            if line.starts_with("GET /sicuro") {
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.example.com/sicuro\r\nContent-Length: 0\r\n\r\n".into()
            } else if line.starts_with("GET /altro") {
                "HTTP/1.1 302 Found\r\nLocation: /altrove\r\nContent-Length: 0\r\n\r\n".into()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()
            }
        })
        .await;
        let c = client(true).unwrap();
        let url =
            |path: &str| reqwest::Url::parse(&format!("http://127.0.0.1:{port}{path}")).unwrap();
        let r = http_upgrade(&c, &url("/sicuro")).await;
        assert_eq!(r.status, OK);
        assert!(
            r.detail.contains("→ 301 → https://www.example.com/sicuro"),
            "{}",
            r.detail
        );
        let r = http_upgrade(&c, &url("/altro")).await;
        assert_eq!(r.status, WARN);
        assert!(r.detail.contains("resta su HTTP"));
        let r = http_upgrade(&c, &url("/")).await;
        assert_eq!(r.status, WARN);
        assert!(r.detail.contains("200 in chiaro"));
        // closed port: not a defect (with HSTS the browser does not use it)
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let u = reqwest::Url::parse(&format!("http://127.0.0.1:{closed}/")).unwrap();
        let r = http_upgrade(&c, &u).await;
        assert_eq!(r.status, INFO);
        assert_eq!(r.area, "Trasporto");
    }

    /// HTTPS with a self-signed certificate: the response arrives, but is marked unauthenticated
    /// and the reason the certificate was rejected is reported.
    #[tokio::test]
    async fn certificato_non_valido_segnalato() {
        let port = serve_tls("HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: sid=SEGRETO; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n").await;
        let r = run(HeadersReq {
            family: Default::default(),
            url: format!("https://localhost:{port}/"),
        })
        .await
        .unwrap();
        assert_eq!(r.status_code, 200);
        assert!(!r.authenticated);
        assert_eq!(r.hops.len(), 1);
        assert_eq!(r.hops[0].transport, "https-invalid");
        assert!(!r.hops[0].tls_error.is_empty());
        let cert = find(&r, "Certificato");
        assert_eq!(cert.status, ERR);
        assert!(cert.detail.contains("destinazione"), "{}", cert.detail);
        // the headers are there and valid, but the UI shows them as unauthenticated
        assert_eq!(r.hops[0].hsts, Some(true));
        assert_eq!(find(&r, "HSTS").status, OK);
        assert_eq!(find(&r, "X-Content-Type-Options").status, OK);
        // over HTTPS a session without Secure is an error
        assert_eq!(find(&r, "sid").status, ERR);
        println!("motivo: {}", r.hops[0].tls_error);
    }

    /// HTTPS server on 127.0.0.1 with a self-signed certificate for "localhost": every
    /// request gets `resp`.
    async fn serve_tls(resp: &'static str) -> u16 {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::Arc;
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // the first attempt (with verification) aborts the handshake: ignored here
                    let Ok(mut t) = acceptor.accept(s).await else {
                        return;
                    };
                    let mut buf = [0u8; 2048];
                    let _ = t.read(&mut buf).await;
                    let _ = t.write_all(resp.as_bytes()).await;
                    let _ = t.shutdown().await;
                });
            }
        });
        port
    }

    /// The http:// probe carries neither path, query, fragment nor credentials.
    #[test]
    fn indirizzo_della_prova_http() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        let p = upgrade_url(&u(
            "https://utente:pw@www.example.com/reset/ABC?token=SEGRETO#x",
        ));
        assert_eq!(p.unwrap().as_str(), "http://www.example.com/");
        assert_eq!(
            upgrade_url(&u("https://[2001:db8::1]/a?b=c"))
                .unwrap()
                .as_str(),
            "http://[2001:db8::1]/"
        );
        assert!(upgrade_url(&u("https://www.example.com:8443/")).is_none());
        assert!(upgrade_url(&u("http://www.example.com/")).is_none());
    }

    #[test]
    fn indirizzi_interni() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.200.7",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:172.16.7.1",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "203.0.113.10",
            "198.51.100.1",
            "100.128.0.1",
            "2001:db8::1",
            "::ffff:203.0.113.1",
        ] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    /// A redirect is not followed from an unauthenticated response, nor from a public
    /// start towards an internal address; from an internal start it is followed.
    #[tokio::test]
    async fn redirect_non_seguiti() {
        let port = serve_tls("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/interno\r\nContent-Length: 0\r\n\r\n").await;
        let r = run(HeadersReq {
            family: Default::default(),
            url: format!("https://localhost:{port}/"),
        })
        .await
        .unwrap();
        assert_eq!(r.hops.len(), 1);
        let c = find(&r, "Redirect non seguito");
        assert_eq!(c.status, WARN);
        assert!(c.detail.contains("non è autenticata"), "{}", c.detail);

        let target = serve(|_| "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into()).await;
        let start = serve(move |_| {
            format!("HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:{target}/\r\nContent-Length: 0\r\n\r\n")
        })
        .await;
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{start}/")).unwrap();
        let (v, u) = (client(true).unwrap(), client(false).unwrap());
        // as if the start were a public site
        let c = chain_with(url.clone(), &v, &u, false).await.unwrap();
        assert_eq!(c.hops.len(), 1);
        let chk = c.unfollowed.unwrap();
        assert!(chk.detail.contains("locale o privato"), "{}", chk.detail);
        // internal start: followed
        let c = chain_with(url, &v, &u, true).await.unwrap();
        assert_eq!(c.hops.len(), 2);
        assert!(c.unfollowed.is_none());
        // English
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{start}/")).unwrap();
        let c = chain_with(url, &v, &u, false).await.unwrap();
        let chk = c.unfollowed.unwrap();
        assert_eq!(chk.name, "Redirect not followed");
        assert!(chk.detail.contains("local or private address"));
        assert!(!chk.detail.contains("privato"));
    }

    /// Declared size over the limit, body that grows beyond it without a declared size,
    /// body within the limit.
    #[tokio::test]
    async fn corpo_con_limite() {
        let port = serve(|line| {
            if line.starts_with("GET /grande ") {
                "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".into()
            } else if line.starts_with("GET /senza ") {
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
                    "x".repeat(5000)
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
            }
        })
        .await;
        let c = client(true).unwrap();
        let get = |p: &str| c.get(format!("http://127.0.0.1:{port}{p}")).send();
        let r = get("/grande").await.unwrap();
        assert_eq!(read_body(r, 1024).await, Err(BodyError::TooLarge));
        let r = get("/senza").await.unwrap();
        assert_eq!(read_body(r, 1024).await, Err(BodyError::TooLarge));
        let r = get("/").await.unwrap();
        assert_eq!(read_body(r, 1024).await.unwrap(), b"ok");
    }

    #[test]
    fn english_messages() {
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        assert_eq!(normalize_url("").unwrap_err(), "URL required");
        assert_eq!(
            normalize_url("ftp://x").unwrap_err(),
            "Invalid URL: ftp://x"
        );
        let hop = |url: &str, transport: &str| Hop {
            url: url.into(),
            status: 200,
            transport: transport.into(),
            tls_error: String::new(),
            time_ms: 1,
            hsts: None,
            cookies: 0,
        };
        let c = Chain {
            hops: vec![hop("http://www.example.com/", "http")],
            cookies: vec![],
            status: reqwest::StatusCode::OK,
            headers: BTreeMap::new(),
            url: reqwest::Url::parse("http://www.example.com/").unwrap(),
            unfollowed: None,
        };
        let r = analyze_chain(c, None);
        let t = find(&r, "Transport");
        assert_eq!(
            (t.area, t.detail.as_str()),
            ("Transport", "Clear-text HTTP")
        );
        assert!(r.checks.iter().all(|c| c.detail != "assente"));
    }
}
