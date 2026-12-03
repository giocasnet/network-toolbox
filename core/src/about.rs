//! "About" dialog: Windows version for the environment details and the manual check for a
//! newer release on GitHub. Nothing here runs by itself: the check starts only from the button.

use crate::{t, tf, Result};
use serde::Serialize;
use std::time::Duration;

/// Source repository: the only site the app opens in the browser.
pub const REPO_URL: &str = "https://github.com/giocasnet/network-toolbox";
const LATEST_API: &str = "https://api.github.com/repos/giocasnet/network-toolbox/releases/latest";

/// Outcome of the update check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Update {
    pub current: String,
    /// Latest published version, without the leading "v".
    pub latest: String,
    /// `latest` is newer than `current`.
    pub newer: bool,
    /// Release page (always under `REPO_URL`).
    pub url: String,
    /// Publication date `YYYY-MM-DD` (empty if missing).
    pub published: String,
}

/// "v2.6.2", "2.6.2", "2.7.0-beta.1" → [major, minor, patch]; anything else → None.
pub fn parse_version(s: &str) -> Option<[u64; 3]> {
    let s = s.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let core = s.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let mut v = [0u64; 3];
    for slot in v.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = p.parse().ok()?;
    }
    parts.next().is_none().then_some(v)
}

/// Reads the answer of `releases/latest` (pure function, tested without network).
pub fn evaluate(current: &str, release: &serde_json::Value) -> Result<Update> {
    let invalid = || {
        t!(
            "Risposta di GitHub non valida",
            "Invalid response from GitHub"
        )
        .to_string()
    };
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(invalid)?;
    let latest = parse_version(tag).ok_or_else(|| {
        tf!(
            "Versione pubblicata non riconosciuta: {tag}",
            "Published version not recognised: {tag}"
        )
    })?;
    let cur = parse_version(current).ok_or_else(invalid)?;
    let releases = format!("{REPO_URL}/releases");
    // the page opened in the browser must stay on the repository, whatever the reply says
    let url = release
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| u.starts_with(&format!("{releases}/")) && allowed_url(u))
        .map(str::to_string)
        .unwrap_or(releases);
    let published = release
        .get("published_at")
        .and_then(|v| v.as_str())
        .and_then(|d| d.get(..10))
        .filter(|d| d.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
        .unwrap_or_default()
        .to_string();
    Ok(Update {
        current: current.to_string(),
        latest: format!("{}.{}.{}", latest[0], latest[1], latest[2]),
        newer: latest > cur,
        url,
        published,
    })
}

/// Asks GitHub for the latest published release (drafts and pre-releases excluded).
pub async fn check() -> Result<Update> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent(concat!("NetworkToolbox/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(LATEST_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| tf!("GitHub non raggiungibile: {e}", "GitHub unreachable: {e}"))?;
    match resp.status().as_u16() {
        200 => {}
        404 => {
            return Err(t!(
                "Nessuna versione pubblicata su GitHub",
                "No version published on GitHub"
            )
            .into())
        }
        403 | 429 => {
            return Err(t!(
                "GitHub ha limitato le richieste da questa rete: riprova più tardi",
                "GitHub is rate-limiting requests from this network: try again later"
            )
            .into())
        }
        s => {
            return Err(tf!(
                "GitHub ha risposto HTTP {s}",
                "GitHub replied with HTTP {s}"
            ))
        }
    }
    // the release notes are a few KiB: 512 KiB is plenty
    let body = crate::http::read_body(resp, 512 * 1024)
        .await
        .map_err(|e| match e {
            crate::http::BodyError::TooLarge => t!(
                "Risposta di GitHub troppo grande",
                "Response from GitHub too large"
            )
            .to_string(),
            crate::http::BodyError::Interrupted => t!(
                "Risposta di GitHub interrotta",
                "Response from GitHub interrupted"
            )
            .to_string(),
        })?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        tf!(
            "Risposta di GitHub non valida: {e}",
            "Invalid response from GitHub: {e}"
        )
    })?;
    evaluate(env!("CARGO_PKG_VERSION"), &json)
}

/// Only pages of the repository, with no characters a shell could misread.
pub fn allowed_url(url: &str) -> bool {
    (url == REPO_URL || url.starts_with(&format!("{REPO_URL}/")))
        && url.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`')
        })
}

/// Opens a page of the repository in the default browser.
pub fn open_url(url: &str) -> Result<()> {
    if !allowed_url(url) {
        return Err(t!("Indirizzo non consentito", "Address not allowed").into());
    }
    open_in_browser(url)
}

#[cfg(windows)]
fn open_in_browser(url: &str) -> Result<()> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (verb, file) = (wide("open"), wide(url));
    // SAFETY: NUL-terminated buffers that live for the whole call; null optional arguments
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // values up to 32 are error codes
    if r as isize > 32 {
        Ok(())
    } else {
        Err(tf!(
            "Impossibile aprire il browser (codice {})",
            "Cannot open the browser (code {})",
            r as isize
        ))
    }
}

#[cfg(not(windows))]
fn open_in_browser(url: &str) -> Result<()> {
    std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            tf!(
                "Impossibile aprire il browser: {e}",
                "Cannot open the browser: {e}"
            )
        })
}

/// Windows name from the registry values of `CurrentVersion` (pure function).
/// `ProductName` still says "Windows 10" on Windows 11: the client name comes from the build;
/// on Windows Server the product name is right and is kept.
pub fn os_label(product: &str, display: &str, build: Option<u32>, ubr: Option<u32>) -> String {
    let product = product.trim();
    let mut name = if product.contains("Server") {
        product.to_string()
    } else {
        match build {
            Some(b) if b >= 22000 => "Windows 11".to_string(),
            Some(b) if b >= 10240 => "Windows 10".to_string(),
            _ if !product.is_empty() => product.to_string(),
            _ => "Windows".to_string(),
        }
    };
    let display = display.trim();
    if !display.is_empty() {
        name.push(' ');
        name.push_str(display);
    }
    if let Some(b) = build {
        name.push_str(&match ubr {
            Some(u) => format!(" (build {b}.{u})"),
            None => format!(" (build {b})"),
        });
    }
    name
}

/// Windows version of this PC, e.g. "Windows 11 24H2 (build 26100.2605)".
/// If the registry cannot be read: "Windows".
#[cfg(windows)]
pub fn os_version() -> String {
    let product = reg::string("ProductName").unwrap_or_default();
    let display = reg::string("DisplayVersion")
        .or_else(|| reg::string("ReleaseId"))
        .unwrap_or_default();
    let build = reg::string("CurrentBuildNumber").and_then(|b| b.trim().parse().ok());
    let ubr = reg::dword("UBR");
    os_label(&product, &display, build, ubr)
}

#[cfg(not(windows))]
pub fn os_version() -> String {
    std::env::consts::OS.to_string()
}

/// For the collaudo: the registry values read and the resulting name (path used).
#[cfg(windows)]
pub fn diagnose() -> Vec<String> {
    let mut out: Vec<String> = [
        "ProductName",
        "DisplayVersion",
        "ReleaseId",
        "CurrentBuildNumber",
    ]
    .iter()
    .map(|n| format!("{n}: {:?}", reg::string(n)))
    .collect();
    out.push(format!("UBR: {:?}", reg::dword("UBR")));
    let v = os_version();
    let path = if v == "Windows" {
        "ripiego (registro non letto)"
    } else {
        "registro"
    };
    out.push(format!("Sistema: {v} [{path}]"));
    out
}

#[cfg(not(windows))]
pub fn diagnose() -> Vec<String> {
    vec![format!("Sistema: {}", os_version())]
}

/// Values of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
#[cfg(windows)]
mod reg {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };

    const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn string(name: &str) -> Option<String> {
        let (key, value) = (wide(KEY), wide(name));
        let mut buf = vec![0u16; 256];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: NUL-terminated names, `size` is the buffer length in bytes
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let len = (size as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..len]);
        Some(s.trim_end_matches('\0').to_string())
    }

    pub fn dword(name: &str) -> Option<u32> {
        let (key, value) = (wide(KEY), wide(name));
        let mut v = 0u32;
        let mut size = 4u32;
        // SAFETY: as above, 4-byte buffer for a REG_DWORD
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut v as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versioni() {
        assert_eq!(parse_version("v2.6.2"), Some([2, 6, 2]));
        assert_eq!(parse_version("2.10.0"), Some([2, 10, 0]));
        assert_eq!(parse_version(" V3.0.1-beta.1 "), Some([3, 0, 1]));
        assert_eq!(parse_version("2.6.2+build5"), Some([2, 6, 2]));
        for bad in [
            "", "v", "2.6", "2.6.2.1", "2..2", "v2.x.1", "latest", "-1.0.0",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn confronto_con_la_release() {
        let rel = json!({
            "tag_name": "v2.10.0",
            "html_url": "https://github.com/giocasnet/network-toolbox/releases/tag/v2.10.0",
            "published_at": "2026-12-20T10:00:00Z"
        });
        let u = evaluate("2.6.2", &rel).unwrap();
        assert!(u.newer);
        assert_eq!(u.latest, "2.10.0");
        assert_eq!(u.current, "2.6.2");
        assert_eq!(u.published, "2026-12-20");
        assert_eq!(
            u.url,
            "https://github.com/giocasnet/network-toolbox/releases/tag/v2.10.0"
        );
        // same version and older version: nothing new
        assert!(!evaluate("2.10.0", &rel).unwrap().newer);
        assert!(!evaluate("2.11.0", &rel).unwrap().newer);
    }

    #[test]
    fn pagina_sempre_sul_repository() {
        for url in [
            json!("https://example.com/malware.exe"),
            json!("https://github.com/giocasnet/network-toolbox-evil/releases/x"),
            json!("https://github.com/giocasnet/network-toolbox/releases/tag/v3 \"x"),
            json!(42),
        ] {
            let u = evaluate("2.6.2", &json!({"tag_name": "v3.0.0", "html_url": url})).unwrap();
            assert_eq!(
                u.url,
                "https://github.com/giocasnet/network-toolbox/releases"
            );
            assert_eq!(u.published, "");
        }
    }

    #[test]
    fn risposte_non_valide() {
        assert_eq!(
            evaluate("2.6.2", &json!({})).unwrap_err(),
            "Risposta di GitHub non valida"
        );
        assert_eq!(
            evaluate("2.6.2", &json!({"tag_name": "nightly"})).unwrap_err(),
            "Versione pubblicata non riconosciuta: nightly"
        );
        let _g = crate::i18n::scoped(crate::i18n::Lang::En);
        assert_eq!(
            evaluate("2.6.2", &json!({"tag_name": 5})).unwrap_err(),
            "Invalid response from GitHub"
        );
        let e = evaluate("2.6.2", &json!({"tag_name": "nightly"})).unwrap_err();
        assert_eq!(e, "Published version not recognised: nightly");
        let e = open_url("https://example.com/").unwrap_err();
        assert_eq!(e, "Address not allowed");
        assert!(!e.contains("consentito"));
    }

    #[test]
    fn indirizzi_consentiti() {
        assert!(allowed_url(REPO_URL));
        assert!(allowed_url(
            "https://github.com/giocasnet/network-toolbox/releases/tag/v2.6.2"
        ));
        for bad in [
            "https://github.com/giocasnet/network-toolboxx",
            "http://github.com/giocasnet/network-toolbox",
            "https://github.com/giocasnet/network-toolbox/ x",
            "https://github.com/giocasnet/network-toolbox/\"&calc",
            "file:///C:/Windows/System32/calc.exe",
            "",
        ] {
            assert!(!allowed_url(bad), "{bad}");
        }
        assert_eq!(
            open_url("https://example.com/").unwrap_err(),
            "Indirizzo non consentito"
        );
    }

    #[test]
    fn nome_di_windows() {
        assert_eq!(
            os_label("Windows 10 Pro", "24H2", Some(26100), Some(2605)),
            "Windows 11 24H2 (build 26100.2605)"
        );
        assert_eq!(
            os_label("Windows 10 Enterprise", "22H2", Some(19045), None),
            "Windows 10 22H2 (build 19045)"
        );
        assert_eq!(
            os_label("Windows Server 2022 Standard", "21H2", Some(20348), Some(1)),
            "Windows Server 2022 Standard 21H2 (build 20348.1)"
        );
        assert_eq!(os_label("", "", None, None), "Windows");
    }
}
