# Changelog

## 2.8.1 — 10 Dec 2026 — Safer reading of the Windows network tables
- **Neighbours and scans**: the network tables read from Windows (ARP/NDP neighbours used by the
  Neighbours tab and by the scans, IPv6 routes, IPv6 adapters, addresses of this PC) go through a
  single wrapper that is created only when the call succeeds with a non-null pointer, reads the rows
  without going past the table and always frees it, also on early returns. Fixes the CodeQL alert
  "Access of invalid pointer" (#35) and applies the same hardening to the other four reads with the
  same pattern. No visible change.

## 2.8.0 — 9 Dec 2026 — IPv6 in the network tools, IPv6 subnet calculator and "How it works" panels
- **Subnet**: new IPv4 | IPv6 selector in the heading (the choice is remembered; typing an address
  of the other version switches it). For IPv6 the calculator shows the network, the exact number
  of addresses (also as a power of two), the /64 networks it contains, first and last address,
  expanded form, mask, address type (global, ULA, link-local, deprecated site-local, documentation,
  multicast, 6to4, Teredo, NAT64…) and the `ip6.arpa` reverse zones (several when the prefix is not
  a multiple of 4). A bar shows the network and host parts of the 128 bits. "Split into" lists the
  longer prefixes (default: the next multiple of 4, up to /64) and the subdivision table shows the
  first 256 subnets with the total. Counts up to 2^128 are exact.
- **Number converter**: new IPv6 field, with the free width (128 bits), in both directions.
- **How it works**: every tool except the home screen has a panel at the bottom with key concepts
  and practical tips. It is open by default; a click on its heading closes it and the choice is
  remembered per tool. In Subnet the cards follow the IPv4 | IPv6 selector.
- **IPv6 in the network tools**: TCP ports, TLS certificates, HTTP headers, SMTP, NTP, SNMP, DNS,
  Whois and Blacklist have an Auto | IPv4 | IPv6 selector in the heading (remembered per tool) and
  accept IPv6 addresses, also in brackets (`[2001:db8::1]`, `https://[2001:db8::1]:8443/`). A single
  resolver serves them all: Auto uses the IPv4 address of a name if there is one, otherwise the
  IPv6 one; IPv4 and IPv6 use only that family and say clearly when the name has no address of it.
  - Reverse DNS for IPv6 addresses through the `ip6.arpa` zone (also in the SMTP checks, which
    compare the PTR with the addresses of the same family).
  - Blacklist: IPv6 addresses are queried with the 32 reversed nibbles (RFC 5782); for lists that
    do not document IPv6 a "clean" result says so.
  - HTTP headers: with IPv4 or IPv6 every request of the chain, redirects included, uses only that
    family.
  - DNS: the selector chooses how the servers are reached, the system ones included.
  - SMTP: EHLO accepts the IPv6 literal `[IPv6:2001:db8::25]`.
  - The "How it works" panels of these tools have an IPv6 card and tip.
- **Ping and traceroute over IPv6**: both tools have the same Auto | IPv4 | IPv6 selector and send
  ICMPv6 echo requests (`Icmp6SendEcho2`) to IPv6 hosts; hop names come from `ip6.arpa`. The output
  has no TTL for IPv6 (Windows does not return it) and reports "Packet too big". "Find MTU" stays
  IPv4 only (IPv6 routers never fragment) and says so when IPv6 is chosen.
- **Local network, Neighbours**: new **This PC** tab with the addresses of every adapter of this
  PC (`GetUnicastIpAddressTable`): IPv4 and IPv6 with network, type (GUA, ULA, link-local),
  origin (manual, DHCP, DHCPv6, SLAAC), state (in use, deprecated, being verified, duplicate) and
  lifetime. A check says whether the PC has a global IPv6 address, warns when an IPv6 router is
  present but the PC has no global address, and flags duplicate addresses. IPv6 addresses in the
  device list have a GUA/ULA/LL chip. The tab is also in the copied text.

## 2.7.0 — 3 Dec 2026 — About dialog with manual update check
- **About**: new ⓘ button in the top bar, next to Home. It opens a dialog with version and
  architecture, Tauri and WebView2 versions, the Windows version (read from the registry), licence
  and a link to the source code; "Copy details" copies them for a bug report. It closes with Esc,
  "Close" or a click outside the box.
- **Updates**: "Check for updates" in the About dialog asks GitHub for the latest published
  release, only when pressed (never at startup or in the background), and says whether a newer
  version exists, with a link to its page. Nothing is downloaded or installed. The browser opens
  only pages of the project repository.
- **Wi-Fi**: the adapter list is empty instead of failing if Windows returns no list.

## 2.6.2 — 2 Dec 2026 — dependency update
- **Dependencies**: `cookie` 0.18.2 → 0.18.3 (GHSA advisory on private cookie nonces repeating
  after `fork()`). The app was not affected: `cookie` arrives only through Tauri, and on Windows
  processes do not fork.
- **Tests**: the DNS test servers retry the bind when the UDP port falls in a range Windows
  reserves for TCP (error 10013, random failures of the build). No change to the app.

## 2.6.1 — 30 Nov 2026 — Subnet calculator with mask and chosen subdivision
- **Subnet**: the network can be written with a dotted mask too (`172.16.24.10 255.255.252.0` or
  `172.16.24.10/255.255.252.0`), like in Subnet scan and Local network. A mask that is not
  contiguous is rejected with an explanation.
- **Subnet**: while typing, a line under the field shows how it is read (network, mask, usable
  hosts, range). An address still without prefix or mask gets a grey hint; an invalid value is
  shown in red after a short pause. Meanwhile "Calculate" is disabled, with the "not allowed"
  cursor. A row of prefix buttons (/8 … /30) replaces or adds the prefix in the field.
- **Subnet**: new "Split into" list (none, or any longer prefix, with the number of networks and
  hosts), enabled once the network is valid; the default stays the prefix + 2. The subdivision is a
  table with network, first and last host, broadcast and hosts of each subnet (up to the first 256,
  with the total).

## 2.5.0 — 30 Nov 2026 — network mask and English on first start
- **Subnet scan** and **Local network**: the network can also be written with a dotted mask,
  `172.16.24.0 255.255.255.0` (or `172.16.24.0/255.255.255.0`), besides `172.16.24.0/24`. A mask
  that is not contiguous (e.g. `255.255.25.0`) is rejected with "Invalid mask". Examples are shown
  under the field.
- **Language**: on first start the interface is in English; the choice made with the flag button
  is remembered as before. An existing installation that never chose a language keeps Italian.

## 2.4.0 — 23 Nov 2026 — security fixes
- **HTTP headers**: the `http://` probe that checks the redirect to HTTPS now asks only for
  `http://host/`. Before, it repeated the whole typed address in clear text, path and query
  included (signed links, reset tokens).
- **HTTP headers**: a redirect is no longer followed from a response obtained with an invalid
  certificate, nor from a public site towards a local or private address. The result shows the
  redirect that was not followed; an internal address can still be checked by entering it.
- **DNS, Email, Bonjour**: `hickory-proto` and `hickory-resolver` updated to 0.26.3. The DNS
  message parser of 0.24 could reserve memory out of proportion to a small response
  (RUSTSEC-2026-0491); the app parses the replies of the queried DNS server and the Bonjour
  datagrams with it. `url` updated to 2.5.9 (RUSTSEC-2026-0592).
- **CSV**: every "Copy CSV" (Neighbours, Bonjour, UPnP, SNMP, Wi-Fi) now marks with a leading `'`
  the text that a spreadsheet would read as a formula (`=`, `+`, `-`, `@`...): SSIDs, device names
  and SNMP values come from the network. Numbers stay numbers.
- **Bonjour and UPnP**: limits on queued datagrams, services, hosts, addresses and records per
  device; beyond them the result says it is partial. The follow-up questions of a Bonjour round are
  bounded. In UPnP the Stop button also interrupts the download of the descriptions.
- **Email (MTA-STS)** and **public IP**: the response is read with its size limit checked while it
  arrives, not after the whole download.
- **Password generator**: the protected copy opens the clipboard with the app window as owner,
  refuses the copy if the formats that keep it out of the clipboard history cannot be set, and
  reads the clipboard sequence number before closing it. Only the timer of the last copy clears
  the clipboard.
- SNMP requests no longer show the community and passwords in their debug form.

## 2.3.0 — 23 Nov 2026 — Bonjour and UPnP in Local network
- **Local network, Bonjour tab**: browser for the services announced with mDNS / DNS-SD
  (printers, AirPlay, SMB, SSH, web interfaces...). It enumerates every service type, then reads
  host, port, TXT records and addresses of each instance. Results are grouped by host, with search,
  CSV and shortcuts to Ping, Ports and SNMP. It flags Telnet and FTP announcements and, as
  information, remote access and file sharing.
- **Local network, UPnP tab**: SSDP search on every IPv4 adapter, then the device description
  (manufacturer, model, services). A router with UPnP IGD enabled is flagged. The description is
  downloaded only if its URL points to the address that replied; nothing is ever sent to the
  devices and the router's port mappings are not read.
- Both tabs only send multicast questions, have a selectable listening time and a **Stop** button
  that keeps what has been found so far.
- No new dependency beyond `socket2` (already used by `tokio`).

## 2.2.0 — 20 Nov 2026 — Ping size and MTU, Email tabs
- **Ping**: selectable data size (presets 32, 64, 512, 1024, 1472, 1500, or any value from 0 to
  65500 bytes) and a "Do not fragment" (DF) option. A packet that does not fit the path is shown as
  `Frag needed and DF set`.
- **Find MTU** button: sends echoes with DF and a growing size and finds the largest packet the
  path carries (binary search; the usual 1500 is confirmed in three packets). The result is the
  path MTU and the largest data size for an unfragmented ping.
- **Email**: the two forms (domain records, message headers) are now two tabs.

## 2.1.0 — 18 Nov 2026 — portable version
- **Portable version**: `build.ps1` also produces `release\NetworkToolbox-portable\` and
  `NetworkToolbox-<version>-portable.zip` (exe, `oui.txt`, `portable.txt`, licence files), to run
  from a USB stick without installing. While `portable.txt` is next to the exe, the WebView2 data
  (language, theme, SNMP profiles) is kept in a `data` folder beside it instead of
  `%LOCALAPPDATA%`; without the file, or if the folder cannot be created, the app behaves as the
  installed one.
- The main window is now created in code (`"create": false` in `tauri.conf.json`) so that the data
  folder can be chosen at start-up; no change for the installed version.

## 2.0.0 — 18 Nov 2026 — first public release
- Windows desktop app (Rust + Tauri 2) with network diagnostic tools: ping, traceroute, subnet
  scan, Wake-on-LAN, DNS, TCP ports, whois, blacklist, public IP, subnet calculator, HTTP headers,
  TLS certificates, email, NTP, SNMP v1/v2c/v3, SMTP server, Local network, Wi-Fi, password
  generator, number converter and UUID generator.
- Bilingual interface (Italian default, English selectable) and backend messages.
- **Licence files**: `LICENSE` (Apache 2.0), `NOTICE` and `THIRD-PARTY-LICENSES.md` (fonts, IEEE
  registry and the Rust crates with their licences).
- **Documentation**: `README.md` (and Italian `README.it.md`) with feature table, screenshots
  (`docs/screenshots/`), installation, notes on the unsigned binaries (SmartScreen/EDR) and
  responsible use; `SECURITY.md`, `CONTRIBUTING.md`.
- **CI**: `.github/workflows/ci.yml` (format, clippy, tests and UI smoke test on Windows).
