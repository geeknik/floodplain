# Changelog

Versions follow SemVer. Before `1.0.0`, a minor version bump may contain
breaking changes.

## 0.2.1 (2026-12-23)

Upgrade if you scan through a proxy.

### Security

- These connected directly even with a proxy configured, revealing your address.
  They now use the proxy, and fail rather than connect directly:
  - TCP port scans (`sfp_portscan_tcp`) and certificate checks (`sfp_sslcert`),
    which connect to the target itself.
  - WHOIS and IP range lookups (`sfp_whois`), which also revealed the IP range
    to your DNS server.
- The proxy password is no longer written to scan logs. If you used a proxy with
  a password, change it, or delete the logs and scans from earlier versions.

DNS lookups still use your DNS server, not the proxy, and external tools such as
nmap make their own connections.

### Changed

- `sfp_portscan_tcp` does not scan through a proxy that accepts every connection
  without trying it, because every port would look open.

## 0.2.0 (2026-12-23)

### Added

- CVE findings show whether the CVE is in CISA's Known Exploited Vulnerabilities
  (KEV) catalog, and since when. A new correlation rule,
  `vulnerability_known_exploited`, reports each affected host.
- `sfp_whois` looks up domains with RDAP, the successor of WHOIS, and falls back
  to WHOIS where a registry has no RDAP service. Domains such as `.dev`,
  `.uk` and `.io`, where WHOIS lookups had stopped working, have results again.

### Fixed

- `sfp_countryname` recognizes country codes in WHOIS data, such as
  `Registrant Country: US`. It read only the first letter of the code.

## 0.1.0 (2026-12-23)

Upgrade from 0.0.1 promptly: it contains the security problems listed below.

### Breaking changes

- Python 3.12 or newer is required (3.12 to 3.15 are tested).
- Google Custom Search support is removed (`sfp_googlesearch`, and the Google
  options of `sfp_pastebin` and `sfp_socialprofiles`). Google shuts the API down
  on 2027-01-01. Use `sfp_bravesearch` and the `brave_api_key` options.
- The web UI refuses to listen on a non-loopback address without a `passwd` file.
  The Docker Compose setup now publishes port 5001 on `127.0.0.1` only.
- The core package is named `floodplain`. `spiderfoot` still works as a
  deprecated alias.
- On the command line, targets such as `1234`, IPv6 addresses and Bitcoin
  addresses are scanned as what they are. They were silently treated as usernames.
  Quote a target (`'"1234"'`) to force a username.

### Security

- PDF, image and Office files from scan targets are parsed in a separate process
  with memory, CPU, time and output limits.
- Fixed a denial of service through hostile DNS zone transfers, hostname-dense
  pages, oversized TruffleHog output and leaked testssl.sh file descriptors.
- Fixed script injection through a crafted settings URL and through UI messages.
- A scanned site can no longer plant fake CVE findings through `sfp_tool_nuclei`.
- TruffleHog findings store a masked secret instead of the full value.
- The full Docker image installs only pinned, checksum-verified tools.
- All dependencies updated. `ipaddr`, `pygexf` and `secure` are no longer needed.

### Added

- ASN targets may be written `AS1234`.

### Changed

- CVE findings have a severity again. NVD retired the API the lookup used and
  CIRCL changed its format, so every CVE was reported as unrated and the
  vulnerability correlation rules did not fire.
- `sfp_tool_trufflehog` and `sfp_tool_nuclei` require version 3 of their tools.
- `sfp_tool_wappalyzer` was removed; Wappalyzer is no longer open source.
- Fixed `sfp_tool_whatweb`, which crashed on every run.
- The SpiderFoot logo in the web UI was replaced with a Floodplain one.
- The GPL-licensed AlertifyJS library was replaced, so everything bundled is
  permissively licensed.
