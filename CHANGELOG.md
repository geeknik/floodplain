# Changelog

Versions follow SemVer. Before `1.0.0`, a minor version bump may contain
breaking changes.

## 0.3.2 (2026-12-24)

### Security

- `sfp_dnsneighbor` ignored "Validate that reverse-resolved hostnames still
  resolve back to that IP". Anyone could point the reverse DNS of a nearby
  address at your target and have that address scanned as part of it. Such
  addresses are now reported as affiliates.

### Added

- `sfp_customfeed` checks netblocks, AS numbers and IPv6 addresses, as its
  description promised, and matches addresses inside listed netblocks.

### Changed

- Removed options that never had any effect: the netblock and subnet options of
  `sfp_intelx`, and "skip common on wildcard" of `sfp_dnsresolve`.
- `sfp_greynoise_community` and `sfp_securitytrails` no longer accept netblocks,
  which they could not look up.

### Fixed

- Strict mode (`sf.py -x -t ...`) printed no results.
- `sfp_robtex` never finished when Robtex had no record of an address,
  `sfp_hunter` when Hunter returned fewer addresses than announced, and
  `sfp_citadel` while Leak-Lookup limited the request rate.
- An ordinary answer such as "not found" switched these modules off for the rest
  of the scan: `sfp_alienvault`, `sfp_greynoise`, `sfp_greynoise_community`,
  `sfp_whatcms`. An unexpected answer did the same to `sfp_circllu`,
  `sfp_duckduckgo`, `sfp_etherscan`, `sfp_googlemaps`, `sfp_onyphe`,
  `sfp_phishtank`, `sfp_ripe`, `sfp_seon`, `sfp_snov`, `sfp_sociallinks`,
  `sfp_spur`, `sfp_stackoverflow`, `sfp_stevenblack_hosts` and `sfp_twilio`.
- `sfp_etherscan` uses version 2 of the API. Version 1 has been shut down.
- `sfp_stackoverflow` finds IP addresses, sends its API key, and needs two
  requests per search instead of one for every result.
- `sfp_phishtank` reported hosts whose name is part of a listed name, such as
  `t.co` for `reddit.com`.
- `sfp_googlemaps` never reported coordinates.
- `sfp_onyphe` missed host names of records that share a location, and went on
  after its API key was rejected.
- `sfp_greynoise` skipped the rest of a netblock after one old record.
- `sfp_securitytrails` reported hosts repeatedly and could lose the first page
  of results.
- `sfp_hackertarget` went on after its quota was used up, and reported error
  messages as DNS records.
- `sfp_customfeed` ignored feeds with Windows line endings, never downloaded a
  feed again with a cache period of 0, and kept using the old feed after its URL
  was changed.
- The cache period of 11 blocklist modules, the list choices of `sfp_abusech` and
  the generic TLD option of `sfp_countryname` had no effect.
- 21 modules did not declare every event type that they report, so selecting
  modules by event type (`-t`, "By Required Data") missed them.

## 0.3.1 (2026-12-24)

### Security

- AI triage now contacts OpenRouter through the configured proxy, or fails.
  Before, it connected directly, so OpenRouter could see your address. A SOCKS4
  proxy must support SOCKS4a for this.

### Fixed

- `sf.py --triage` ignored the saved settings and always reported that AI triage
  was not configured.
- An invalid proxy port left a scan without a failed status. It now fails with a
  message that names the port.
- `sfp_tool_onesixtyone` left a file in the system's temporary directory every
  time it was loaded. You can delete the old ones, whose names end in
  `communities`.
- `sfp_tool_retirejs` left a folder in the system's temporary directory when it
  could not download a script or start retire.js.

## 0.3.0 (2026-12-24)

Upgrade if you scan through a proxy.

### Security

- DNS lookups now go through the configured proxy, or fail. Before, whoever ran
  your DNS server could see which names you were investigating. This covers every
  module, including DNS blocklists and zone transfers.
- External tools (`sfp_tool_*`) use the proxy or do not run. Before, they
  connected to the target directly.
  - CMSeeK, retire.js and testssl.sh run with an HTTP proxy only (testssl.sh:
    only one without a login). TruffleHog and wafw00f run with any proxy.
  - DNSTwist, nbtscan, Nmap, Nuclei, onesixtyone, snallygaster and WhatWeb do not
    run while a proxy is set: they cannot use one, or still connect or look up
    names directly when they do.

### Changed

- With a proxy, lookups ask the public DNS servers 1.1.1.1 and 8.8.8.8, over HTTPS
  or else TCP, because proxies do not carry normal DNS and cannot reach a DNS
  server on your network. Set "DNS server" to use another one that the proxy can
  reach over TCP port 53.
- With a SOCKS5 proxy, the proxy looks up the names of web servers, as with TOR.
- A scan fails at the start if the proxy's own name cannot be looked up.

### Fixed

- `sfp_quad9`, `sfp_comodo` and `sfp_cleanbrowsing` reported a host as malicious
  when their DNS server could not be reached, or when the host only had an IPv6
  address.
- `sfp_dnscommonsrv` found nothing, because every lookup failed with an error.
- `sfp_tool_retirejs` found nothing with retire.js 6, the version in the full
  Docker image.
- A proxy user name or password may contain characters such as `/`, `#` and `@`.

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
