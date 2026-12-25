# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Floodplain is a fork of **SpiderFoot 4.0** — an OSINT (open source intelligence) automation tool. It runs 200+ pluggable collection modules in a publisher/subscriber pipeline against a target (domain, IP, email, phone, username, bitcoin address, etc.), stores findings in SQLite, and applies a YAML-driven correlation engine. It exposes both a CherryPy web UI and a CLI.

Versioning restarted at `0.0.1` (SemVer pre-1.0: MINOR for features and breaking changes, PATCH for fixes; record changes in `CHANGELOG.md`; bump `VERSION`, `floodplain/__version__.py`, `sfcli.py` and the README badge together — `test/unit/test_version_consistency.py` enforces it). The core package is `floodplain/` (renamed from `spiderfoot/` in Tier 3 of `REBRAND.md`). A deprecated `spiderfoot/` shim aliases it (same objects, `DeprecationWarning`) so third-party modules doing `from spiderfoot import ...` keep working — new code must import from `floodplain`. Deliberately **not** renamed: the `SpiderFoot*` class names and the `sfp_` module prefix (Tier 4, declined), the `sf*.py` entrypoints, and legacy data names (`~/.spiderfoot`, `spiderfoot.db`, `SPIDERFOOT_*` env vars) which are honoured for existing installs. Do not "fix" those. See `REBRAND.md`.

## Commands

Python 3.12+ required (CI matrix: 3.12–3.15 on ubuntu + macOS; lint runs on 3.14). Lockfiles are generated with `./test/update-requirements` (uv), which ignores releases younger than 7 days; keep that rule for direct pins too unless a release fixes a vulnerability. `test/requirements.txt` and `test/acceptance/requirements.txt` pull in pins via `-r`; GitHub only re-parses a manifest when *that* file changes, so when you bump a pin in `requirements.txt`, also update the "Last synced" date in both test manifests in the same commit — otherwise Dependabot keeps stale alerts open.

```bash
# Install runtime + dev/test deps
pip3 install -r requirements.txt
pip3 install -r test/requirements.txt

# Run the web UI (also the normal way to use the app)
python3 ./sf.py -l 127.0.0.1:5001

# Run a headless CLI scan
python3 ./sf.py -s example.com -t INTERNET_NAME -o json
python3 ./sf.py -M          # list modules
python3 ./sf.py -T          # list event types

# Lint (this is a hard CI gate — must pass with zero violations)
python3 -m flake8 . --count --show-source --statistics

# Run the PR-gating test suite (lint + unit + integration, excludes live-network module tests)
./test/run

# Unit tests only — this is what gates PR merges
python3 -m pytest test/unit -n auto --dist loadfile --cov=. .

# A single test file / test / parametrized case
python3 -m pytest test/unit/floodplain/test_spiderfootevent.py
python3 -m pytest test/unit/modules/test_sfp_dnsresolve.py::TestModuleDnsresolve::test_handleEvent
python3 -m pytest -k "watchedEvents"

# Security/supply-chain checks (both are CI gates)
./test/bandit                                  # bandit SAST (CI fails on high-sev/med-confidence)
pip-audit --strict -r requirements.txt         # known-CVE scan of pinned deps
pip-audit --strict -r requirements.lock        # full locked closure (hash-pinned)
```

`flake8` config lives in `setup.cfg` (max line length effectively ignored via E501; `max-complexity=60`; google docstrings; per-file ignores matter — check there before "fixing" a lint suppression). `.pylintrc` also exists but flake8 is the enforced gate.

## CI gates (`.github/workflows/`)

- `tests.yaml` — **the PR merge gate**: flake8 lint + deterministic `test/unit` across the Python/OS matrix. Integration tests are deliberately excluded here.
- `integration.yaml` — runs `test/integration` (spawns real `sf.py` subprocesses, starts a web server, makes live network calls) on push-to-master / manual only, so its flakiness never blocks a PR.
- `bandit.yml` — SAST, gates on high-severity findings.
- `dependency-audit.yml` — `pip-audit` on requirements changes + weekly. The only workflow with a `schedule:`: GitHub disables such workflows entirely after 60 days without commits.

## Architecture

### Entry points (repo root)
- `sf.py` — main launcher. Loads all modules + correlation rules into `sfConfig`, then either starts the web server (`-l`), runs a CLI scan (`-s`), or runs correlations against an existing scan (`-C`). A CLI scan spawns `startSpiderFootScanner` in a separate `multiprocessing.Process` and polls the DB for completion.
- `sfwebui.py` — CherryPy web application (`SpiderFootWebUi`). Serves the UI and a JSON API; templates in `floodplain/templates/` (Mako), static assets in `floodplain/static/` (`floodplain.js/.css`, `img/floodplain-*.png`). UI notifications/confirm dialogs go through `sf.notify` (`floodplain.notify.js`), which renders text only — never build HTML from server or scan data. Vendored libraries live in `floodplain/static/node_modules/` and must be permissively licensed, ship their LICENSE file, and be listed in `package.json` and `THIRD-PARTY-NOTICES.md` (`test/unit/test_third_party_notices.py` enforces it).
- `sfcli.py` — interactive remote CLI client that talks to a running web server's API.
- `sflib.py` — the `SpiderFoot` utility class: HTTP fetching, DNS, target/type detection, module dependency resolution (`modulesProducing`/`modulesConsuming`/`eventsToModules`), config serialize/unserialize. Passed to every module as `self.sf`. For raw TCP use `self.sf.safeSocket()`/`safeSSLSocket()`, which honour the user's proxy and never fall back to a direct connection; never open a socket in a module. For DNS use `resolveHost()`/`resolveIP()`, or `self.sf.dnsResolver([servers])` and `dnsTransfer()`; never create a dnspython resolver in a module (`test/unit/modules/test_proxied_dns_modules.py` enforces it). Setting `socksProxy` also replaces the `socket` module's lookup functions, so libraries' lookups are proxied too. Test with `test/unit/socks_server.py`.
- `sfscan.py` — `SpiderFootScanner`: instantiates the selected modules, wires the event pipeline, drives a scan to completion, runs post-scan correlations.

### The `floodplain/` package (core engine)
- `plugin.py` — `SpiderFootPlugin`, the base class every module extends. Defines the event model: `watchedEvents()`, `producedEvents()`, `handleEvent()`, `notifyListeners()`, `registerListener()`, `checkForStop()`, and `threadWorker()`. Modules communicate **only** via events; a module never calls another module directly.
- `event.py` — `SpiderFootEvent`: the unit of data passed between modules (`eventType`, `data`, `module`, `sourceEvent`). Events form a parent chain back to the synthetic `ROOT` event; `notifyListeners` walks this chain to suppress duplicate cascades (`storeOnly`).
- `db.py` — `SpiderFootDb`: all SQLite access (scan instances, events, config, correlations). New event types go in `eventDetails`; existing databases pick them up automatically on open (`INSERT OR IGNORE`). The DB lives at `<dataPath>/floodplain.db` (or a pre-existing `spiderfoot.db`; NOT in the app dir — `sf.py` hard-errors if `floodplain.db`/`spiderfoot.db`/`passwd` is found in the working directory).
- `correlation.py` — `SpiderFootCorrelator`: parses and executes the YAML rules in `correlations/`.
- `target.py` — `SpiderFootTarget`: target value + type + aliases.
- `threadpool.py` — `SpiderFootThreadPool` for intra-module concurrency.
- `helpers.py` — `SpiderFootHelpers`: module/rule loading (`loadModulesAsDict`, `loadCorrelationRulesRaw`), `dataPath()` / `cachePath()` / `logPath()` / `dataFile()` (precedence: `FLOODPLAIN_DATA` > legacy `SPIDERFOOT_DATA` > `~/.floodplain` > existing legacy `~/.spiderfoot`; env paths must be absolute; dirs created 0700; legacy file names like `spiderfoot.db` are kept when present), `proxyUrl(config)` (the configured proxy's URL, shared by scans and AI triage; raises when the settings are unusable, in which case nothing may connect), `netblockWithinLimit()` (use before expanding any netblock into per-address lookups: bounds by address count, IPv6-safe, hard cap 65,536), target-type detection, scan ID generation, wordlists.
- `websearch.py` — shared web-search providers (currently `BraveSearch`) behind one `search(query, max_results)` interface; `providerFromOpts()` picks one from module options (one key option per provider), `hostMatches()` does subdomain-boundary URL checks. Use this instead of calling a search API from a module.
- `cve.py` — parses CVE records from CIRCL's bulk API and NVD 2.0 (same record layout) and picks the CVSS score that sets a CVE's severity; also reads the CISA KEV listing date (part of the same record); network-free. `correlations/vulnerability_known_exploited.yaml` depends on the text layout `cveInfo()` returns. Modules call `self.sf.cveInfo(cve)`, and `self.sf.cvePrefetch(cves)` first when they have a list: the sources allow so few requests per minute that one per CVE leaves most unrated. Tested against recorded responses in `test/unit/data/cve/`.
- `rdap.py` — parses IANA's RDAP service list and registry/registrar domain records into WHOIS-style text; network-free, treats records as hostile (bounded, redacted values dropped, registrar links restricted to public HTTPS). Used by `sfp_whois`, which falls back to WHOIS. Tested against recorded responses in `test/unit/data/rdap/`.
- `proxydns.py` — DNS through the proxy (HTTPS to 1.1.1.1/8.8.8.8, then TCP; TCP only for servers given by address) and proxied zone transfers. Reached through `self.sf.dnsResolver()`/`dnsTransfer()`.
- `metadata_parser.py` — parses untrusted PDF/image/Office files; run by `sfp_filemeta` as a separate process with memory/CPU/time limits. Never import a document parser into the scanner process.
- `logger.py` — multiprocessing-safe logging via a shared queue (`logListenerSetup`/`logWorkerSetup`); modules log through `self.debug/info/error`, which inject the `scanId`.

### Modules (`modules/`, ~208 files, `sfp_*.py`)
Each module is a single file defining a class named identically to the file (`sfp_dnsresolve.py` → `class sfp_dnsresolve(SpiderFootPlugin)`). A module declares:
- `meta` dict — `name`, `summary`, `flags`, `useCases` (`Footprint`/`Investigate`/`Passive`), `categories`, and (for API modules) `dataSource` with `apiKeyInstructions`.
- `opts` / `optdescs` — user-configurable options and their descriptions.
- `setup(self, sfc, userOpts)` — receives the `SpiderFoot` instance and merges user options.
- `watchedEvents()` — event types this module consumes (`["*"]` for all).
- `producedEvents()` — event types this module emits.
- `handleEvent(self, event)` — core logic; calls `self.notifyListeners(SpiderFootEvent(...))` to emit results, and checks `self.checkForStop()` in loops.

The scanner builds the module graph by matching `producedEvents`/`watchedEvents`. `sfp__stor_db` and `sfp__stor_stdout` (double underscore) are special storage sinks always appended to the module list. `sfp_template.py` is the scaffold for new modules and is intentionally excluded from loading. `sfp_tool_*` modules shell out to external binaries (nmap, whatweb, dnstwist, etc.) — always via list-form `Popen`, never `shell=True`, always with a `communicate(timeout=...)`, and tool output is parsed as untrusted input. Pass `env=self.sf.toolEnvironment(name, *proxy types)`, which refuses to run the tool with a proxy it cannot use. List a proxy type only after recording the tool's packets: several tools with a proxy option still look up names or connect directly. `test/unit/modules/test_proxied_tools.py` lists what each may use. `Dockerfile.full` bundles the tools: binaries are SHA-256-verified, git sources commit-verified, Python tools hash-locked in `docker/tools-requirements.lock` (regenerate with `./test/update-requirements`), and `docker/configure_tools.py` writes the tool paths on first start. Bumping a tool means updating its version **and** checksum/commit together.

### Correlation rules (`correlations/`, YAML)
38 pre-defined rules plus `template.yaml`. A rule has `id`, `version`, `meta`, `collections` (what to pull from scan results), optional `aggregation`/`analysis`, and `headline` (how to present a match). `correlations/README.md` is the authoritative reference. Rules run automatically after each scan and can also be run standalone with `sf.py -C <scanID>`.

### Tests (`test/`)
- `test/unit/` — deterministic, network-free; mirrors source layout (`test/unit/floodplain/`, `test/unit/modules/` with one `test_sfp_*.py` per module). This is the suite that gates merges. To test a module against canned HTTP responses use `ModuleRun` from `test/unit/module_runner.py`. `test/unit/modules/test_failed_responses.py` runs every module against error and empty responses: an exception in `handleEvent()` disables a module for the rest of the scan. `test/unit/test_modules.py` requires that every reported event type is declared and every option is used.
- `test/integration/` — heavier; `test/integration/modules/` hits live third-party services and is excluded from PR runs (most self-skip without API keys).
- `test/acceptance/` — Robot Framework browser tests against a running web server on port 5001.
- `test/conftest.py` — provides `default_options` / `web_default_options` / `cli_default_options` fixtures; tests use a separate `spiderfoot.test.db`.

## Keeping docs in sync

Any change that adds, removes, renames or re-describes a module, option, CLI flag, event type or user-visible feature must update the docs **in the same commit**:

- `README.md` module table — enforced by `test/unit/test_readme_modules.py` (part of the PR gate). Rows are derived from module metadata: `[meta name](dataSource/toolDetails website)|meta summary|type`, sorted case-insensitively; the failure message prints the exact row to add/replace.
- `README.md` feature list / counts, `ROADMAP.md` status, and `CLAUDE.md` (this file) when architecture, commands or counts change.
- `docs/module-health-*.md` when a module is removed or retired for service health.
- Removing a module also means removing its unit + integration tests and any references (e.g. trusted-module lists such as `sfp_names`).

## Security doctrine

This repo's hardening posture (exact-pinned deps + `requirements.lock` for hash-verified installs, pip-audit/bandit CI gates, fail-closed input handling) is intentional and called out throughout `requirements.txt`, the workflows, and `ROADMAP.md`. When touching dependencies, keep exact pins and regenerate `requirements.lock`; when touching parsers or external input, preserve fail-closed validation. New external-tool modules must use list-form subprocess invocation.
