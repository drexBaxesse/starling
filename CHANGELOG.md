# Changelog

All notable changes to Starling are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Phase 2A automatic sanitized observation capture** (`capture.py`,
  `correlation.py`, `evidence.py`, `server.py`, module output annotations,
  `tests/test_phase2a.py`): unified MCP dispatch now best-effort captures one
  immutable, sanitized observation per tool call in the `default` case only,
  preserving every public tool name/schema/description/prompt and visible
  `ToolResult` text, `isError`, and `structuredContent`. Capture uses a
  registry-authoritative source/provider map, query-field allowlists,
  fail-closed outcome validation/classification, and registry-controlled URL
  minimization (HTTP(S) origin only, fixed provider templates/literal
  `/robots.txt`, credentials/query/fragment and identifier/high-entropy path
  stripping). Added schema version 3 / source-policy version 2 with preserved
  checksums 1 and 2, v0/v1/v2→v3 migration coverage, fresh schema rebuild with
  `incomplete` outcome support, and new policy rows
  (`username_enumeration` and `username_probe` non-eligible;
  `http_fingerprint`/`http_page`/`robots_txt` under `direct_http`; separate
  `shodan_internetdb`/`shodan` observations sharing group `shodan`). Six
  outcomes (`success`, `empty`, `not_found`, `transient_error`, `incomplete`,
  `error`) are recorded with advisory `expires_at` (90 days promotable, 30
  days non-promotable); only promotable outcomes can be referenced as
  observation evidence and automatic capture never creates evidence,
  assessments, links, entities, or verification. Added safe, rate-limited
  diagnostics and sanitized audit metadata; capture failures never break
  dispatch. Offline suite is 178 tests.
- **Phase 1A evidence foundation** (`evidence.py`, `correlation.py`,
  `tests/test_evidence.py`, docs): versioned SQLite migrations
  (v1 baseline entity graph, v2 evidence/provenance foundation) with
  transactional apply, checksum verification, WAL-safe standalone
  pre-migration backups, an explicit backup inventory with sensitivity and
  retention metadata, and safe retention that preserves failed-migration and
  the only recoverable backup. Added append-only observations, evidence,
  entity/link evidence links, evidence links, evidence assessments,
  assessment sources, entity aliases, audit log and investigations tables,
  enforced by database triggers; investigation isolation via composite
  foreign keys and link triggers; a versioned source-independence policy
  (`source_policy` v1) requiring two eligible independent groups for
  corroboration; fail-closed recursive persistence sanitization with hashes
  over sanitized stored content; owner-only database/backup/report
  permissions; and evidence service helpers (`record_observation`,
  `record_evidence`, `add_evidence_assessment`, `get_observation`,
  `get_entity_evidence`). Automatic graph writes append unverified
  assertion/observation evidence but never fabricate verification. Existing
  entity/link IDs, APIs and 98 baseline tests are preserved (120 total
  offline tests). Migration/backup rollback and recovery are documented in
  `SECURITY.md`.
- CI matrix (Python 3.11/3.12) with offline tests, `ruff`, `mypy`, and
  coverage reported to the Actions step summary (`.github/workflows/ci.yml`).
- Security scanning workflow (`.github/workflows/security-scan.yml`):
  AgentAvow (`fail_on: do_not_connect`, PR comments) plus a fallback static
  audit whose Markdown/JSON report is uploaded as a commit-tied artifact.
- `scripts/security_check.py` — stdlib-only static audit (hardcoded
  secrets, dangerous execution, outbound hosts, MCP schema secret params,
  obfuscation signals, git hygiene for `.env`/`*.key`).
- `scripts/verify_clients.py` — live stdio smoke check (SDK + raw JSON-RPC
  fallback) proving `initialize`/`tools/list`/`starling_status` work
  keyless and leak no secrets.
- `pyproject.toml` (packaging metadata, pinned dependency ranges, ruff /
  mypy / coverage configuration); `Dockerfile` + `.dockerignore` for
  isolated stdio execution with no baked-in secrets.
- `SECURITY.md`, `CONTRIBUTING.md`, issue/PR templates; README trust
  signals (CI/license/security badges), end-to-end example, sample
  `starling_status` output, Verification & Self-Audit and Local Model
  Ergonomics sections; `docs/CODEX.md` for OpenAI Codex CLI registration.

### Changed

- Installers (`install.sh`/`install.ps1`) now print their plan before
  executing, remain idempotent, never overwrite an existing `.env`, and
  state explicitly that no secrets leave the machine.
- Dependency ranges pinned in `requirements.txt` and `pyproject.toml`;
  `mcp` capped to the 1.x line (`>=1.2.0,<2.0.0`) — see Fixed.

- **Phase 1B hardening (negative evidence, outbound HTTP, transport/audit,
  JSON safety, docs alignment):**
  - Transient failures are never cached as negative intelligence: DNS
    NOERROR/NXDOMAIN vs SERVFAIL/timeout handling in `dns_lookup`,
    partial-failure caching in `domain_permutations`, failed `ip_geo`
    responses, incomplete `username_search` probes, and `robots_txt`
    429/5xx responses all return errors without poisoning TTL cache.
  - New `netguard.py` shared hardened HTTP layer used by all direct provider
    clients: URL validation, validation of every resolved IPv4/IPv6 answer,
    connection pinning against DNS rebinding, preserved TLS SNI/certificate
    verification and `Host`, manual bounded redirect revalidation,
    cross-origin credential stripping, proxy-env bypass resistance, and
    streaming/Content-Length byte caps. `web_search`'s third-party `ddgs`
    transport is documented as the sole bounded exception.
  - Unified MCP dispatch: official SDK and raw JSON-RPC fallback share schema
    validation, argument redaction, error conversion and prompt behavior;
    raw JSON-RPC errors are redacted. Tool/prompt dispatches append sanitized
    best-effort rows to the Phase 1A append-only `audit_log` (transport, safe
    argument key names, outcome/reason only; never values or secrets).
  - Structured JSON safety: `correlation.export_graph(format="json")` and
    `utils.fmt_json()` no longer truncate mid-document; oversized output uses
    valid bounded JSON envelopes with truncation/count metadata, preserving
    Unicode and escaping.
  - Fixed DMARC `aspf` tag typo (`aspim`); removed misleading SecurityTrails
    status reporting and docs while preserving legacy secret parsing/redaction.
    Updated README/SECURITY/.env.example for implemented limits, pinned HTTP
    transport, audit logging and the `ddgs` transport limitation.
- **Phase 1C CI hardening:** pinned every GitHub Action in `ci.yml` and
  `security-scan.yml` to a verified immutable full commit SHA (with version
  comments), removed `continue-on-error` from the static security check so
  failures gate the workflow, added strict `pip-audit` and SDK + raw JSON-RPC
  client verification (`verify_clients.py --require-sdk` / `--raw`, including
  rejected-argument redaction checks) to CI, and aligned README/SECURITY/
  CHANGELOG with the 149-test offline suite and current verification flow.
- **Phase 2.0 audit hygiene:** removed the duplicate transient-DNS note in
  `domain_permutations`; `username_search` now discloses how many sites
  failed transiently and marks coverage incomplete when hits and failures
  coexist; `netguard` DNS resolution failures raise `DNSResolutionError`
  (both `httpcore.ConnectError` and `URLRejectedError`) and `HardenedClient`
  maps validation causes to `URLRejectedError`; `web_osint._url` now
  delegates URL/host policy to `netguard.validate_url` (removing duplicated
  policy); and `security_check.py --strict` supports an explicit exact-match
  baseline (`scripts/security_check_baseline.json`, currently the two
  reviewed list-argv subprocess sites), rejecting new warnings and stale
  entries. `security-scan.yml` now runs the static fallback with `--strict`.
  Offline suite is 154 tests.

### Fixed

- **CI on Python 3.11.5+:** current `dnspython` and `soupsieve` security-fix
  releases require Python >=3.11.5, so Python 3.10/early-3.11 support was
  dropped (`requires-python = ">=3.11.5"`, CI matrix 3.11/3.12) and strict
  `pip-audit` passes on every tested interpreter. `security_check.py`'s
  stdlib static fallback now resolves declared `build_tools()` tool schemas
  from AST instead of scanning internal helpers, so a bare-runner Python
  without HTTP dependencies no longer false-flags
  `build_tools(secrets_obj=...)` while still checking real tool parameters.
- **MCP client compatibility:** unbounded `mcp>=1.2.0` installed the 2.x SDK,
  whose server speaks only the 2026-07-28 protocol revision that
  legacy-handshake clients (older OpenCode, Claude Code/Desktop, Codex,
  local hosts) reject (`mcp reconnect failed`). Pinning `<2.0.0` restores
  the widely compatible 2024/2025 revisions; `server.py` still supports
  both SDKs when present.
- `FastMCP(version=…)` raised `TypeError` on the v1 SDK and killed the
  server instead of falling back. The constructor is now compatibility-
  shimmed and any SDK transport failure falls back to the built-in
  JSON-RPC loop rather than exiting.

## [0.1.0] - 2026-12-15

Initial public release of Starling under GPL-3.0-only.

### Added

- 29 keyless atomic OSINT tools across domain (`crt_subdomains`,
  `dns_lookup`, `whois_lookup`, `email_security`, `domain_permutations`),
  IP (`ip_geo`, `ip_ports`, `ip_bgp`, `ip_reverse_dns`, `ip_rdap`),
  identity (`email_validate`, `email_gravatar`, `username_search`,
  `username_variants`, `github_osint`), and web (`http_fingerprint`,
  `page_metadata`, `robots_txt`, `web_search`, `wayback_urls`) modules —
  plus conditionally registered `virustotal_lookup` and `hibp_lookup`.
- SQLite entity graph with per-case workspaces: `add_entity`,
  `link_entities`, `list_entities`, `get_investigation_graph`,
  `generate_report`, `suggest_pivots`, `export_graph` (Mermaid/JSON),
  `cache_stats`, and boolean-only `starling_status`.
- Zero-leak optional API-key architecture: env / `*_KEY_FILE` / `.env`
  loading server-side, `redact_secrets()` scrubbing in output, errors and
  the SQLite cache, header-preferred upstream auth, and progressive
  upgrades (Shodan full API, GitHub Bearer) with conditional registration
  for strictly-keyed tools.
- SSRF-hardened fetching (scheme/host/resolution validation, manual
  redirect re-validation, streamed body caps), per-host rate limiting,
  TTL response caching with careful negative-evidence handling.
- MCP transports: official SDK (v1 `FastMCP` and v2 `MCPServer`) with a
  dependency-free JSON-RPC 2.0 stdio fallback; three built-in prompts
  (`domain_triage`, `ip_enrichment`, `robin_handoff`); `--modules` /
  `STARLING_MODULES` filtering for small local models.
- Linux/macOS/Windows installers, offline `unittest` suite (98 tests),
  and full README documentation.

## Release checklist for the v0.1.0 tag

> The tag is cut from a committed tree. Current `HEAD` predates the
> `[Unreleased]` polish above, so **do not tag until this section's changes
> are committed** — and never force-push or move a published tag.

1. Commit the `[Unreleased]` changes; confirm `SERVER_VERSION` in
   `server.py` and `[project].version` in `pyproject.toml` both read
   `0.1.0`; move the `[Unreleased]` notes under a dated `## [0.1.0]`
   heading (merging with the entry above).
2. Run the final verification locally:
   `python -m unittest discover -s tests -v`,
   `python scripts/security_check.py`,
   `python scripts/verify_clients.py` (and `--raw`).
3. Create the annotated tag at the release commit:
   `git tag -a v0.1.0 -m "Starling v0.1.0"` then `git push origin v0.1.0`.
4. Publish the GitHub Release from the tag with the `CHANGELOG.md` notes;
   confirm the CI badge and `security-scan` artifact appear on the repo.
