# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ security fixes on a best-effort basis |

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** — do not open a public
issue with exploit details, secrets, or personal data.

1. Go to the repository's **Security** tab on GitHub and choose
   **Report a vulnerability** (private vulnerability reporting), or
2. contact the maintainer (`drexBaxesse` on GitHub) through the profile
   linked from the repository if private reporting is unavailable.

Include: affected component/version, a minimal reproduction, impact, and any
logs with **keys, the `.env` file, databases, and reports redacted**. You can
expect an acknowledgement on a best-effort basis; fixes land as commits on
`main` with a `CHANGELOG.md` note.

## Threat model

Starling is a **local, stdio MCP server** run by the operator inside their
own MCP client (OpenCode, Claude Code/Desktop, Codex CLI, or a local model
host). It is not a network service and exposes no listening port.

**Assets**

- Optional upstream API keys (Shodan, VirusTotal, GitHub, HIBP,
  SecurityTrails) configured server-side;
- investigation data in SQLite (`data/starling_cache.db`,
  `data/starling_entities.db`) and generated dossiers (`reports/`);
- the operator's machine/network position the server runs with.

**Adversaries considered**

- Malicious or compromised web content the operator (or their model) asks a
  tool to fetch (prompt injection, hostile HTML/JSON);
- SSRF targets: URLs/hostnames supplied to `http_fingerprint`,
  `page_metadata`, `robots_txt`, `wayback_urls`, username probes;
- A curious or compromised model/client that must never be able to extract
  configured API keys through tool arguments, schemas, output, errors, or
  the cache;
- Supply-chain accidents: a filled `.env`, `*.key`, or database committed to
  git or baked into a container image.

**Trust boundaries & mitigations**

- **Fetched content is untrusted data.** HTML is stripped, control
  characters removed, output hard-capped (`STARLING_MAX_CHARS`), and
  instructions inside pages are never followed by Starling itself.
- **SSRF.** Non-HTTP(S) schemes, embedded credentials, `localhost`,
  `*.local`/`*.internal`, private/loopback/link-local/CGNAT/reserved IP
  literals (including legacy encodings like `2130706433`, `0x7f000001`,
  `0177.0.0.1`) and hostnames resolving to non-public addresses are refused.
  Redirects are followed manually, re-validating every hop, with streamed
  body caps.
  > **Known caveat — DNS-rebinding TOCTOU:** the guard resolves a hostname
  > before connecting; a rebinding attacker can answer differently on the
  > second lookup. Run Starling on a segmented host / container and never
  > expose it to untrusted callers.
- **Zero-leak secrets.** Keys load server-side from
  `STARLING_<SERVICE>_KEY`, `STARLING_<SERVICE>_KEY_FILE`, or the project
  `.env` (in that precedence). They are never MCP tool parameters, are sent
  in headers where the upstream allows it, and are scrubbed by
  `utils.redact_secrets()` from `finalize()` output, `[error]` strings, and
  deep-redacted before any SQLite cache write. `starling_status()` reports
  booleans only. Reports are redacted before writing to disk.
- **Subprocess.** `username_search` may invoke a locally installed
  `sherlock`/`maigret` binary resolved via `shutil.which`, always as an argv
  list (never `shell=True`) with a timeout. No other tool executes code.
- **Data at rest.** Cache/graph/reports can contain sensitive personal
  data. They are git-ignored by default; review dossiers before sharing and
  never commit `data/` or `reports/`. Starling creates the database, backup
  and report directories with restrictive permissions (`0700`) and files
  with `0600` where the OS supports POSIX modes.
- **Phase 1A evidence model and sanitization.** The entity DB is migrated to
  schema version 2 via transactional, checksum-recorded migrations.
  Observations, evidence, assessments, assessment sources, source-policy
  rows and audit-log entries are append-only (database triggers reject
  UPDATE/DELETE); corrections supersede earlier records. Tool transport is
  not wired to automatic evidence promotion: automatic capture stores raw
  observations, and only an explicit service call creates an unverified
  assertion or references a successful tool observation. Transient errors
  cannot support observation evidence. `corroborated`/`verified` assessments
  require at least two eligible independence groups from the versioned
  source-policy table (`source_policy`); distinct provider names from the
  same group (for example `crt.sh` and `certspotter`) count once. Secrets
  (authorization headers, cookies, tokens, passwords, credentials) are
  stripped recursively before storage; sanitization failures abort instead
  of storing raw data. `output_sha256` hashes sanitized stored content.
  Persisted secrets can still exist in legacy backups made before redaction
  or in OS-level snapshots — encrypt disks and restrict local access.

### Migrations, backups, rollback and recovery

- **Before migration:** a standalone SQLite backup is created with the
  online backup API, checked with `PRAGMA integrity_check`, hashed
  (SHA-256), and registered in `<backup_dir>/backup_inventory.json` with
  timestamp, source/target schema version, size, sensitivity label
  (`pre_redaction_sensitive`), recoverability, and retention status.
  `STARLING_BACKUP_DIR` overrides the default `<db_dir>/backups/`; directory
  mode is `0700`, files `0600`. Backup inventory updates are serialized with
  a process/thread lock and atomic replace.
- **Migration transaction:** schema changes and legacy redaction run inside
  `BEGIN IMMEDIATE`; `PRAGMA user_version` is authoritative and
  `schema_migrations` records version/name/time/checksum. On any error the
  transaction rolls back, the live DB stays at its prior version, and the
  backup is marked `migration_failed` and retained. WAL frames are captured
  by the backup API and checkpointed. Checksums are verified on startup;
  tampered or newer-than-supported schemas are refused.
- **Automatic retention:** old surplus backups may be purged best-effort
  after successful migration (default 7 days / keep 5 newest). Starling
  never automatically deletes a failed-migration backup or the only
  recoverable backup. Purge is best-effort overwrite+unlink; SSD wear
  levelling, CoW filesystems and snapshots can retain blocks, so use
  full-disk encryption for strong guarantees. The inventory keeps a record
  of purged entries.
- **Recovery / rollback (manual):** stop the Starling server. Read
  `backup_inventory.json`, choose the newest entry with
  `status` `verified` or `migration_succeeded` (or a
  `migration_failed` backup if rolling back a failed attempt), and verify it
  with `PRAGMA integrity_check` and the recorded SHA-256. With the server
  stopped, move the current DB (and any `-wal`/`-shm` files) aside, copy the
  verified backup to the original DB path with mode `0600`, then restart.
  The backup retains the pre-migration schema/version; the service will
  re-run migrations on next access and create a fresh backup. Never restore
  a pre-redaction backup onto shared or unencrypted storage: it may contain
  credentials that the migrated live DB has redacted.
- **Outbound calls** go only to the documented public sources (crt.sh,
  RIPEstat, Shodan InternetDB/API, RDAP, Gravatar, GitHub, HIBP, VirusTotal,
  Wayback CDX, DuckDuckGo, and the curated username-probe sites), spaced by
  a per-host rate limiter. The server is read-only against targets: no
  authentication, brute force, or exploitation.

## Scope

**In scope:** `server.py`, `utils.py`, `cache.py`, `correlation.py`,
`evidence.py`, `modules/`, `scripts/`, installers, Dockerfile, CI workflows.

**Out of scope:** the MCP client/host you connect to, upstream APIs'
security, the optional `sherlock`/`maigret` binaries, data you generated,
and `.onion`/Tor tooling (Starling never contacts onion services).

## Self-audit (run anytime, no keys needed)

```bash
# Full offline test suite
python -m unittest discover -s tests -v

# Static security audit (stdlib only) + report files
python scripts/security_check.py --out-dir security-artifacts

# Live stdio smoke check: initialize + tools/list + starling_status,
# booleans only, dummy-secret leak probe (SDK and raw fallback modes)
python scripts/verify_clients.py
python scripts/verify_clients.py --raw

# Lint / types / coverage (with dev tools installed)
ruff check .
mypy
coverage run -m unittest discover -s tests && coverage report

# Git hygiene: .env / *.key must be ignored and untracked
git check-ignore -v .env secrets/prod.key
git ls-files | grep -E '(^|/)\.env($|\.)|(^|/)[^/]+\.key$' | grep -v '\.env\.example$' || echo "no secrets tracked"
```

In CI, `security-scan.yml` additionally runs the AgentAvow MCP security
scan (`fail_on: do_not_connect`) and uploads the static report as a
workflow artifact tied to the commit; `ci.yml` runs tests, `ruff`, `mypy`,
and coverage on Python 3.10–3.12.
