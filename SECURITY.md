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
  never commit `data/` or `reports/`.
- **Outbound calls** go only to the documented public sources (crt.sh,
  RIPEstat, Shodan InternetDB/API, RDAP, Gravatar, GitHub, HIBP, VirusTotal,
  Wayback CDX, DuckDuckGo, and the curated username-probe sites), spaced by
  a per-host rate limiter. The server is read-only against targets: no
  authentication, brute force, or exploitation.

## Scope

**In scope:** `server.py`, `utils.py`, `cache.py`, `correlation.py`,
`modules/`, `scripts/`, installers, Dockerfile, CI workflows.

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
