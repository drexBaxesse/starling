# ⭐ Starling

[![CI](https://github.com/drexBaxesse/starling/actions/workflows/ci.yml/badge.svg)](https://github.com/drexBaxesse/starling/actions/workflows/ci.yml)
[![Security Scan](https://github.com/drexBaxesse/starling/actions/workflows/security-scan.yml/badge.svg)](https://github.com/drexBaxesse/starling/actions/workflows/security-scan.yml)
![Python 3.10–3.12](https://img.shields.io/badge/Python%203.10--3.12-blue)
![License: GPL-3.0-only](https://img.shields.io/badge/License-GPLv3-green)
![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-8A2BE2)
![Keyless + Optional API Keys](https://img.shields.io/badge/Keyless%20%2B%20Optional%20API%20Keys-orange)

**License:** [GPL-3.0-only](LICENSE) · **Security:** see [SECURITY.md](SECURITY.md) · **Codex CLI:** see [docs/CODEX.md](docs/CODEX.md)

**Atomic clearnet OSINT for AI agents.** Starling is a dependency-light
[Model Context Protocol](https://modelcontextprotocol.io) server that answers
*one question about one indicator at a time* — a domain's certificates, an IP's
BGP prefix, an email's SPF/DMARC posture — and lets the model chain those small
answers into a correlated investigation graph and a single Markdown dossier.
Like the birds it is named after, thousands of small independent movements form
one coherent shape: there is no monolithic scan engine, no autonomous
crawling, and **no API key required** — optional keys only upgrade individual
tools, server-side, without ever leaking to the model.

> Dark-web collection is deliberately **out of scope**: Starling never touches
> Tor or `.onion` addresses. Indicators returned by an external dark-web
> server (such as Robin) merge into the same graph through `add_entity` /
> `link_entities` with their provenance intact.

---

## End-to-End Example

A realistic three-turn triage (illustrative, sample output abbreviated and
redacted — hosts are the documentation domain `example.com`):

```text
👤  Triage example.com passively. Store findings as you go.

🤖  → domain_triage prompt renders; calls crt_subdomains("example.com")
    ← crt.sh subdomains for example.com: 3 unique
      - www.example.com
      - mail.example.com
      - api.example.com
    → dns_lookup("example.com", "MX")  +  email_security("example.com")
    ← MX example.com: 10 mail.example.com
    ← email security for example.com
      - SPF: present (v=spf1 include:_spf.example.net -all)
      - DMARC: present (p=reject, rua=mailto:dmarc@example.com)

🤖  → add_entity("domain", "example.com", source="crt.sh", confidence="high")
    → add_entity("domain", "mail.example.com", source="crt.sh")
    → link_entities("domain:example.com", "domain:mail.example.com", "has-subdomain")
    → dns_lookup("mail.example.com", "A")          ← A […]: 203.0.113.10 (sample)
    → ip_bgp("203.0.113.10")
    ← BGP 203.0.113.10 — announced prefix: 203.0.113.0/24 · origin ASN: AS64500

🤖  → suggest_pivots()
    ← 1. [domain] api.example.com -> dns_lookup(...), crt_subdomains(...)
    → whois_lookup("example.com")                  ← registrar/dates/ns (sample)
    → generate_report("example.com triage")
    ← Report written: …/reports/starling_20261217_120000_123.md
```

The pattern to notice: one indicator per call, findings stored
(`add_entity`) and connected (`link_entities`) as they arrive, and the
final dossier written per-case with provenance. Small fingerprints like
prefix/ASN above are samples — real output comes from the live sources.

---

## Key Features

- **Atomic, composable tools.** 29 keyless tools (+2 conditional), each one
  indicator, one source, one answer. The model chooses the next call; Starling
  never fires a hidden scan.
- **Zero-leak secret architecture.** 100% functional with zero API keys.
  Optional keys load server-side from the environment, `*_KEY_FILE` file
  secrets, or a git-ignored `.env` — and are scrubbed from every tool output,
  error string, and cache row before they can reach the LLM or disk.
- **Progressive upgrades, conditional registration.** `ip_ports` enriches
  InternetDB with the full Shodan API when a key exists; `github_osint` adds a
  Bearer header. Strictly-keyed tools (VirusTotal, HIBP) are not even
  registered until configured, so they cost no context tokens.
- **Context-window discipline.** Every response is sanitized, secret-redacted,
  and hard-capped (3,500 chars by default) before it reaches the model.
- **Isolated investigation workspaces.** A `case` parameter scopes the entity
  graph, pivots, exports and reports per investigation — with a
  backward-compatible SQLite migration.
- **Local-model ergonomics.** `--modules domain,ip,correlation` (or
  `STARLING_MODULES`) registers only the tool subset a small model needs, and
  three built-in MCP prompts (`domain_triage`, `ip_enrichment`,
  `robin_handoff`) teach the chaining workflow.
- **Honest negative evidence.** NXDOMAIN/404-style definitive answers are
  cached; timeouts, SERVFAIL, incomplete probes and upstream 404/5xx overloads
  are returned as `[error]` and never cached as *"nothing exists"*.
- **Hardened outbound HTTP.** Direct provider requests go through
  `netguard.py`: URLs and every resolved IPv4/IPv6 answer are validated
  (private, loopback, link-local, CGNAT, reserved, multicast, IPv4-mapped and
  NAT64 refused); sockets are pinned to validated addresses; TLS keeps the
  original SNI/certificate verification and `Host` header; redirects are
  manually revalidated with cross-origin credential stripping; environment
  proxies are ignored; and response bodies are byte-capped. The third-party
  `ddgs` search client is the one bounded exception (see Web).
- **Unified MCP dispatch + audit log.** The official SDK and raw JSON-RPC
  fallback share the same validation, redaction and error path. Every
  tool/prompt call appends a sanitized row to the Phase 1A append-only
  `audit_log` table (transport, safe argument key names and outcome only —
  never argument values or secret material).
- **Structured JSON safety.** `export_graph(format="json")` and
  `utils.fmt_json()` never truncate a JSON document mid-string; oversized
  output becomes a valid bounded envelope with explicit truncation/count
  metadata, preserving Unicode and escaping correctly.
- **Phase 2A automatic sanitized observation capture (storage only).**
  Versioned SQLite migrations (`PRAGMA user_version`, recorded checksums),
  inventoried pre-migration backups under `data/backups/`, append-only
  observations / evidence / assessments / audit rows enforced by database
  triggers, case-scoped evidence links, fail-closed persistence
  sanitization, and an explicit versioned source-independence policy
  (schema v3, source-policy v2). Unified dispatch records one automatic
  observation per tool invocation in the `default` case only, using
  registry-controlled source/provider attribution and the six outcomes
  `success`, `empty`, `not_found`, `transient_error`, `incomplete`, and
  `error` (`asserted` remains manual/external). `success`/`empty`/`not_found`
  are promotable; automatic capture never creates evidence, links,
  assessments, entities, or verification, and `empty`/`not_found` never
  imply global absence. `ip_ports` stores separate observations for Shodan
  InternetDB and the optional full Shodan API. Persisted URLs are minimized
  to an origin or fixed/provider path with credentials, queries, fragments
  and identifier-like paths stripped. Advisory `expires_at` is 90 days for
  promotable outcomes and 30 days for non-promotable outcomes (no automatic
  deletion or expiry enforcement). Capture failures are best-effort and
  never alter visible tool output, `isError`, or `structuredContent`.
  Corroboration requires at least two eligible independent source groups
  under policy version 2.
- **Graceful degradation.** A missing library, rate limit or malformed
  upstream payload becomes a short `[error]` string — never a traceback.

## Architecture

```
                        MCP client (stdio: tools + prompts)
        ┌───────────────────────────────────────────────────────┐
        │   OpenCode  ·  Claude Code  ·  Claude Desktop          │
        └──────────────────────────┬────────────────────────────┘
                                   │
        ┌──────────────────────────▼────────────────────────────┐
        │  Starling  (server.py)                                 │
        │  ┌──────────┬──────────┬───────────┬────────────────┐  │
        │  │  domain  │    ip    │ identity  │      web       │  │
        │  └──────────┴──────────┴───────────┴────────────────┘  │
        │  utils: sanitize · STARLING_MAX_CHARS cap · secrets    │
        │         (env / *_KEY_FILE / .env, server-side only)    │
        │         redact_secrets() · per-host rate limiter       │
        └───┬──────────────────┬───────────────────┬─────────────┘
            │                  │                   │
   ┌────────▼───────┐  ┌───────▼────────────────┐  │ public sources
   │ starling_      │  │ starling_entities.db   │  │ crt.sh · RIPEstat
   │ cache.db       │  │ correlation graph      │  │ Shodan · GitHub
   │ (SQLite TTL)   │  │ (per-case workspaces)  │  │ Wayback · DKIM/SPF…
   └────────────────┘  └───────┬────────────────┘  │
                               │ add_entity / link_entities
                    ┌──────────▼──────────┐     (source="robin")
                    │ reports/            │ ◄── Robin (optional MCP,
                    │ starling_*.md       │     dark web; Starling
                    │ + export_graph      │     itself never uses Tor)
                    └─────────────────────┘
```

| File | Role |
|---|---|
| `server.py` | MCP registration (SDK v1/v2 + dependency-free JSON-RPC fallback), `--list`, `--modules`, prompts, `starling_status` |
| `utils.py` | Output sanitizers + hard cap, `Secrets` loader, `redact_secrets()`, per-host rate limiter, valid-JSON formatting, path resolution |
| `netguard.py` | Hardened outbound HTTP: URL/DNS validation, pinned sockets, TLS/Host preservation, redirect revalidation, byte caps |
| `cache.py` | SQLite TTL response cache (values deep-redacted before write) |
| `capture.py` | Phase 2A capture registry/attribution, outcome metadata and fallback classifiers, URL minimization, safe diagnostics |
| `correlation.py` | Entity graph (per-case), atomic observation/evidence service, pivot suggestions, Mermaid/JSON export, Markdown reports |
| `modules/domain_recon.py` | crt.sh, DNS, WHOIS, SPF/DMARC/DKIM, typo permutations |
| `modules/ip_intel.py` | Geolocation, Shodan InternetDB (+optional full API), PTR, RDAP, RIPEstat BGP, VirusTotal |
| `modules/identity_recon.py` | Email validation/Gravatar, username search, GitHub OSINT, HIBP |
| `modules/web_osint.py` | HTTP fingerprint, metadata, robots.txt, search (`ddgs` third-party transport), Wayback CDX |

`data/` (SQLite DBs) and `reports/` are created at runtime and git-ignored.
All dependencies are optional at import time; a missing one disables only its
tools (`mcp` → JSON-RPC loop, `httpx`, `dnspython`, `python-whois`,
`beautifulsoup4`, `ddgs`, system `sherlock`/`maigret`).

## Quick Start

### Linux and macOS

```bash
git clone https://github.com/drexBaxesse/starling.git starling
cd starling
./install.sh
```

`install.sh` creates `.venv`, installs `requirements.txt`, initializes `.env`
from `.env.example` (`chmod 600`, git-ignored), runs a smoke check, and prints
ready-to-paste client snippets with resolved absolute paths.

```bash
PYTHON=/usr/bin/python3.12 ./install.sh   # specific interpreter
```

### Windows

```powershell
git clone https://github.com/drexBaxesse/starling.git starling
cd starling
.\install.ps1
# or, if script execution is restricted:
powershell -ExecutionPolicy Bypass -File .\install.ps1
.\install.ps1 -Python C:\Python312\python.exe
```

### Manual setup / verify

```bash
python3 -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python server.py --list         # tool catalog (29 keyless tools)
python server.py --list --modules domain,ip,correlation   # minimal subset
python -m unittest discover -s tests -v                   # offline suite
```

## Client Configuration

The server speaks MCP over stdio. Point your client at the venv interpreter
and `server.py`; the installers print exact values for your machine.

### OpenCode

Merge into the top-level `mcp` object of `~/.config/opencode/opencode.jsonc`:

```jsonc
{
  "mcp": {
    "starling": {
      "type": "local",
      "command": [
        "<PROJECT_DIR>/.venv/bin/python",
        "<PROJECT_DIR>/server.py"
      ],
      "enabled": true,
      "environment": {
        "STARLING_CACHE_DB": "<PROJECT_DIR>/data/starling_cache.db",
        "STARLING_ENTITIES_DB": "<PROJECT_DIR>/data/starling_entities.db",
        "STARLING_REPORT_DIR": "<PROJECT_DIR>/reports"
        // Optional secret injection (prefer the project .env instead):
        // "STARLING_SHODAN_KEY": "{env:STARLING_SHODAN_KEY}",
        // "STARLING_GITHUB_KEY_FILE": "{file:<PROJECT_DIR>/secrets/github.key}"
      },
      "timeout": 170000
    }
  }
}
```

On Windows use `<PROJECT_DIR>\.venv\Scripts\python.exe` and escaped
backslashes in JSON. Add `"STARLING_MODULES": "domain,ip,correlation"` to
`environment` to keep the schema small for local models.

### Claude Code

The installer prints a ready-to-run command equivalent to:

```bash
claude mcp add starling --scope user \
  -e STARLING_CACHE_DB="<PROJECT_DIR>/data/starling_cache.db" \
  -e STARLING_ENTITIES_DB="<PROJECT_DIR>/data/starling_entities.db" \
  -e STARLING_REPORT_DIR="<PROJECT_DIR>/reports" \
  -- "<PROJECT_DIR>/.venv/bin/python" "<PROJECT_DIR>/server.py"
```

Verify with `claude mcp list`. Optional keys do **not** belong in tool calls —
put them in the project `.env` (next section) and the server picks them up.

### Claude Desktop

Merge into `mcpServers` of the platform config file (Linux:
`~/.config/Claude/claude_desktop_config.json`; macOS:
`~/Library/Application Support/Claude/claude_desktop_config.json`; Windows:
`%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "starling": {
      "command": "<PROJECT_DIR>/.venv/bin/python",
      "args": ["<PROJECT_DIR>/server.py"],
      "env": {
        "STARLING_CACHE_DB": "<PROJECT_DIR>/data/starling_cache.db",
        "STARLING_ENTITIES_DB": "<PROJECT_DIR>/data/starling_entities.db",
        "STARLING_REPORT_DIR": "<PROJECT_DIR>/reports"
      }
    }
  }
}
```

Restart the client after editing its configuration.

### OpenAI Codex CLI

Register Starling in `~/.codex/config.toml` (local stdio transport, absolute
paths; full walkthrough including the CLI-flag variant and troubleshooting
in [docs/CODEX.md](docs/CODEX.md)):

```toml
[mcp_servers.starling]
command = "<PROJECT_DIR>/.venv/bin/python"
args = ["<PROJECT_DIR>/server.py"]
env = { STARLING_MODULES = "domain,ip,correlation" }
startup_timeout_sec = 30
tool_timeout_sec = 170
```

Windows interpreter: `"<PROJECT_DIR>\\.venv\\Scripts\\python.exe"`. Keep
keys out of `config.toml` entirely — they belong in the project `.env`
(server-side loading, next section), never in client configs, prompts, or
tool arguments.

### Generic local MCP hosts (Ollama / LM Studio / llama.cpp / vLLM / OpenWebUI)

Any host that launches local stdio MCP servers can use the same shape
(exact field names vary by host — this is the common `mcpServers` form):

```json
{
  "mcpServers": {
    "starling": {
      "command": "<PROJECT_DIR>/.venv/bin/python",
      "args": ["<PROJECT_DIR>/server.py"],
      "env": {
        "STARLING_MODULES": "domain,ip",
        "STARLING_MAX_CHARS": "2000"
      }
    }
  }
}
```

Stdio transport only (no URL/port), absolute interpreter path, small module
subset + trimmed output cap for small context windows — see
[Local Model Ergonomics](#local-model-ergonomics). Optional keys again stay
in `<PROJECT_DIR>/.env`, not in the host config.

## Optional API Keys & Secret Hygiene

Starling is **100% functional with zero API keys**. Keys exist only to upgrade
a tool, and they are handled under a strict zero-leak policy:

**Loading (server-side only, in precedence order)**

1. `STARLING_<SERVICE>_KEY` environment variable (e.g. `STARLING_SHODAN_KEY`,
   `STARLING_VT_KEY`, `STARLING_GITHUB_KEY`, `STARLING_HIBP_KEY`);
2. `STARLING_<SERVICE>_KEY_FILE` — Docker/systemd-style file secret whose
   first line is the key;
3. the project `.env` fallback (`<PROJECT_DIR>/.env`), consulted only for
   names not already set in the environment.

**Client injection.** Clients that support secret substitution can pass
`"{env:STARLING_SHODAN_KEY}"` or `"{file:/abs/path/to/github.key}"` in their
config instead of literal values (the installers print both forms). The
simplest path remains the project `.env`: `install.sh` creates it from
`.env.example` with `chmod 600`; `install.ps1` ACL-restricts it. Both `.env`
and `*.key` are git-ignored.

**Guardrails**

- Keys are **never** accepted as `@mcp.tool()` parameters — no tool schema
  contains a key/token/secret argument.
- `utils.finalize()` runs `redact_secrets()`: every configured secret value
  (and its URL-encoded form) plus `api_key=` / `apikey=` / `token=` /
  `Bearer …` patterns become `[REDACTED]` before output **or** caching, so
  `starling_cache.db` never stores a secret either.
- Upstream calls prefer headers (`Authorization: Bearer …`, `x-apikey`,
  `hibp-api-key`) over query parameters. The sole exception is Shodan's full
  API, which only accepts `?key=` — error strings there name the host only
  and are scrubbed, so a key can never surface in an `[error]`.
- `starling_status()` reports *configured / not configured* per integration
  using booleans only — never values, prefixes, or lengths.

| Integration | Variable | Effect when configured |
|---|---|---|
| Shodan | `STARLING_SHODAN_KEY` | `ip_ports` enriches InternetDB with the full host record |
| VirusTotal | `STARLING_VT_KEY` | registers `virustotal_lookup` (unregistered otherwise) |
| GitHub | `STARLING_GITHUB_KEY` | `github_osint` sends `Authorization: Bearer …` (higher limits) |
| HIBP | `STARLING_HIBP_KEY` | registers `hibp_lookup` (unregistered otherwise) |

Blank/absent everywhere = the free keyless path, untouched. Legacy
`STARLING_SECURITYTRAILS_KEY` / `*_KEY_FILE` values remain recognized for
backward-compatible parsing and redaction, but SecurityTrails is not an
active integration and is not advertised by `starling_status` or any tool.

Sample
`starling_status` output (booleans only — values, prefixes and lengths are
never shown):

```text
starling 0.1.0 status
- tools registered: 29
- keyless core/recon tools: always available (no API key required)
- shodan (optional full-API enrichment): configured
- virustotal (VT): not configured
- github (higher rate limits): not configured
- haveibeenpwned (HIBP): not configured
- secret values are server-side only and are never returned here
```

## Complete Tool & Prompt Catalog

Live catalog: `python server.py --list` (**29 keyless tools**, +2 when their
keys are configured). Every tool is atomic (single indicator), output-capped,
SSRF-validated where it fetches URLs, TTL-cached, and rate-spaced per host.

### Domain — `modules/domain_recon.py`

| Tool | Purpose | Keyless? | Cache |
|---|---|---|---|
| `crt_subdomains(domain, include_apex=True)` | Certificate-transparency names from crt.sh | ✅ | 6 h |
| `dns_lookup(domain, record_type="A")` | A/AAAA/MX/NS/TXT/CNAME/SOA/PTR/CAA | ✅ | 30 min |
| `whois_lookup(domain)` | Registrar, dates, name servers, published contacts | ✅ | 24 h |
| `email_security(domain)` | SPF (+include chain), DMARC `p/sp/rua/ruf`, DKIM selectors | ✅ | 1 h |
| `domain_permutations(domain, max_checks=25)` | Local typo/homoglyph variants; reports which resolve (A/AAAA/MX) | ✅ | 1 h |

### IP — `modules/ip_intel.py`

| Tool | Purpose | Keyless? | Cache |
|---|---|---|---|
| `ip_geo(ip)` | ASN, org, city/country, proxy/hosting flags | ✅ | 24 h |
| `ip_ports(ip)` | InternetDB ports/CPEs/CVEs; **full Shodan record when `STARLING_SHODAN_KEY` set** | ✅ (+optional) | 24 h |
| `ip_bgp(ip)` | Announced CIDR prefix, origin ASN, holder (RIPEstat) | ✅ | 24 h |
| `ip_reverse_dns(ip)` | PTR record | ✅ | 1 h |
| `ip_rdap(ip)` | Network range, country, abuse contacts | ✅ | 24 h |
| `virustotal_lookup(indicator)` | VirusTotal v3 report for IP/domain/hash | 🔑 registered only with `STARLING_VT_KEY` | 24 h |

Private, loopback, link-local, CGNAT and reserved addresses are rejected.

### Identity — `modules/identity_recon.py`

| Tool | Purpose | Keyless? | Cache |
|---|---|---|---|
| `email_validate(email)` | Syntax, MX/A deliverability, disposable-provider flag (DNS only) | ✅ | 6 h |
| `email_gravatar(email)` | Public Gravatar profile and linked accounts | ✅ | 24 h |
| `username_search(username)` | sherlock/maigret when installed, curated HTTP probe otherwise | ✅ | 12 h |
| `username_variants(username, extra_terms="")` | Local permutation generator | ✅ | — (local) |
| `github_osint(username)` | Profile, blog/company, orgs, top repos, commit author emails; **Bearer header when `STARLING_GITHUB_KEY` set** | ✅ (+optional) | 1 h |
| `hibp_lookup(email)` | Have I Been Pwned breach records | 🔑 registered only with `STARLING_HIBP_KEY` | 24 h |

### Web — `modules/web_osint.py`

| Tool | Purpose | Keyless? | Cache |
|---|---|---|---|
| `http_fingerprint(url)` | Status chain, server/CDN/security headers, CMS hints | ✅ | 6 h |
| `page_metadata(url)` | Title, description, canonical/OG tags, outbound links, emails | ✅ | 6 h |
| `robots_txt(url)` | Allow/disallow rules and sitemaps | ✅ | 6 h |
| `web_search(query, max_results=10)` | DuckDuckGo discovery via bounded `ddgs` (results capped at 25, 10 s timeout) | ✅ | 1 h |
| `wayback_urls(domain, limit=50)` | Deduped Internet Archive CDX URLs with timestamps/status | ✅ | 24 h |

All direct provider HTTP calls (`http_fingerprint`, `page_metadata`,
`robots_txt`, `wayback_urls`, crt.sh, RDAP/geo/BGP, GitHub, HIBP, VirusTotal,
username probes) use `netguard.py`. It rejects non-HTTP schemes, embedded URL
credentials, `localhost`, `*.local`, `*.internal`, private/reserved IP
literals (including legacy numeric forms), and any hostname whose resolved
IPv4 **or** IPv6 answers include a non-public address (private, loopback,
link-local, CGNAT, reserved, multicast, unspecified, IPv4-mapped IPv6 or
NAT64). DNS is resolved once and the socket is connected to a validated
address, preventing DNS-rebinding TOCTOU. TLS SNI/certificate verification and
the `Host` header still use the original hostname. Redirects are followed
manually (max 5) with full re-validation, credential headers are stripped
after a cross-origin hop, cookies are not replayed, and bodies are capped
while streaming (2,000,000 bytes by default; explicit `Content-Length` over
the cap is refused before reading).

> **`ddgs` transport exception:** `web_search` delegates to the third-party
> `ddgs` library (`primp`), whose own HTTP stack is not `netguard` and
> therefore cannot be DNS-pinned by Starling. The tool only accepts a search
> query (not an arbitrary URL), caps results at 25, uses a 10 s timeout with
> certificate verification, and is intended for discovery of public search
> results. Treat `ddgs` as a pinned/trusted dependency and review its updates.

### Correlation — `correlation.py` + core

| Tool | Purpose | Cache |
|---|---|---|
| `add_entity(entity_type, value, source, confidence, notes, case="default")` | Idempotent upsert in a case; merges sources, keeps stronger confidence | — |
| `link_entities(source, target, relation, notes="", case="default")` | Directed edge within a case; refs accept `id`, `type:value`, unique value | — |
| `list_entities(entity_type="", limit=100, case="default")` | Newest first, per case | — |
| `get_investigation_graph(limit=200, case="default")` | Markdown nodes/edges view per case | — |
| `suggest_pivots(case="default", limit=15)` | Prioritized unexplored indicators + recommended next calls | — |
| `export_graph(format="mermaid", case="default")` | Mermaid `graph TD` or valid bounded JSON (`truncated`, `node_count`/`edge_count` + omitted counts when capped) | — |
| `generate_report(title, limit=500, case="default")` | Writes `reports/starling_<UTC>.md` (redacted), returns preview | — |
| `cache_stats()` | Live/expired cache counters | — |
| `starling_status()` | Configured/not-configured per optional integration (booleans only) | — |

### Built-in prompts (`@mcp.prompt()`)

| Prompt | Workflow it teaches |
|---|---|
| `domain_triage(domain)` | crt.sh → DNS → email security → WHOIS → record/link → suggest/report |
| `ip_enrichment(ip)` | BGP → geo → ports → rDNS/RDAP → record/link → suggest/report |
| `robin_handoff(indicator)` | Merge a Robin (dark-web) indicator with `source="robin"`, corroborate on the clearnet, link both provenances |

## Configuration

All settings are optional; legacy `OSINT_*` names are still read. Relative
paths resolve against the project directory, not the process CWD.

| Variable | Default | Purpose |
|---|---|---|
| `STARLING_CACHE_DB` | `data/starling_cache.db` | response cache |
| `STARLING_ENTITIES_DB` | `data/starling_entities.db` | entity graph + evidence/observation DB (schema v3) |
| `STARLING_BACKUP_DIR` | `<db_dir>/backups/` | inventoried pre-migration backups |
| `STARLING_BACKUP_RETENTION_DAYS` | `7` | automatic backup retention window |
| `STARLING_BACKUP_MAX` | `5` | recent automatic backups retained |
| `STARLING_REPORT_DIR` | `reports/` | dossier output |
| `STARLING_MAX_CHARS` | `3500` | hard cap per text response; structured JSON switches to a valid truncated envelope |
| `STARLING_LIST_CAP` | `100` | default list truncation |
| `STARLING_MODULES` | *(all)* | comma-separated subset, e.g. `domain,ip,correlation` |
| `STARLING_MIN_INTERVAL` | `0.35` | per-host minimum seconds between public-API calls |
| `STARLING_ENV_FILE` | `<PROJECT_DIR>/.env` | alternate dotenv location |
| `STARLING_<SERVICE>_KEY[_FILE]` | — | optional API keys (see Secret Hygiene) |

Outbound hardened HTTP defaults (internal, not env-tuned): 20 s request
timeout, 2,000,000-byte response cap, 5 redirects; proxy environment
variables and `.netrc` are ignored. The third-party `ddgs` search client is
the sole bounded exception described under Web above.

## Local Model Ergonomics

Starling speaks standard MCP over stdio (`python server.py`), so it works
with Ollama / LM Studio / llama.cpp / vLLM front-ends and OpenWebUI-style
hosts that bridge to local models, as well as OpenCode/Claude/Codex. For
small context windows, shrink the schema instead of fighting truncation:

| Preset | `STARLING_MODULES` | Tools | Fits |
|---|---|---|---|
| Minimal | `domain,ip` | 10 | 7B-class models |
| Triage | `domain,ip,correlation` | 17 | 7–14B models |
| Full | *(unset)* | 29 (+2 keyed) | frontier / large-context models |

Tune output alongside it: `STARLING_MAX_CHARS=1500`–`2500` (default 3500)
keeps each tool result comfortably inside a small window. Prefer the
built-in prompts for guided chaining — `domain_triage` and
`ip_enrichment` give a small model the exact atomic call order, and
`suggest_pivots` keeps it from wandering.

No `mcp` SDK installed? The server automatically falls back to its
dependency-free JSON-RPC 2.0 stdio loop, which still serves
`initialize` / `tools/list` / `tools/call` / `prompts/list` — prove it
with `python scripts/verify_clients.py --raw` (SDK mode is the default);
`python server.py --list` always prints the catalog. Keys, again, are
loaded only from the server-side `.env` / `*_KEY_FILE` — never put them
in a local host's config, system prompt, or tool arguments.

## Interoperability Workflow

Starling is the clearnet half of a multi-server setup. Run it alongside
external MCP servers in the same client; each keeps its own scope, and the
graph is where they meet:

1. **Robin** (optional, dark-web) returns an indicator — e.g. a leak-site
   mention of an email or domain.
2. Store it verbatim:
   `add_entity("email", "…", source="robin", confidence="medium", case="…")`
   (the `robin_handoff` prompt automates exactly this).
3. Corroborate with one matching Starling atomic tool (`email_validate`,
   `dns_lookup`, `ip_bgp`, `github_osint`, …), storing each new indicator with
   `source=<tool>` in the **same case**.
4. `link_entities(...)` connects the halves; `suggest_pivots()` proposes the
   next unexplored indicator; `export_graph(format="mermaid")` visualizes it.
5. `generate_report(case=...)` renders one dossier with full provenance.

Cases keep investigations isolated: the same indicator can exist in the
default workspace and in `case="op-crepuscule"` without colliding, and every
graph tool/report/export accepts the same `case` argument.

## Security & Design Guarantees

- **Atomic tools only.** No tool performs a full scan; the model chooses the
  next call. Per-host rate limiting spaces chained public calls (crt.sh,
  DuckDuckGo, Wayback, GitHub, RIPEstat) to avoid burst throttling.
- **Context protection.** Text responses pass through `utils.finalize()`:
  markup and control characters stripped, whitespace normalized, secrets
  redacted, output capped with an explicit truncation marker. Structured
  JSON paths keep valid JSON and use a bounded envelope instead of mid-string
  truncation.
- **Zero-leak secrets.** Keys are server-side only (env / `*_KEY_FILE` /
  `.env`), never tool parameters, header-preferred in transit, sanitized out
  of exception strings and JSON-RPC error messages, and deep-redacted before
  any SQLite write. Legacy SecurityTrails key variables remain redacted even
  though the integration is no longer reported.
- **Errors are data, not crashes.** Upstream failures become `[error]`
  strings; timeouts, SERVFAIL, incomplete probes and 404/5xx/429 overloads
  from public sources are never cached as empty/negative results. Only
  definitive NXDOMAIN/NoAnswer/404 responses are cached.
- **SSRF hardening.** `netguard.py` validates scheme, credentials, host
  suffixes and every resolved IPv4/IPv6 address, pins connections to the
  validated DNS answers (no second lookup), preserves TLS SNI/certificate
  verification and `Host`, re-validates every redirect hop, strips
  credential headers cross-origin, ignores proxy env, and streams bodies
  under byte caps. `web_search` via the third-party `ddgs` stack is the one
  documented exception and accepts only a bounded search query.
- **Transport equivalence and audit.** Official SDK (v1/v2), raw JSON-RPC
  fallback and direct Python `run_tool`/`run_prompt` all pass through
  `dispatch_tool`/`dispatch_prompt`: identical schema validation, redacted
  errors, and best-effort sanitized audit rows (transport, safe schema key
  names, outcome, reason/error type — never argument values or secrets) in
  the append-only `audit_log` table. Audit write failure never breaks a call.
- **Provenance-safe JSON/RPC errors.** Raw JSON-RPC unknown-prompt/method
  errors and all tool errors are passed through `redact_secrets()` before
  reaching the client.
- **Heuristics are labelled.** Username probes and technology hints indicate
  page existence or textual matches, not ownership or certainty.
- **Local by default.** Results live in SQLite under the project directory.
  Nothing is uploaded; no key is required to run.
- **Evidence integrity.** Observations, evidence, assessments, assessment
  sources, source-policy rows and dispatch audit rows are append-only via
  SQLite triggers; corrections create new superseding records. Cross-case
  links and mixed-case evidence are rejected by composite constraints and
  triggers. Stored database/backup/report files use owner-only permissions
  (`0600`/`0700`). Secrets are stripped recursively before persistence and the
  sanitizer fails closed: a sanitization error aborts the write. Hashes cover
  sanitized stored content, never raw unsanitized responses. See
  `SECURITY.md` for the migration, backup inventory, rollback and recovery
  procedure.

### Testing

Fully offline — HTTP, DNS and subprocess boundaries are faked:

```bash
python -m unittest discover -s tests -v
```

Coverage includes secret loading (env / `*_FILE` / `.env` fallback),
redaction in outputs, error strings and cache rows, conditional tool
registration, module filtering, all recon tools above (including SSRF /
private-IP rejection and error semantics), rate-limiter spacing, graph case
isolation, legacy-schema migration, pivot/export generation, prompts, and
JSON-RPC framing. Phase 1A adds regression coverage for fresh/legacy/WAL
migrations, interrupted-migration rollback, simultaneous migration attempts,
backup inventory/retention, immutable evidence triggers, source-independence
policy enforcement, raw-database secret scans, fail-closed sanitization,
investigation isolation and concurrent writes. Phase 1B/1C adds transient
negative-evidence caching regressions, `netguard` validation/pinning/TLS/
redirect/byte-cap tests, SDK↔raw JSON-RPC dispatch/redaction/audit parity,
bounded valid-JSON export tests (oversized/Unicode/tiny limits), and the
DMARC `aspf` regression. Phase 2.0 adds regression coverage for permutation
transient-note deduplication, partial `username_search` failure disclosure,
`netguard` DNS-error mapping, unified `web_osint` URL policy and strict
security-check baseline matching (new warnings and stale entries fail).
Phase 2A adds regression coverage for registry/provider attribution, all six
capture outcomes and `expires_at` advisory stamps, metadata validation and
fail-closed fallback classification, URL/query minimization, dual-provider
`ip_ports` observations, default-case isolation, atomic capture failures and
best-effort dispatch parity, safe rate-limited diagnostics/audit records,
fresh/v0/v1/v2-to-v3 migrations with checksum preservation, backup inventory,
and immutability triggers.

## Verification & Self-Audit

Don't trust — verify, locally or in CI. No API keys are required for any
of this.

- **CI** (`ci.yml`, badge at top): offline unit tests on Python 3.10/3.11/
  3.12, `pip-audit --strict -r requirements.txt`, SDK and raw JSON-RPC
  client verification (`verify_clients.py --require-sdk` and `--raw`),
  `ruff check`, `mypy`, and coverage (`coverage run` + `coverage report`
  written to the Actions **step summary** of each matrix job).
- **Security scan** (`security-scan.yml`): AgentAvow MCP scan
  (`fail_on: do_not_connect`, comments on PRs) **plus** the stdlib fallback
  `scripts/security_check.py --strict`, gated with no `continue-on-error`;
  its Markdown/JSON report uploads as a workflow artifact named
  `security-report-<commit-sha>` on every run — open the run's **Artifacts**
  section to inspect it. Strict mode fails on any new warning or stale
  baseline entry; the two reviewed list-argv `subprocess-review` sites are
  approved explicitly and exactly (file, line, message, justification) in
  `scripts/security_check_baseline.json`. All GitHub Actions in both
  workflows are pinned to full commit SHAs (with version comments).
- **Client smoke check**: `scripts/verify_clients.py` launches `server.py`
  over real stdio, handshakes, lists tools, calls `starling_status`, and
  verifies rejected arguments return a redacted error without leaking a
  dummy secret — in both SDK mode (`--require-sdk` in CI) and raw mode
  (`--raw` forces the JSON-RPC fallback loop).

```bash
python -m unittest discover -s tests -v     # offline suite (177 tests)
python scripts/security_check.py --strict   # static audit -> security-report.{md,json}
python scripts/verify_clients.py --require-sdk  # stdio handshake + validation (SDK)
python scripts/verify_clients.py --raw      # …via the fallback transport
pip-audit --strict -r requirements.txt      # dependency vulnerability audit
ruff check .                                # lint (pyproject.toml config)
mypy                                        # gradual type check
coverage run -m unittest discover -s tests && coverage report
git check-ignore -v .env secrets/prod.key   # must be ignored
git ls-files | grep -E '(^|/)\.env($|\.)|(^|/)[^/]+\.key$' | grep -v '\.env\.example$' || echo "no secrets tracked"
```

See [SECURITY.md](SECURITY.md) for the threat model (DNS pinning and the
bounded `ddgs` transport exception) and private reporting instructions.

[![Security Scan](https://github.com/drexBaxesse/starling/actions/workflows/security-scan.yml/badge.svg)](https://github.com/drexBaxesse/starling/actions/workflows/security-scan.yml)

## Responsible Use

Starling is built for **authorized security research and defensive
analysis**. Use it only against assets you own or have explicit permission
to assess, and in ways consistent with applicable law, contracts, and the
terms of the public sources it queries.

- Do not use it for harassment, doxxing, stalking, or unauthorized profiling.
- Minimize personal data: the tooling deliberately excludes home addresses,
  personal phone numbers, private emails, family members, and credentials.
- Respect rate limits and terms of service for crt.sh, RDAP, Shodan,
  DuckDuckGo, RIPEstat, the Wayback Machine, GitHub, VirusTotal and HIBP.
- Treat every result as an indicator, not proof of identity or wrongdoing.
- You are responsible for the queries you run and the reports you keep —
  review dossiers before sharing; never commit them (or a filled `.env`)
  to a public repository.

## License

Starling is free software under the **GNU General Public License, version 3
only** (GPL-3.0-only). Copyright (C) 2026 drexBaxesse. See [LICENSE](LICENSE).

> **Note:** GPL-3.0 is copyleft/open-source, not noncommercial — commercial
> redistribution is permitted. A "no selling" restriction would make the
> project non-open-source and is therefore not part of this license; contact
> the copyright holder if you need separate terms. There is no warranty.
