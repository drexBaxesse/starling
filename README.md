# ⭐ Starling

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue)
![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-green)
![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-8A2BE2)
![Keyless + Optional API Keys](https://img.shields.io/badge/Keyless%20%2B%20Optional%20API%20Keys-orange)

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
  cached; timeouts, SERVFAIL and upstream 404/5xx overloads are returned as
  `[error]` and never cached as *"nothing exists"*.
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
| `utils.py` | Output sanitizers + hard cap, `Secrets` loader, `redact_secrets()`, per-host rate limiter, path resolution |
| `cache.py` | SQLite TTL response cache (values deep-redacted before write) |
| `correlation.py` | Entity graph (per-case), pivot suggestions, Mermaid/JSON export, Markdown reports |
| `modules/domain_recon.py` | crt.sh, DNS, WHOIS, SPF/DMARC/DKIM, typo permutations |
| `modules/ip_intel.py` | Geolocation, Shodan InternetDB (+optional full API), PTR, RDAP, RIPEstat BGP, VirusTotal |
| `modules/identity_recon.py` | Email validation/Gravatar, username search, GitHub OSINT, HIBP |
| `modules/web_osint.py` | HTTP fingerprint, metadata, robots.txt, search, Wayback CDX |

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

## Optional API Keys & Secret Hygiene

Starling is **100% functional with zero API keys**. Keys exist only to upgrade
a tool, and they are handled under a strict zero-leak policy:

**Loading (server-side only, in precedence order)**

1. `STARLING_<SERVICE>_KEY` environment variable (e.g. `STARLING_SHODAN_KEY`,
   `STARLING_VT_KEY`, `STARLING_GITHUB_KEY`, `STARLING_HIBP_KEY`,
   `STARLING_SECURITYTRAILS_KEY`);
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
| SecurityTrails | `STARLING_SECURITYTRAILS_KEY` | reported by `starling_status` |

Blank/absent everywhere = the free keyless path, untouched.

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
| `web_search(query, max_results=10)` | DuckDuckGo discovery | ✅ | 1 h |
| `wayback_urls(domain, limit=50)` | Deduped Internet Archive CDX URLs with timestamps/status | ✅ | 24 h |

The HTTP layer rejects non-HTTP schemes and refuses `localhost`, `*.local`,
`*.internal`, private/reserved IP literals (including legacy encodings), and
hostnames resolving to non-public addresses. Redirects are followed manually
so every hop is re-validated; bodies are streamed under hard size caps.

### Correlation — `correlation.py` + core

| Tool | Purpose | Cache |
|---|---|---|
| `add_entity(entity_type, value, source, confidence, notes, case="default")` | Idempotent upsert in a case; merges sources, keeps stronger confidence | — |
| `link_entities(source, target, relation, notes="", case="default")` | Directed edge within a case; refs accept `id`, `type:value`, unique value | — |
| `list_entities(entity_type="", limit=100, case="default")` | Newest first, per case | — |
| `get_investigation_graph(limit=200, case="default")` | Markdown nodes/edges view per case | — |
| `suggest_pivots(case="default", limit=15)` | Prioritized unexplored indicators + recommended next calls | — |
| `export_graph(format="mermaid", case="default")` | Mermaid `graph TD` or structured JSON (nodes, edges, confidence, provenance) | — |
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
| `STARLING_ENTITIES_DB` | `data/starling_entities.db` | entity graph |
| `STARLING_REPORT_DIR` | `reports/` | dossier output |
| `STARLING_MAX_CHARS` | `3500` | hard cap per tool response |
| `STARLING_LIST_CAP` | `100` | default list truncation |
| `STARLING_MODULES` | *(all)* | comma-separated subset, e.g. `domain,ip,correlation` |
| `STARLING_MIN_INTERVAL` | `0.35` | per-host minimum seconds between public-API calls |
| `STARLING_ENV_FILE` | `<PROJECT_DIR>/.env` | alternate dotenv location |
| `STARLING_<SERVICE>_KEY[_FILE]` | — | optional API keys (see Secret Hygiene) |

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
- **Context protection.** Responses pass through `utils.finalize()`: markup
  and control characters stripped, whitespace normalized, secrets redacted,
  output capped with an explicit truncation marker.
- **Zero-leak secrets.** Keys are server-side only (env / `*_KEY_FILE` /
  `.env`), never tool parameters, header-preferred in transit, sanitized out
  of exception strings, and deep-redacted before any SQLite write.
- **Errors are data, not crashes.** Upstream failures become `[error]`
  strings; timeouts/404/5xx from public sources are never cached as empty
  results.
- **SSRF hardening.** URL tools validate scheme, credentials, host suffixes
  and resolved addresses, re-validate every redirect hop, and stream bodies
  under byte caps. (DNS-rebinding TOCTOU remains theoretically possible —
  run the server on a segmented host, not exposed to untrusted callers.)
- **Heuristics are labelled.** Username probes and technology hints indicate
  page existence or textual matches, not ownership or certainty.
- **Local by default.** Results live in SQLite under the project directory.
  Nothing is uploaded; no key is required to run.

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
JSON-RPC framing.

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
