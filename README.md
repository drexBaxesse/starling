# Starling

A modular, dependency-light **Model Context Protocol (MCP)** server for
authorized clearnet reconnaissance. Starling turns one indicator at a time into
a correlated entity graph and a single Markdown dossier.

A starling murmuration is thousands of small, independent birds that form one
coherent shape. That is the design here: **atomic tools** — one indicator, one
source, one answer — whose results are correlated into one graph. The model
decides the next call; Starling never fires a monolithic scan.

Dark-web collection is deliberately **out of scope**: Starling never touches
Tor or `.onion` addresses. Indicators returned by an external dark-web server
(such as Robin) can be merged into the same graph through `add_entity` and
`link_entities`.

---

## Why this shape

- **Atomic, composable tools.** Each tool answers one question about one
  indicator. There is no hidden scan engine and no autonomous crawling.
- **Context-window discipline.** Every response is sanitized and hard-capped
  (3,500 characters by default) before it reaches the model.
- **Graceful degradation.** Missing libraries, rate limits, timeouts and
  malformed upstream data become short `[error]` strings, never tracebacks or
  raw payloads.
- **Evidence with provenance.** Every entity records its source, confidence and
  first-seen timestamp; every relationship is a directed edge.
- **Local by default.** Results live in SQLite under the project directory.
  Nothing is uploaded.

## Architecture

```
starling/
├── server.py                 # MCP registration; SDK v1/v2 + JSON-RPC fallback
├── cache.py                  # SQLite TTL response cache
├── utils.py                  # sanitizers, dedupe, output cap, path resolution
├── correlation.py            # entity graph + Markdown dossier generator
├── modules/
│   ├── domain_recon.py       # crt.sh, DNS, WHOIS
│   ├── ip_intel.py           # geolocation, Shodan InternetDB, PTR, RDAP
│   ├── identity_recon.py     # email validation/Gravatar, username search
│   └── web_osint.py          # HTTP fingerprint, metadata, robots.txt, search
├── tests/test_starling.py    # offline unittest suite
├── install.sh                # Linux/macOS installer + client snippets
├── install.ps1               # Windows PowerShell installer + client snippets
├── requirements.txt
├── LICENSE
└── README.md
```

`data/` (SQLite databases) and `reports/` (generated dossiers) are created at
runtime and are ignored by Git.

## Requirements

- Python 3.10 or newer
- Linux, macOS, or Windows
- No API keys required: sources are public and keyless

All Python dependencies are optional at import time. A missing library disables
only the affected tools; the server still starts and lists its catalog.

| Dependency | Enables | Fallback if missing |
|---|---|---|
| `mcp` | SDK stdio transport (v1 `FastMCP` or v2 `MCPServer`) | built-in JSON-RPC stdio loop |
| `httpx` | crt.sh, IP and web tools | those tools return a clear `[error]` |
| `dnspython` | DNS, PTR, MX checks | DNS-based tools return `[error]` |
| `python-whois` | WHOIS | `whois_lookup` returns `[error]` |
| `beautifulsoup4` | robust HTML stripping | regex sanitizer in `utils.py` |
| `ddgs` | `web_search` | tool returns an install hint |
| `sherlock` / `maigret` (system) | broad username search | curated HTTP probe |

## Quick start

### Linux and macOS

```bash
git clone https://github.com/drexBaxesse/starling
cd starling
./install.sh
```

`install.sh` creates `.venv`, installs `requirements.txt`, runs a smoke check,
and prints exact configuration snippets for OpenCode, Claude Code, and Claude
Desktop with resolved absolute paths.

Use a specific interpreter if needed:

```bash
PYTHON=/usr/bin/python3.12 ./install.sh
```

### Windows

```powershell
git clone https://github.com/drexBaxesse/starling
cd starling
.\install.ps1
```

If script execution is restricted:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` performs the same steps and prints Windows-safe JSON with escaped
backslashes. To select an interpreter:

```powershell
.\install.ps1 -Python C:\Python312\python.exe
```

### Manual setup

```bash
python3 -m venv .venv
. .venv/bin/activate           # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python server.py --list        # print the tool catalog and exit
```

## MCP client registration

The server speaks stdio. Point your client at the virtualenv interpreter and
`server.py`; the install scripts print the exact values for your machine.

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
      },
      "timeout": 170000
    }
  }
}
```

On Windows, use `<PROJECT_DIR>\.venv\Scripts\python.exe` and escaped
backslashes in JSON.

### Claude Code

The installer prints a ready-to-run command equivalent to:

```bash
claude mcp add starling --scope user \
  -e STARLING_CACHE_DB="<PROJECT_DIR>/data/starling_cache.db" \
  -e STARLING_ENTITIES_DB="<PROJECT_DIR>/data/starling_entities.db" \
  -e STARLING_REPORT_DIR="<PROJECT_DIR>/reports" \
  -- "<PROJECT_DIR>/.venv/bin/python" "<PROJECT_DIR>/server.py"
```

Verify with `claude mcp list`.

### Claude Desktop

Merge into the `mcpServers` object of the platform config file:

- Linux: `~/.config/Claude/claude_desktop_config.json`
- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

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

## Tools

The catalog is available at runtime with `python server.py --list` (21 tools).

### Domain — `modules/domain_recon.py`

| Tool | Purpose | Cache |
|---|---|---|
| `crt_subdomains(domain, include_apex=True)` | Certificate-transparency names from crt.sh | 6 h |
| `dns_lookup(domain, record_type="A")` | A/AAAA/MX/NS/TXT/CNAME/SOA/PTR/CAA | 30 min |
| `whois_lookup(domain)` | Registrar, dates, name servers, published contacts | 24 h |

### IP — `modules/ip_intel.py`

| Tool | Purpose | Cache |
|---|---|---|
| `ip_geo(ip)` | ASN, org, city/country, proxy/hosting flags | 24 h |
| `ip_ports(ip)` | Ports, hostnames, CPEs, CVEs from Shodan InternetDB | 24 h |
| `ip_reverse_dns(ip)` | PTR record | 1 h |
| `ip_rdap(ip)` | Network range, country, abuse contacts | 24 h |

Private, loopback, link-local, CGNAT and reserved addresses are rejected.

### Identity — `modules/identity_recon.py`

| Tool | Purpose |
|---|---|
| `email_validate(email)` | Syntax, MX/A deliverability, disposable-provider flag (DNS only, sends no mail) |
| `email_gravatar(email)` | Public Gravatar profile and linked accounts |
| `username_search(username)` | sherlock/maigret when installed, curated HTTP probe otherwise |
| `username_variants(username, extra_terms="")` | Local permutation generator, no requests |

### Web — `modules/web_osint.py`

| Tool | Purpose |
|---|---|
| `http_fingerprint(url)` | Status chain, server/CDN/security headers, CMS hints |
| `page_metadata(url)` | Title, description, canonical/OG tags, outbound links, emails |
| `robots_txt(url)` | Allow/disallow rules and sitemaps |
| `web_search(query, max_results=10)` | DuckDuckGo discovery |

The HTTP layer rejects non-HTTP schemes and refuses `localhost`, `*.local`,
`*.internal`, private/reserved IP literals (including legacy encodings), and
hostnames that resolve to non-public addresses. Redirects are followed manually
so every hop is re-validated, and bodies are streamed with hard size caps.

### Correlation — `correlation.py`

| Tool | Purpose |
|---|---|
| `add_entity(entity_type, value, source, confidence, notes)` | Idempotent upsert; merges sources and preserves the stronger confidence |
| `link_entities(source, target, relation, notes="")` | Directed edge; refs accept `id`, `type:value`, or a unique value |
| `list_entities(entity_type="", limit=100)` | Newest first |
| `get_investigation_graph(limit=200)` | Markdown view of nodes and edges |
| `generate_report(title=..., limit=500)` | Writes `reports/starling_<UTC>.md`, returns a preview |
| `cache_stats()` | Live/expired cache counters |

## Configuration

All settings are optional. Legacy `OSINT_*` names are still read.

| Variable | Default | Purpose |
|---|---|---|
| `STARLING_CACHE_DB` | `data/starling_cache.db` | response cache |
| `STARLING_ENTITIES_DB` | `data/starling_entities.db` | entity graph |
| `STARLING_REPORT_DIR` | `reports/` | dossier output |
| `STARLING_MAX_CHARS` | `3500` | hard cap per tool response |
| `STARLING_LIST_CAP` | `100` | default list truncation |

Relative paths in these variables are resolved against the project directory,
not the process working directory, so the server behaves identically whether it
is launched by an IDE, a service manager, or a shell somewhere else.

## Interoperability with other MCP servers

Starling is the clearnet half of a multi-server workflow. Run it alongside
external MCP servers in the same client; each server keeps its own scope.

A typical pairing is **Robin** for dark-web collection and **Starling** for
clearnet infrastructure and professional-footprint context:

1. Robin returns an indicator (for example a leak-site mention associated with
   an email or domain).
2. The model stores it with `starling.add_entity("email", "...", source="robin",
   confidence="medium", notes="...")`.
3. Starling's clearnet results are added to the same graph.
4. `starling.link_entities(...)` connects the two halves.
5. `starling.generate_report()` renders one dossier with provenance on every
   node.

Starling itself never contacts `.onion` services and never requires Tor. The
graph is a local SQLite database owned by the operator.

## Data, privacy, and repository hygiene

- `data/*.db` (cache and graph) and `reports/` are ignored by Git and created
  on first use.
- No API keys are required or stored.
- The server is read-only against targets: it fetches public pages and queries
  public data sources. It does not authenticate, brute force, or exploit.
- Generated reports can contain sensitive personal information. Review them
  before sharing; do not commit them to a public repository.

## Testing

The suite is offline: HTTP, DNS and subprocess boundaries are faked, so it runs
without network access.

```bash
python -m unittest discover -s tests -v
```

Coverage includes output truncation, cache expiry and file-descriptor hygiene,
SQL-injection-safe entity storage, provenance merging, SSRF defenses (including
redirect and legacy-IP bypasses), WHOIS scalar fields, MX ordering and null MX,
crt.sh error semantics, username-probe classification, and JSON-RPC framing.

## Design and security notes

- **Atomic tools only.** No tool performs a full scan; the model chooses the
  next call.
- **Context protection.** Responses pass through `utils.finalize()`: markup and
  control characters stripped, whitespace normalized, output capped with an
  explicit truncation marker.
- **Errors are data, not crashes.** Upstream failures become `[error]` strings.
- **Negative evidence is handled carefully.** NXDOMAIN and empty answers are
  distinct from timeouts, SERVFAIL, and crt.sh 404/5xx responses; the latter are
  never cached as "nothing exists".
- **SSRF TOCTOU.** The guard resolves a hostname before connecting; a
  DNS-rebinding attacker could still answer differently on the second lookup.
  Run the server on a segmented host and do not expose it to untrusted callers.
- **Heuristics are labelled.** Username probes and technology hints indicate
  page existence or textual matches, not ownership or certainty.

## Responsible use

Starling is built for **authorized security research and defensive analysis**.
Use it only against assets you own or have explicit permission to assess, and
only in ways consistent with applicable law, contracts, and the terms of the
public data sources it queries.

- Do not use it for harassment, doxxing, stalking, or unauthorized profiling.
- Minimize personal data: the tooling deliberately excludes home addresses,
  personal phone numbers, private emails, family members, and credentials.
- Respect rate limits and terms of service for crt.sh, RDAP, Shodan InternetDB,
  DuckDuckGo, WHOIS servers, and the sites you fetch.
- Treat every result as an indicator, not proof of identity or wrongdoing.
- You are responsible for the queries you run and the reports you keep.

## License

Starling is free software under the **GNU General Public License, version 3
only** (GPL-3.0-only). Copyright (C) 2026 drexBaxesse.

You may run, study, share, and modify the code. If you distribute it or a
modified version, the GPL requires you to:

- keep the same license for the derivative work;
- make the complete corresponding source available;
- preserve copyright, license, and attribution notices.

There is no warranty. See [LICENSE](LICENSE) for the full text.

> **Note:** the GPL is a copyleft/open-source license, not a noncommercial
> license. It permits commercial redistribution. A "no selling" restriction
> would make the project non-open-source and is therefore not part of this
> license; contact the copyright holder if you need separate terms.

