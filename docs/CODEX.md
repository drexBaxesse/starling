# Using Starling with OpenAI Codex CLI

Starling is a **local stdio MCP server**: Codex launches it as a subprocess
and talks JSON-RPC over that process's stdin/stdout. There is no URL, no
port, and nothing leaves your machine except the public OSINT lookups you
ask for. Optional API keys stay **server-side** — in the project `.env` or
`*_KEY_FILE` files (see the README's *Optional API Keys & Secret Hygiene*) —
and are **never** put in `config.toml`, prompts, or tool arguments. The
`env` table below is only for non-secret tuning (`STARLING_MODULES`, paths).

Paths below use `<PROJECT_DIR>` = your checkout (e.g.
`/home/you/starling`). Codex needs **absolute** paths; run `./install.sh`
first (Windows: `.\install.ps1`) so `.venv` exists.

## Option A — `~/.codex/config.toml`

```toml
[mcp_servers.starling]
command = "<PROJECT_DIR>/.venv/bin/python"
args = ["<PROJECT_DIR>/server.py"]
env = { STARLING_MODULES = "domain,ip,correlation" }
startup_timeout_sec = 30
tool_timeout_sec = 170
```

- Windows interpreter: `"<PROJECT_DIR>\\.venv\\Scripts\\python.exe"`.
- `STARTUP`/`tool` timeouts: field names/units vary slightly by Codex
  version (seconds here ≈ the 170000 ms used in ms-based clients such as
  OpenCode). Check `codex mcp --help` / your version's docs if a key is
  rejected, and keep the full tool timeout generous — `crt_subdomains`
  legitimately takes tens of seconds.
- Drop `STARLING_MODULES` (or use `domain,ip`) for a smaller schema with
  small/local models routed through Codex. See *Local Model Ergonomics*
  in the README.
- DB paths default to `<PROJECT_DIR>/data/...` and `reports/`; override
  with `STARLING_CACHE_DB`, `STARLING_ENTITIES_DB`, `STARLING_REPORT_DIR`
  in the same `env` table if you prefer another location.

## Option B — CLI registration (where supported)

```bash
codex mcp add starling \
  --env STARLING_MODULES=domain,ip,correlation \
  -- <PROJECT_DIR>/.venv/bin/python <PROJECT_DIR>/server.py
```

If your Codex build has no `mcp add` subcommand, use Option A — both land
in the same `~/.codex/config.toml`.

## Verify the wiring

```bash
codex mcp list                 # starling should appear, local stdio
codex                          # then ask it to call starling_status
# "Call starling_status and show me which integrations are configured"
```

Expected (booleans only — never values, prefixes, or lengths):

```
starling 0.1.0 status
- tools registered: 29
- keyless core/recon tools: always available (no API key required)
- shodan (optional full-API enrichment): not configured
- virustotal (VT): not configured
- ...
```

Cross-check without Codex (works in any terminal, zero keys needed):

```bash
.venv/bin/python scripts/verify_clients.py          # SDK handshake
.venv/bin/python scripts/verify_clients.py --raw    # JSON-RPC fallback
.venv/bin/python server.py --list                   # 29 keyless tools
```

## Troubleshooting

- **Server not found / handshake timeout:** confirm the two absolute paths
  exist and `.venv/bin/python server.py --list` exits 0 in a terminal.
  A stale server process from before an upgrade/reinstall must be
  restarted (quit Codex) so it respawns on the new code.
- **`mcp` protocol errors after pip upgrades:** Starling pins `mcp<2`
  because the 2.x SDK serves only the 2026-07-28 protocol revision, which
  legacy-handshake clients reject. Re-run `./install.sh` (or
  `pip install -r requirements.txt`) to align the venv, then restart
  Codex.
- **A keyed tool is missing (`virustotal_lookup`, `hibp_lookup`):** by
  design — they register only when `STARLING_VT_KEY` / `STARLING_HIBP_KEY`
  is set server-side. Add it to `<PROJECT_DIR>/.env` (chmod 600) and
  restart; confirm with `starling_status`.
- **Want the prompts too?** `domain_triage`, `ip_enrichment`, and
  `robin_handoff` are advertised over MCP `prompts/list`; in Codex they
  appear wherever your build surfaces server prompts.
