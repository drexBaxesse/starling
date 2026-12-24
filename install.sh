#!/usr/bin/env bash
# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
#
# Starling installer for Linux and macOS.
#
# Creates .venv, installs requirements.txt, runs a smoke check, and prints
# ready-to-paste MCP client configuration with absolute, resolved paths.
#
# Usage:
#   ./install.sh
#   PYTHON=/path/to/python3.12 ./install.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Announce the plan before executing anything. Every step is idempotent:
# re-running reuses .venv, reinstalls the same pinned deps, and never
# overwrites an existing .env.
say "Plan:"
say "  1. Create .env from .env.example ONLY if missing (then chmod 600)"
say "  2. Create/reuse .venv and install requirements.txt"
say "  3. Smoke-check: server.py --list"
say "  4. Print MCP client configuration snippets (OpenCode / Claude Code / Claude Desktop)"
say "No secrets leave this machine: .env stays local and git-ignored; nothing is uploaded."
say ""

# Optional API keys live in .env (git-ignored). Initialize it from the
# documented template if missing; Starling also works 100% keyless.
if [ ! -f "$SCRIPT_DIR/.env" ] && [ -f "$SCRIPT_DIR/.env.example" ]; then
  cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
  say "Created .env from .env.example (add optional API keys there; never commit it)"
fi
if [ -f "$SCRIPT_DIR/.env" ]; then
  chmod 600 "$SCRIPT_DIR/.env" 2>/dev/null || true
fi

PYTHON_BIN="${PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PYTHON_BIN="$(command -v "$candidate")"
      break
    fi
  done
fi
[ -n "$PYTHON_BIN" ] || die "Python 3.11.5+ not found; install Python or set PYTHON=/path/to/python3"

"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11, 5) else 1)' \
  || die "Python 3.11.5 or newer is required (found $("$PYTHON_BIN" -V 2>&1))"

VENV_DIR="$SCRIPT_DIR/.venv"
VENV_PY="$VENV_DIR/bin/python"

if [ ! -x "$VENV_PY" ]; then
  say "Creating virtual environment: $VENV_DIR"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
else
  say "Using existing virtual environment: $VENV_DIR"
fi

say "Installing dependencies from requirements.txt"
"$VENV_PY" -m pip install --upgrade pip
"$VENV_PY" -m pip install -r "$SCRIPT_DIR/requirements.txt"

say "Running smoke check (server.py --list)"
"$VENV_PY" "$SCRIPT_DIR/server.py" --list >/dev/null

say ""
say "Starling is installed."
say "Reminder: optional API keys belong in .env (local, chmod 600) — no secrets leave this machine."
say ""

# Generate JSON and shell snippets with Python so paths are escaped correctly
# even when the checkout lives under a directory containing spaces or quotes.
"$VENV_PY" - "$SCRIPT_DIR" "$VENV_PY" <<'PY'
import json
import os
import shlex
import sys

project, venv_py = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
server = os.path.join(project, "server.py")

env = {
    "STARLING_CACHE_DB": os.path.join(project, "data", "starling_cache.db"),
    "STARLING_ENTITIES_DB": os.path.join(project, "data", "starling_entities.db"),
    "STARLING_REPORT_DIR": os.path.join(project, "reports"),
}

# Optional server-side API keys. Prefer the project .env file (created by
# install.sh, chmod 600, git-ignored); client configs that support secret
# injection may instead use {env:VAR} / {file:path} placeholders like these.
env_with_secrets = dict(env)
env_with_secrets["STARLING_SHODAN_KEY"] = "{env:STARLING_SHODAN_KEY}"
env_with_secrets["STARLING_GITHUB_KEY_FILE"] = "{file:" + os.path.join(
    project, "secrets", "github.key") + "}"

opencode = {
    "mcp": {
        "starling": {
            "type": "local",
            "command": [venv_py, server],
            "enabled": True,
            "environment": env_with_secrets,
            "timeout": 170000,
        }
    }
}

claude_desktop = {
    "mcpServers": {
        "starling": {
            "command": venv_py,
            "args": [server],
            "env": env_with_secrets,
        }
    }
}

if sys.platform == "darwin":
    desktop_path = "~/Library/Application Support/Claude/claude_desktop_config.json"
else:
    desktop_path = "~/.config/Claude/claude_desktop_config.json"

claude_code = ["claude", "mcp", "add", "starling", "--scope", "user"]
for key, value in env.items():
    claude_code += ["-e", f"{key}={value}"]
claude_code += ["--", venv_py, server]

print("=" * 72)
print("OpenCode  ->  ~/.config/opencode/opencode.jsonc")
print("Merge this into the top-level \"mcp\" object:")
print("=" * 72)
print(json.dumps(opencode, indent=2))

print()
print("=" * 72)
print("Claude Code  (run once in a terminal)")
print("=" * 72)
print(" ".join(shlex.quote(part) for part in claude_code))

print()
print("=" * 72)
print(f"Claude Desktop  ->  {desktop_path}")
print("Merge \"mcpServers\" into that file, then restart Claude Desktop:")
print("=" * 72)
print(json.dumps(claude_desktop, indent=2))
print()
print("=" * 72)
print("Optional API keys (zero-leak):")
print("  Easiest: fill in " + os.path.join(project, ".env")
      + " (chmod 600, git-ignored) — the server loads it server-side.")
print('  Client injection examples shown above: "{env:STARLING_SHODAN_KEY}" '
      'and "{file:<PROJECT_DIR>/secrets/github.key}".')
print("  Keys are never tool arguments and are redacted from all output/cache.")
print("  Check configuration any time with the keyless starling_status tool.")
print("=" * 72)
print()
PY
