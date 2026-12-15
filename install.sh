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

PYTHON_BIN="${PYTHON:-}"
if [ -z "$PYTHON_BIN" ]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PYTHON_BIN="$(command -v "$candidate")"
      break
    fi
  done
fi
[ -n "$PYTHON_BIN" ] || die "Python 3.10+ not found; install Python or set PYTHON=/path/to/python3"

"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
  || die "Python 3.10 or newer is required (found $("$PYTHON_BIN" -V 2>&1))"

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

opencode = {
    "mcp": {
        "starling": {
            "type": "local",
            "command": [venv_py, server],
            "enabled": True,
            "environment": env,
            "timeout": 170000,
        }
    }
}

claude_desktop = {
    "mcpServers": {
        "starling": {
            "command": venv_py,
            "args": [server],
            "env": env,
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
PY
