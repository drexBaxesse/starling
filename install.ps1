#Requires -Version 5.1
# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
<#
.SYNOPSIS
    Starling installer for Windows PowerShell.

.DESCRIPTION
    Creates .venv, installs requirements.txt, runs a smoke check, and prints
    ready-to-paste MCP client configuration with absolute Windows paths.
    All JSON is generated with json.dumps so backslashes are escaped correctly.

.PARAMETER Python
    Optional path to a Python 3.11.5+ interpreter. Defaults to py/python/python3
    found on PATH.

.EXAMPLE
    .\install.ps1
    .\install.ps1 -Python C:\Python312\python.exe
#>
[CmdletBinding()]
param(
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Say([string]$Message) {
    Write-Host $Message
}

$Project = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Project

# Announce the plan before executing anything. Every step is idempotent:
# re-running reuses .venv, reinstalls the same pinned deps, and never
# overwrites an existing .env.
Write-Say "Plan:"
Write-Say "  1. Create .env from .env.example ONLY if missing (then restrict its ACL)"
Write-Say "  2. Create/reuse .venv and install requirements.txt"
Write-Say "  3. Smoke-check: server.py --list"
Write-Say "  4. Print MCP client configuration snippets (OpenCode / Claude Code / Claude Desktop)"
Write-Say "No secrets leave this machine: .env stays local and git-ignored; nothing is uploaded."
Write-Say ""

# Optional API keys live in .env (git-ignored). Initialize it from the
# documented template if missing; Starling also works 100% keyless.
$EnvFile = Join-Path $Project ".env"
$EnvExample = Join-Path $Project ".env.example"
if ((-not (Test-Path $EnvFile)) -and (Test-Path $EnvExample)) {
    Copy-Item $EnvExample $EnvFile
    Write-Say "Created .env from .env.example (add optional API keys there; never commit it)"
}
if (Test-Path $EnvFile) {
    try {
        icacls $EnvFile /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
    } catch {
        Write-Say "Warning: could not restrict .env ACLs automatically; keep it private."
    }
}

if (-not $Python) {
    foreach ($candidate in @("py", "python", "python3")) {
        $found = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($found) {
            $Python = $found.Source
            break
        }
    }
}
if (-not $Python) {
    throw "Python 3.11.5+ not found. Install Python or pass -Python C:\path\to\python.exe"
}

& $Python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11, 5) else 1)"
if ($LASTEXITCODE -ne 0) {
    & $Python -V
    throw "Python 3.11.5 or newer is required."
}

$VenvDir = Join-Path $Project ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Say "Creating virtual environment: $VenvDir"
    & $Python -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create the virtual environment." }
} else {
    Write-Say "Using existing virtual environment: $VenvDir"
}

Write-Say "Installing dependencies from requirements.txt"
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& $VenvPython -m pip install -r (Join-Path $Project "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }

Write-Say "Running smoke check (server.py --list)"
& $VenvPython (Join-Path $Project "server.py") --list | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Smoke check failed." }

Write-Say ""
Write-Say "Starling is installed."
Write-Say "Reminder: optional API keys belong in .env (local, ACL-restricted) — no secrets leave this machine."
Write-Say ""

# Render snippets with the venv Python so Windows backslashes and quotes are
# escaped by json.dumps instead of hand-written string replacement.
$SnippetScript = @'
import json
import os
import sys

project = os.path.abspath(sys.argv[1])
venv_py = os.path.abspath(sys.argv[2])
server = os.path.join(project, "server.py")

env = {
    "STARLING_CACHE_DB": os.path.join(project, "data", "starling_cache.db"),
    "STARLING_ENTITIES_DB": os.path.join(project, "data", "starling_entities.db"),
    "STARLING_REPORT_DIR": os.path.join(project, "reports"),
}

# Optional server-side API keys. Prefer the project .env file (created by
# install.ps1, ACL-restricted, git-ignored); client configs that support
# secret injection may instead use {env:VAR} / {file:path} placeholders.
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

appdata = os.environ.get("APPDATA") or os.path.join(
    os.path.expanduser("~"), "AppData", "Roaming"
)
desktop_path = os.path.join(appdata, "Claude", "claude_desktop_config.json")


def quote(value):
    return '"' + value.replace('"', '\\"') + '"'


parts = ["claude", "mcp", "add", "starling", "--scope", "user"]
for key, value in env.items():
    parts += ["-e", quote(f"{key}={value}")]
parts += ["--", quote(venv_py), quote(server)]
claude_code = " ".join(parts)

print("=" * 72)
print(r"OpenCode  ->  %USERPROFILE%\.config\opencode\opencode.jsonc")
print('Merge this into the top-level "mcp" object:')
print("=" * 72)
print(json.dumps(opencode, indent=2))

print()
print("=" * 72)
print("Claude Code  (run once in PowerShell)")
print("=" * 72)
print(claude_code)

print()
print("=" * 72)
print(f"Claude Desktop  ->  {desktop_path}")
print('Merge "mcpServers" into that file, then restart Claude Desktop:')
print("=" * 72)
print(json.dumps(claude_desktop, indent=2))
print("=" * 72)
print("Optional API keys (zero-leak):")
print("  Easiest: fill in " + os.path.join(project, ".env")
      + " (git-ignored) — the server loads it server-side.")
print('  Client injection examples shown above: "{env:STARLING_SHODAN_KEY}" '
      'and "{file:<PROJECT_DIR>\\secrets\\github.key}".')
print("  Keys are never tool arguments and are redacted from all output/cache.")
print("  Check configuration any time with the keyless starling_status tool.")
print("=" * 72)
print()
'@

$SnippetScript | & $VenvPython - $Project $VenvPython
if ($LASTEXITCODE -ne 0) { throw "Could not render configuration snippets." }
