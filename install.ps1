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
    Optional path to a Python 3.10+ interpreter. Defaults to py/python/python3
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
    throw "Python 3.10+ not found. Install Python or pass -Python C:\path\to\python.exe"
}

& $Python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) {
    & $Python -V
    throw "Python 3.10 or newer is required."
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
print()
'@

$SnippetScript | & $VenvPython - $Project $VenvPython
if ($LASTEXITCODE -ne 0) { throw "Could not render configuration snippets." }
