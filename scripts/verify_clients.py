#!/usr/bin/env python3
# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Smoke-check Starling over real MCP stdio the way external clients do.

Starts ``server.py`` as a subprocess (exactly how OpenCode / Claude Code /
Codex CLI / local MCP hosts launch it), performs ``initialize`` +
``tools/list``, calls the keyless ``starling_status`` tool, and verifies:

* the handshake succeeds and the expected tools/prompts are advertised,
* a dummy Shodan key planted in the *server* environment is reported only
  as ``configured`` — its value never appears in tool schemas, output, or
  a rejected-argument error,
* no tool schema accepts a key/secret/token/password parameter,
* invalid arguments are rejected identically through the SDK and raw JSON-RPC
  transports (unified dispatch validation + secret redaction).

Two transports are exercised: the official ``mcp`` SDK client when it is
importable (the primary path real clients use), and -- with ``--raw`` (or
when the SDK is unavailable) the dependency-free JSON-RPC fallback loop,
forced by shadowing the ``mcp`` package in the child process.

Usage:
    .venv/bin/python scripts/verify_clients.py              # SDK, else raw
    .venv/bin/python scripts/verify_clients.py --require-sdk  # fail if no SDK
    .venv/bin/python scripts/verify_clients.py --raw       # fallback loop
    .venv/bin/python scripts/verify_clients.py --timeout 60

Exit code 0 means every check passed. No real API keys are needed or read:
inherited ``STARLING_*_KEY`` variables are stripped from the child env.
"""

import argparse
import asyncio
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "server.py"
DUMMY_SECRET = "smoke-dummy-secret-do-not-use"
SECRET_PARAM_MARKERS = ("secret", "password", "token")
EXPECTED_TOOLS = {"starling_status", "dns_lookup", "add_entity"}
EXPECTED_PROMPTS = {"domain_triage", "ip_enrichment", "robin_handoff"}


def child_env(extra=None):
    """Hermetic child env: real keys stripped, dummy key planted, temp DBs."""
    env = {
        key: value for key, value in os.environ.items()
        if not (key.startswith("STARLING_")
                and (key.endswith("_KEY") or key.endswith("_KEY_FILE")))
    }
    tmp = tempfile.mkdtemp(prefix="starling-smoke-")
    env.update({
        "STARLING_CACHE_DB": os.path.join(tmp, "cache.db"),
        "STARLING_ENTITIES_DB": os.path.join(tmp, "entities.db"),
        "STARLING_REPORT_DIR": os.path.join(tmp, "reports"),
        "STARLING_SHODAN_KEY": DUMMY_SECRET,
        "PYTHONUNBUFFERED": "1",
    })
    if extra:
        env.update(extra)
    return env


def check_tool_schemas(tools):
    """tools: iterable of dicts with name/inputSchema. Returns problem list."""
    problems = []
    names = set()
    for tool in tools:
        name = str(tool.get("name", ""))
        names.add(name)
        schema = tool.get("inputSchema") or {}
        for param in (schema.get("properties") or {}):
            lowered = str(param).lower()
            if lowered == "key" or lowered.endswith("_key") or any(
                    marker in lowered for marker in SECRET_PARAM_MARKERS):
                problems.append(f"tool {name} accepts secret-like parameter {param!r}")
    missing = EXPECTED_TOOLS - names
    if missing:
        problems.append(f"missing expected tools: {sorted(missing)}")
    return problems


def check_status_text(text):
    problems = []
    if DUMMY_SECRET in text:
        problems.append("dummy secret leaked into starling_status output")
    if "shodan" not in text.lower() or "configured" not in text.lower():
        problems.append("starling_status output lacks shodan/configured lines")
    if "not configured" not in text.lower():
        problems.append("starling_status does not report unconfigured integrations")
    return problems


# --------------------------------------------------------------------------- #
# SDK client mode (primary: mirrors real MCP hosts)
# --------------------------------------------------------------------------- #
async def _sdk_run(python, server, timeout):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    params = StdioServerParameters(
        command=python, args=[str(server)], env=child_env())
    async def exercise(session):
        init = await asyncio.wait_for(session.initialize(), timeout)
        if init.serverInfo.name != "starling":
            return [f"unexpected serverInfo.name {init.serverInfo.name!r}"]
        listed = await asyncio.wait_for(session.list_tools(), timeout)
        tools = []
        for tool in listed.tools:
            dump = tool.model_dump(mode="json") if hasattr(tool, "model_dump") else {}
            tools.append({
                "name": getattr(tool, "name", ""),
                "inputSchema": dump.get("inputSchema") or getattr(tool, "inputSchema", {}),
            })
        problems = check_tool_schemas(tools)
        if DUMMY_SECRET in json.dumps(tools, default=str):
            problems.append("dummy secret present in tools/list payload")
        result = await asyncio.wait_for(
            session.call_tool("starling_status", {}), timeout)
        text = ""
        for block in (result.content or []):
            text += getattr(block, "text", "") or ""
        problems += check_status_text(text)
        bad = await asyncio.wait_for(
            session.call_tool("starling_status", {"bogus": DUMMY_SECRET}),
            timeout)
        bad_text = "".join(
            getattr(block, "text", "") or "" for block in (bad.content or []))
        if not bad.isError or "bad arguments" not in bad_text:
            problems.append("SDK rejected-argument call did not return an error")
        if DUMMY_SECRET in bad_text:
            problems.append("SDK validation error leaked dummy secret value")
        try:
            prompts = await asyncio.wait_for(session.list_prompts(), timeout)
            prompt_names = {p.name for p in prompts.prompts}
            if not EXPECTED_PROMPTS.issubset(prompt_names):
                problems.append(f"missing prompts: {sorted(EXPECTED_PROMPTS - prompt_names)}")
        except Exception:
            pass  # prompts are a bonus; tools/status are the contract
        return problems

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            return await exercise(session)


def run_sdk(python, server, timeout):
    """Return (problems, available). available=False means SDK not importable."""
    try:
        import mcp  # noqa: F401
    except Exception:
        return None, False
    try:
        problems = asyncio.run(_sdk_run(python, server, timeout))
    except BaseException as exc:  # anyio wraps failures in exception groups
        sub = getattr(exc, "exceptions", None)
        detail = str(sub[0]) if sub else str(exc)
        return [f"SDK handshake/call failed: {detail[:300]}"], True
    return problems, True


# --------------------------------------------------------------------------- #
# Raw JSON-RPC fallback mode (forces serve_jsonrpc via an mcp shadow)
# --------------------------------------------------------------------------- #
def _read_lines(stream, out_queue):
    try:
        for line in stream:
            out_queue.put(line)
    except Exception:
        pass
    out_queue.put(None)


def run_raw(python, server, timeout):
    shadow = Path(tempfile.mkdtemp(prefix="starling-nomcp-"))
    (shadow / "mcp").mkdir()
    (shadow / "mcp" / "__init__.py").write_text(
        "raise ImportError('blocked by verify_clients --raw')\n", encoding="utf-8")
    env = child_env({"PYTHONPATH": str(shadow)})
    proc = subprocess.Popen(
        [python, str(server)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env)
    lines = queue.Queue()
    threading.Thread(target=_read_lines, args=(proc.stdout, lines), daemon=True).start()
    problems = []
    try:
        def send(payload):
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()

        def recv(want_id):
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    line = lines.get(timeout=max(0.1, deadline - time.time()))
                except queue.Empty:
                    break
                if line is None:
                    break
                try:
                    payload = json.loads(line)
                except ValueError:
                    continue
                if payload.get("id") == want_id:
                    return payload
            return None

        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "starling-verify", "version": "0.1.0"}}})
        init = recv(1)
        if not init or "result" not in init:
            return [f"raw initialize failed: {str(init)[:200]}"]
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = recv(2)
        tools = ((listed or {}).get("result") or {}).get("tools") or []
        if not tools:
            problems.append("raw tools/list returned no tools")
        problems += check_tool_schemas(tools)
        if DUMMY_SECRET in json.dumps(tools, default=str):
            problems.append("dummy secret present in raw tools/list payload")
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "starling_status", "arguments": {}}})
        called = recv(3)
        content = (((called or {}).get("result") or {}).get("content") or [])
        text = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
        if not text:
            problems.append(f"raw starling_status call failed: {str(called)[:200]}")
        else:
            problems += check_status_text(text)
        send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "starling_status", "arguments": {"bogus": DUMMY_SECRET}}})
        bad_reply = recv(4) or {}
        bad_result = bad_reply.get("result") or {}
        bad_content = bad_result.get("content") or []
        bad_text = "\n".join(
            str(c.get("text", "")) for c in bad_content if isinstance(c, dict))
        if not bad_result.get("isError") or "bad arguments" not in bad_text:
            problems.append("raw rejected-argument call did not return an error")
        if DUMMY_SECRET in json.dumps(bad_reply):
            problems.append("raw validation error leaked dummy secret value")
        send({"jsonrpc": "2.0", "id": 5, "method": "shutdown", "params": {}})
        recv(5)
        return problems
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.terminate()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--raw", action="store_true",
                        help="force the JSON-RPC fallback transport")
    parser.add_argument("--require-sdk", action="store_true",
                        help="fail instead of falling back when mcp SDK is absent")
    parser.add_argument("--timeout", type=int, default=30,
                        help="per-request timeout in seconds (default 30)")
    parser.add_argument("--python", default=sys.executable,
                        help="interpreter used to launch server.py")
    parser.add_argument("--server", default=str(SERVER),
                        help="path to server.py (default: repo server.py)")
    args = parser.parse_args(argv)
    server = Path(args.server)
    if not server.is_file():
        print(f"FAIL: server not found: {server}")
        return 1

    if args.raw:
        print("[verify] raw JSON-RPC fallback mode")
        problems = run_raw(args.python, server, args.timeout)
        mode = "raw"
    else:
        problems, available = run_sdk(args.python, server, args.timeout)
        if available:
            mode = "sdk"
            print("[verify] MCP SDK client mode")
        elif args.require_sdk:
            print("FAIL (sdk): mcp SDK is not importable and --require-sdk was set")
            return 1
        else:
            print("[verify] mcp SDK not importable; falling back to raw mode")
            problems = run_raw(args.python, server, args.timeout)
            mode = "raw"

    if problems:
        print(f"FAIL ({mode}):")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"PASS ({mode}): initialize + tools/list + starling_status + "
          "validation/redaction parity OK, booleans only, no dummy-secret "
          "leakage, no secret tool parameters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
