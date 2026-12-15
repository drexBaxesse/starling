#!/usr/bin/env python3
# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Starling — clearnet OSINT MCP server.

Exposes atomic reconnaissance tools over the Model Context Protocol. Uses the
official ``mcp`` package when installed (``FastMCP``, stdio transport) and
falls back to a dependency-free JSON-RPC 2.0 stdio loop otherwise, so the
server still starts and lists its tools in a bare environment.

Run:
    python3 server.py            # stdio transport
    python3 server.py --list     # print the tool catalog and exit
"""

import inspect
import json
import os
import sys
import traceback

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import cache  # noqa: E402
import correlation  # noqa: E402
from modules import domain_recon, identity_recon, ip_intel, web_osint  # noqa: E402

SERVER_NAME = "starling"
SERVER_VERSION = "0.1.0"

# (name, callable, description). Descriptions state the indicator type and when
# to call the tool, which is what the model sees in `tools/list`.
TOOLS = [
    ("crt_subdomains", domain_recon.crt_subdomains,
     "Enumerate subdomains of a domain from certificate transparency (crt.sh). "
     "Call with a bare domain (example.com) during passive domain recon."),
    ("dns_lookup", domain_recon.dns_lookup,
     "Resolve DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA) for a domain. "
     "Indicator: domain name. Use to map mail/web infrastructure."),
    ("whois_lookup", domain_recon.whois_lookup,
     "Look up domain registration: registrar, dates, name servers, status and "
     "published registrant/contact data. Indicator: domain name."),
    ("ip_geo", ip_intel.ip_geo,
     "Geolocate a public IP and return ASN, country, city, ISP/org, and proxy/"
     "hosting flags. Indicator: public IPv4/IPv6 address."),
    ("ip_ports", ip_intel.ip_ports,
     "List open ports, hostnames, services (CPE) and known CVEs for a public IP "
     "via Shodan InternetDB. Indicator: public IP address."),
    ("ip_reverse_dns", ip_intel.ip_reverse_dns,
     "Resolve the PTR/reverse-DNS name for a public IP. Indicator: public IP."),
    ("ip_rdap", ip_intel.ip_rdap,
     "Return RDAP registration data for an IP: network name, range, country and "
     "abuse contacts. Indicator: public IP address."),
    ("email_validate", identity_recon.email_validate,
     "Validate an email address and check MX/deliverability; flags disposable "
     "providers. Indicator: email address. Sends no mail."),
    ("email_gravatar", identity_recon.email_gravatar,
     "Check for a public Gravatar profile linked to an email (display name, "
     "about, linked accounts). Indicator: email address."),
    ("username_search", identity_recon.username_search,
     "Find where a username has profiles, via sherlock/maigret if installed or a "
     "curated HTTP probe otherwise. Indicator: username handle."),
    ("username_variants", identity_recon.username_variants,
     "Generate username permutations (suffixes, years, separators) for pivoting "
     "to related handles. Indicator: username handle. No network calls."),
    ("http_fingerprint", web_osint.http_fingerprint,
     "Profile an HTTP endpoint: status, redirects, server/CDN and security "
     "headers, CMS/framework hints. Indicator: URL."),
    ("page_metadata", web_osint.page_metadata,
     "Extract page title, description, canonical/Open Graph tags, external links "
     "and emails from a URL. Indicator: URL."),
    ("robots_txt", web_osint.robots_txt,
     "Fetch and summarize robots.txt rules and sitemaps for a site. Indicator: "
     "site URL."),
    ("web_search", web_osint.web_search,
     "Search the clearnet via DuckDuckGo for discovery when no seed domain is "
     "known. Indicator: free-text query."),
    ("add_entity", correlation.add_entity,
     "Store an indicator (domain, ip, email, username, onion URL, hash, wallet, "
     "leak mention) in the shared entity graph. Safe to repeat. Use for both "
     "clearnet findings and indicators returned by other MCP servers (e.g. Robin)."),
    ("link_entities", correlation.link_entities,
     "Create a directed relationship between two stored entities (source, target "
     "accept id, 'type:value', or unique value). Call after add_entity."),
    ("list_entities", correlation.list_entities,
     "List stored entities, optionally filtered by type (newest first)."),
    ("get_investigation_graph", correlation.get_investigation_graph,
     "Render the current entity graph (nodes grouped by type plus relationships) "
     "as Markdown."),
    ("generate_report", correlation.generate_report,
     "Write a unified Markdown dossier of all entities and links to disk and "
     "return the file path with a preview."),
]


def _cache_stats():
    """Return cache counters (total/live/expired entries) and the DB path."""
    stats = cache.stats()
    return "\n".join(f"{k}: {v}" for k, v in stats.items())


TOOLS.append(("cache_stats", _cache_stats,
              "Report response-cache statistics (live vs expired entries) and the "
              "SQLite path."))


def run_tool(name, arguments):
    """Dispatch a tool by name, converting exceptions into readable errors."""
    for tool_name, func, _ in TOOLS:
        if tool_name != name:
            continue
        args = arguments or {}
        if not isinstance(args, dict):
            return f"[error] bad arguments for {name}: expected an object"
        try:
            inspect.signature(func).bind(**args)
        except TypeError as exc:
            return f"[error] bad arguments for {name}: {exc}"
        try:
            return func(**args)
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            return f"[error] {name} failed: {exc}"
    return f"[error] unknown tool: {name}"


def _schema_for(func):
    """Build a minimal JSON schema from a function's annotated parameters."""
    hints = {}
    try:
        hints = inspect.get_annotations(func, eval_str=False)
    except Exception:
        pass
    props, required = {}, []
    for pname, param in inspect.signature(func).parameters.items():
        if pname in ("self", "cls") or param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
            continue
        annotation = hints.get(pname, str)
        origin = getattr(annotation, "__origin__", None)
        if annotation in (int, "int") or origin is int:
            ptype = "integer"
        elif annotation in (bool, "bool"):
            ptype = "boolean"
        else:
            ptype = "string"
        props[pname] = {"type": ptype}
        if param.default is inspect.Parameter.empty:
            required.append(pname)
    return {"type": "object", "properties": props, "required": required,
            "additionalProperties": False}


def tool_catalog():
    return [
        {"name": name, "description": desc,
         "inputSchema": _schema_for(func)}
        for name, func, desc in TOOLS
    ]


# --------------------------------------------------------------------------- #
# Transport 1: official MCP SDK (preferred)
# --------------------------------------------------------------------------- #
def _make_mcp_server():
    """Create an SDK server across MCP v1 (``FastMCP``) and v2 (``MCPServer``)."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        from mcp.server.mcpserver import MCPServer as FastMCP
    return FastMCP(SERVER_NAME, version=SERVER_VERSION)


def serve_fastmcp():
    mcp = _make_mcp_server()

    # Register the module functions directly so the SDK can infer each tool's
    # parameter schema from its signature. All modules return sanitized strings
    # and convert their own failures into "[error] ..." text.
    for name, func, desc in TOOLS:
        mcp.tool(name=name, description=desc)(func)

    mcp.run()


# --------------------------------------------------------------------------- #
# Transport 2: dependency-free JSON-RPC 2.0 over stdio
# --------------------------------------------------------------------------- #
def serve_jsonrpc(stdin=sys.stdin, stdout=sys.stdout):
    def send(payload):
        stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        stdout.flush()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            send({"jsonrpc": "2.0", "id": None,
                  "error": {"code": -32700, "message": "parse error"}})
            continue
        if not isinstance(request, dict):
            send({"jsonrpc": "2.0", "id": None,
                  "error": {"code": -32600, "message": "invalid request"}})
            continue
        method = request.get("method")
        req_id = request.get("id")
        is_notification = "id" not in request
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        if method == "initialize":
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }})
        elif method in ("notifications/initialized", "initialized"):
            continue
        elif method == "ping":
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_catalog()}})
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                text = run_tool(name, args)
                is_error = str(text).startswith("[error]")
            except Exception as exc:  # noqa: BLE001
                text = f"[error] {exc}"
                is_error = True
            if is_notification:  # side effects only; no response per JSON-RPC
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {
                "content": [{"type": "text", "text": str(text)}],
                "isError": bool(is_error),
            }})
        elif method in ("shutdown", "exit"):
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {}})
            return
        else:
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id,
                  "error": {"code": -32601, "message": f"method not found: {method}"}})


def main(argv):
    try:  # keep Unicode tool output intact under a C/POSIX locale
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    if "--list" in argv:
        # CLI mode only: stdout is the requested output and the server exits
        # immediately, so this cannot corrupt an MCP stdio session.
        sys.stdout.write(json.dumps(tool_catalog(), indent=2, ensure_ascii=False) + "\n")
        return 0
    try:
        from mcp.server.fastmcp import FastMCP  # noqa: F401
    except ImportError:
        try:
            from mcp.server.mcpserver import MCPServer  # noqa: F401
        except ImportError:
            sys.stderr.write("[starling] mcp SDK not installed; using JSON-RPC stdio fallback\n")
            try:
                serve_jsonrpc()
            except KeyboardInterrupt:
                pass
            return 0
    try:
        serve_fastmcp()
    except KeyboardInterrupt:
        pass
    except ImportError:
        sys.stderr.write("[starling] MCP SDK unusable; using JSON-RPC stdio fallback\n")
        try:
            serve_jsonrpc()
        except KeyboardInterrupt:
            pass
    except Exception:  # noqa: BLE001
        traceback.print_exc(file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
