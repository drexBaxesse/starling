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
import capture  # noqa: E402
import correlation  # noqa: E402
import utils  # noqa: E402
from modules import domain_recon, identity_recon, ip_intel, web_osint  # noqa: E402

SERVER_NAME = "starling"
SERVER_VERSION = "0.1.0"

# (name, callable, description). Descriptions state the indicator type and when
# to call the tool, which is what the model sees in `tools/list`.
#
# Tools are grouped by module so `server.py --modules domain,ip,correlation`
# (or STARLING_MODULES) can register a minimal subset for small local models.
# Keyless tools are always available; tools that strictly require an API key
# (VirusTotal, HIBP) are only registered when that key is configured
# server-side, so unconfigured tools never waste model context. Keys are
# never accepted as tool arguments (see utils.Secrets).

_MODULE_ALIASES = {
    "domain": "domain", "domain_recon": "domain", "domain-recon": "domain",
    "ip": "ip", "ip_intel": "ip", "ip-intel": "ip",
    "identity": "identity", "identity_recon": "identity",
    "web": "web", "web_osint": "web",
    "correlation": "correlation", "graph": "correlation",
    "core": "core", "status": "core",
}
KNOWN_MODULES = ("domain", "ip", "identity", "web", "correlation", "core")

_SERVICE_LOOKUP_NAMES = {
    "vt": ("vt", "virustotal", "VT", "VIRUSTOTAL"),
    "hibp": ("hibp", "haveibeenpwned", "HIBP", "HAVEIBEENPWNED"),
    "shodan": ("shodan", "SHODAN"),
    "github": ("github", "GITHUB"),
}


def _canonical_module(name):
    return _MODULE_ALIASES.get(str(name or "").strip().lower().replace(" ", "_"))


def parse_modules_value(raw):
    """Parse a comma-separated module list (or sequence) to canonical names."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple, set)):
        tokens = []
        for item in raw:
            tokens.extend(str(item).split(","))
    else:
        tokens = str(raw).split(",")
    selected = []
    for token in tokens:
        canonical = _canonical_module(token)
        if canonical and canonical not in selected:
            selected.append(canonical)
    return selected


def selected_modules(modules=None):
    """Resolve the module filter: explicit arg, else STARLING_MODULES, else all."""
    if modules is not None:
        return parse_modules_value(modules)
    env_value = os.environ.get("STARLING_MODULES")
    if env_value:
        return parse_modules_value(env_value)
    return None


def _secret_configured(secrets_obj, service):
    """True when *service* has a key on *secrets_obj* (default: utils.secrets)."""
    obj = utils.secrets if secrets_obj is None else secrets_obj
    names = _SERVICE_LOOKUP_NAMES.get(str(service).lower(), (str(service),))
    get = getattr(obj, "get", None)
    if callable(get):
        for name in names:
            try:
                value = get(name)
            except Exception:
                continue
            if value:
                return True
    has = getattr(obj, "has", None)
    if callable(has):
        for name in names:
            try:
                if has(name):
                    return True
            except Exception:
                continue
    if isinstance(obj, dict):
        for name in names:
            if obj.get(name):
                return True
    return False


def parse_modules_arg(argv):
    """Extract a ``--modules`` value from CLI argv, or None when absent."""
    args = list(argv or [])
    for index, arg in enumerate(args):
        if arg == "--modules" and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith("--modules="):
            return arg.split("=", 1)[1]
    return None


def _cache_stats():
    """Return cache counters (total/live/expired entries) and the DB path."""
    stats = cache.stats()
    return "\n".join(f"{k}: {v}" for k, v in stats.items())


def starling_status() -> str:
    """Report which optional integrations are configured (booleans only)."""
    rows = [
        ("shodan (optional full-API enrichment)", "shodan"),
        ("virustotal (VT)", "vt"),
        ("github (higher rate limits)", "github"),
        ("haveibeenpwned (HIBP)", "hibp"),
    ]
    lines = [
        f"starling {SERVER_VERSION} status",
        f"- tools registered: {len(TOOLS)}",
        "- keyless core/recon tools: always available (no API key required)",
    ]
    for label, service in rows:
        state = "configured" if utils.secrets.has(service) else "not configured"
        lines.append(f"- {label}: {state}")
    lines.append("- secret values are server-side only and are never returned here")
    return utils.finalize("\n".join(lines))


def build_tools(modules=None, secrets_obj=None):
    """Build the (name, callable, description) catalog for a module subset.

    ``modules=None`` honours STARLING_MODULES, then registers everything.
    VT/HIBP tools appear only when their server-side key is configured on
    *secrets_obj* (default ``utils.secrets``).
    """
    groups = {
        "domain": [
            ("crt_subdomains", domain_recon.crt_subdomains,
             "Enumerate subdomains of a domain from certificate transparency (crt.sh). "
             "Call with a bare domain (example.com) during passive domain recon."),
            ("dns_lookup", domain_recon.dns_lookup,
             "Resolve DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA) for a domain. "
             "Indicator: domain name. Use to map mail/web infrastructure."),
            ("whois_lookup", domain_recon.whois_lookup,
             "Look up domain registration: registrar, dates, name servers, status and "
             "published registrant/contact data. Indicator: domain name."),
            ("email_security", domain_recon.email_security,
             "Report SPF (with include chain), DMARC policy and common-selector DKIM "
             "for a domain. Indicator: domain name. Use during mail-infrastructure recon."),
            ("domain_permutations", domain_recon.domain_permutations,
             "Generate typo/homoglyph domain variants locally and check which of at "
             "most max_checks resolve via A/AAAA/MX. Indicator: domain name."),
        ],
        "ip": [
            ("ip_geo", ip_intel.ip_geo,
             "Geolocate a public IP and return ASN, country, city, ISP/org, and proxy/"
             "hosting flags. Indicator: public IPv4/IPv6 address."),
            ("ip_ports", ip_intel.ip_ports,
             "List open ports, hostnames, services (CPE) and known CVEs for a public IP "
             "via Shodan InternetDB; enriches with the full Shodan host record when a "
             "Shodan key is configured server-side. Indicator: public IP address."),
            ("ip_reverse_dns", ip_intel.ip_reverse_dns,
             "Resolve the PTR/reverse-DNS name for a public IP. Indicator: public IP."),
            ("ip_rdap", ip_intel.ip_rdap,
             "Return RDAP registration data for an IP: network name, range, country and "
             "abuse contacts. Indicator: public IP address."),
            ("ip_bgp", ip_intel.ip_bgp,
             "Return the announced CIDR prefix, origin ASN and holder for a public IP "
             "via RIPEstat. Indicator: public IPv4/IPv6 address."),
        ],
        "identity": [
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
            ("github_osint", identity_recon.github_osint,
             "Fetch a public GitHub profile, top repositories, organizations and commit "
             "author emails (uses an Authorization header when a GitHub key is configured "
             "server-side). Indicator: GitHub username."),
        ],
        "web": [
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
            ("wayback_urls", web_osint.wayback_urls,
             "List deduplicated historical URLs for a domain from the Internet Archive "
             "CDX API with timestamps and status codes. Indicator: domain name."),
        ],
        "correlation": [
            ("add_entity", correlation.add_entity,
             "Store an indicator (domain, ip, email, username, onion URL, hash, wallet, "
             "leak mention) in the shared entity graph, optionally in a named case. "
             "Safe to repeat. Use for both clearnet findings and indicators returned by "
             "other MCP servers (e.g. Robin)."),
            ("link_entities", correlation.link_entities,
             "Create a directed relationship between two stored entities in the same "
             "case (source, target accept id, 'type:value', or unique value). "
             "Call after add_entity."),
            ("list_entities", correlation.list_entities,
             "List stored entities in a case, optionally filtered by type "
             "(newest first)."),
            ("get_investigation_graph", correlation.get_investigation_graph,
             "Render a case's entity graph (nodes grouped by type plus relationships) "
             "as Markdown."),
            ("generate_report", correlation.generate_report,
             "Write a unified Markdown dossier of a case's entities and links to disk "
             "and return the file path with a preview."),
            ("suggest_pivots", correlation.suggest_pivots,
             "Analyze a case's graph and return prioritized unexplored indicators with "
             "the recommended next recon tool calls."),
            ("export_graph", correlation.export_graph,
             "Export a case's correlated graph as Mermaid graph TD or structured JSON "
             "(nodes, directed edges, confidence and provenance)."),
        ],
        "core": [
            ("cache_stats", _cache_stats,
             "Report response-cache statistics (live vs expired entries) and the "
             "SQLite path."),
            ("starling_status", starling_status,
             "Report which optional API-key integrations are configured server-side "
             "(boolean status only; keyless tools always work)."),
        ],
    }
    if _secret_configured(secrets_obj, "vt"):
        groups["ip"].append(
            ("virustotal_lookup", ip_intel.virustotal_lookup,
             "Look up a public IP, domain or file hash on VirusTotal. Only registered "
             "when STARLING_VT_KEY is configured server-side. Indicator: IP, domain "
             "or MD5/SHA1/SHA256 hash."))
    if _secret_configured(secrets_obj, "hibp"):
        groups["identity"].append(
            ("hibp_lookup", identity_recon.hibp_lookup,
             "Check an email against Have I Been Pwned breach records. Only registered "
             "when STARLING_HIBP_KEY is configured server-side. Indicator: email address."))
    selected = selected_modules(modules)
    if selected is None:
        ordered = [name for name in KNOWN_MODULES]
    else:
        ordered = [name for name in selected if name in groups]
    tools = []
    for name in ordered:
        tools.extend(groups[name])
    return tools


TOOLS = build_tools()


class ToolResult:
    """Normalized tool/prompt dispatch result shared by every transport."""

    __slots__ = ("text", "is_error", "structured")

    def __init__(self, text, is_error=False, structured=None):
        self.text = str(text)
        self.is_error = bool(is_error)
        self.structured = structured


def _mcp_result_payload(result):
    payload = {
        "content": [{"type": "text", "text": result.text}],
        "isError": bool(result.is_error),
    }
    if result.structured is not None:
        payload["structuredContent"] = result.structured
    return payload


def _validate_arguments(func, arguments, schema=None):
    """Validate *arguments* against the same schema advertised by tools/list."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return None, "expected an object"
    schema = schema or _schema_for(func)
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    for name in required:
        if name not in arguments:
            return None, f"missing required argument: {name}"
    unknown = [key for key in arguments if key not in props]
    if unknown:
        # Never echo an unexpected key: it may itself contain secret material.
        return None, f"unexpected argument(s): {len(unknown)}"
    for key, value in arguments.items():
        expected = (props.get(key) or {}).get("type", "string")
        if expected == "string" and not isinstance(value, str):
            return None, f"argument {key} must be a string"
        if expected == "integer" and (
                isinstance(value, bool) or not isinstance(value, int)):
            return None, f"argument {key} must be an integer"
        if expected == "boolean" and not isinstance(value, bool):
            return None, f"argument {key} must be a boolean"
    return dict(arguments), None


def _safe_argument_keys(arguments, schema):
    props = schema.get("properties") or {}
    keys = sorted(str(key) for key in arguments if key in props)
    return keys[:32]


def _audit_dispatch(action, name, arguments, schema, outcome, transport,
                    detail=None):
    payload = {"transport": transport}
    if isinstance(arguments, dict):
        payload["argument_keys"] = _safe_argument_keys(arguments, schema)
    if detail:
        payload.update(detail)
    try:
        correlation.audit_event(
            action, tool_name=name, target_type=action.split(".", 1)[0],
            target_id=name, outcome=outcome, detail=payload,
        )
    except Exception:  # noqa: BLE001 - audit must never break dispatch
        pass


def dispatch_tool(name, arguments, transport="call"):
    """Validate, execute and audit one registered tool call.

    Every transport (official MCP SDK, raw JSON-RPC fallback, direct Python
    callers) goes through this function so validation, redaction, error
    conversion and audit records cannot diverge.
    """
    safe_name = str(name or "")
    entry = next((item for item in TOOLS if item[0] == safe_name), None)
    if entry is None:
        text = utils.error(f"unknown tool: {safe_name}")
        # Never persist an unregistered caller-supplied name: it may itself
        # be arbitrary secret material outside the redaction patterns.
        _audit_dispatch("tool.call", "<unknown>", arguments,
                        {"properties": {}}, "error", transport,
                        {"reason": "unknown_tool"})
        return ToolResult(text, True)
    _, func, _ = entry
    schema = _schema_for(func)
    checked, problem = _validate_arguments(func, arguments, schema)
    if problem:
        text = utils.error(f"bad arguments for {safe_name}: {problem}")
        _audit_dispatch("tool.call", safe_name, arguments, schema, "error",
                        transport, {"reason": "validation_error"})
        return ToolResult(text, True)
    try:
        result = func(**checked)
    except Exception as exc:  # noqa: BLE001 - last-resort guard
        text = utils.error(f"{safe_name} failed: {exc}")
        try:
            capture.observe_tool_exception(
                safe_name, text, checked, exception=exc)
        except Exception:  # noqa: BLE001 - capture is best-effort
            pass
        _audit_dispatch("tool.call", safe_name, checked, schema, "error",
                        transport, {"error_type": type(exc).__name__})
        return ToolResult(text, True)
    text = utils.redact_secrets(str(result))
    is_error = text.startswith("[error]")
    report = None
    try:
        report = capture.observe_tool_result(
            safe_name, result, text, checked)
    except Exception:  # noqa: BLE001 - capture must never break dispatch
        report = None
    detail = {"reason": "reported_error"} if is_error else None
    if report is not None:
        try:
            capture_detail = report.audit_detail()
        except Exception:  # noqa: BLE001 - diagnostics are best-effort
            capture_detail = {}
        if capture_detail:
            detail = dict(detail or {})
            detail.update(capture_detail)
    _audit_dispatch("tool.call", safe_name, checked, schema,
                    "error" if is_error else "success", transport, detail)
    return ToolResult(text, is_error, getattr(result, "structured", None))


def dispatch_prompt(name, arguments, transport="call"):
    """Validate, render and audit one registered prompt."""
    safe_name = str(name or "")
    entry = next((item for item in PROMPTS if item[0] == safe_name), None)
    if entry is None:
        text = utils.error(f"unknown prompt: {safe_name}")
        _audit_dispatch("prompt.get", "<unknown>", arguments,
                        {"properties": {}}, "error", transport,
                        {"reason": "unknown_prompt"})
        return ToolResult(text, True)
    _, func, _ = entry
    schema = _schema_for(func)
    checked, problem = _validate_arguments(func, arguments, schema)
    if problem:
        text = utils.error(f"bad arguments for prompt {safe_name}: {problem}")
        _audit_dispatch("prompt.get", safe_name, arguments, schema, "error",
                        transport, {"reason": "validation_error"})
        return ToolResult(text, True)
    try:
        text = utils.redact_secrets(str(func(**checked)))
    except Exception as exc:  # noqa: BLE001 - last-resort guard
        text = utils.error(f"prompt {safe_name} failed: {exc}")
        _audit_dispatch("prompt.get", safe_name, checked, schema, "error",
                        transport, {"error_type": type(exc).__name__})
        return ToolResult(text, True)
    is_error = text.startswith("[error]")
    _audit_dispatch("prompt.get", safe_name, checked, schema,
                    "error" if is_error else "success", transport,
                    {"reason": "reported_error"} if is_error else None)
    return ToolResult(text, is_error)


def domain_triage(domain: str = "") -> str:
    """Workflow prompt: passive triage of one domain, end to end."""
    target = str(domain or "").strip() or "<ask the user for the domain>"
    return "\n".join([
        f"Triage the domain {target} passively — one atomic call at a time, "
        "stopping to record each finding with add_entity(case='default') and "
        "link_entities as you go.",
        "1. crt_subdomains(domain) — enumerate certificate-transparency names.",
        "2. dns_lookup(domain, record_type='A'), then 'MX' and 'TXT' — map web/mail "
        "infrastructure.",
        "3. email_security(domain) — SPF include chain, DMARC policy, DKIM selectors.",
        "4. whois_lookup(domain) — registrar, dates, name servers, published contacts.",
        "5. For each interesting subdomain/IP returned, chain the matching atomic "
        "tool (dns_lookup, ip_geo, ip_ports, ip_bgp, http_fingerprint) and store the "
        "indicator with source=<tool> before linking it to the parent domain.",
        "6. If lookalike/typosquat risk matters, run domain_permutations(domain).",
        "7. Finish with suggest_pivots(), get_investigation_graph(), then "
        "generate_report() with the same case. Report only evidence returned by "
        "tools; label guesses as unverified.",
    ])


def ip_enrichment(ip: str = "") -> str:
    """Workflow prompt: enrich one public IP, end to end."""
    target = str(ip or "").strip() or "<ask the user for the public IP>"
    return "\n".join([
        f"Enrich the public IP {target} using atomic tools, recording each "
        "finding with add_entity(case='default') as it arrives.",
        "1. ip_bgp(ip) — announced prefix, origin ASN and holder (RIPEstat).",
        "2. ip_geo(ip) — geolocation, ISP/org and proxy/hosting flags.",
        "3. ip_ports(ip) — Shodan InternetDB ports/CPEs/CVEs (full record when a "
        "Shodan key is configured server-side; check starling_status first).",
        "4. ip_reverse_dns(ip) and ip_rdap(ip) — PTR name and registration/abuse "
        "contacts.",
        "5. add_entity for the IP and every hostname/org returned; "
        "link_entities(ip -> hostname/org) with the tool name as source.",
        "6. ip_rdap/ip_geo flags that look like hosting/CDN should be noted, not "
        "over-claimed. Finish with suggest_pivots() and generate_report().",
    ])


def robin_handoff(indicator: str = "") -> str:
    """Workflow prompt: merge a dark-web (Robin) indicator into Starling."""
    target = str(indicator or "").strip() or "<the indicator type and value from Robin>"
    return "\n".join([
        f"Hand off this indicator from another MCP server (e.g. Robin) into "
        f"Starling: {target}",
        "1. Call add_entity(entity_type, value, source='robin', "
        "confidence=<only what Robin's evidence supports>, case='default') — "
        "store the indicator verbatim; do not embellish it.",
        "2. Pick ONE matching clearnet atomic tool by indicator type "
        "(domain->dns_lookup/email_security, ip->ip_bgp/ip_geo/ip_ports, "
        "email->email_validate/email_gravatar, username->github_osint) and run it.",
        "3. add_entity every new indicator the tool returns, with source set to "
        "that tool, in the same case.",
        "4. link_entities(robin indicator -> each new entity) so provenance from "
        "both servers stays attached to the same nodes.",
        "5. Close with suggest_pivots(), export_graph(format='mermaid'), and "
        "generate_report() in that case. Keep dark-web claims attributed to "
        "their source; Starling itself never contacts .onion addresses.",
    ])


PROMPTS = [
    ("domain_triage", domain_triage,
     "Passive domain triage workflow: crt.sh, DNS, email security, WHOIS, "
     "graph recording and reporting."),
    ("ip_enrichment", ip_enrichment,
     "Public-IP enrichment workflow: BGP prefix, geolocation, ports, rDNS and "
     "RDAP, recorded into the entity graph."),
    ("robin_handoff", robin_handoff,
     "Merge an indicator returned by an external dark-web MCP server (e.g. "
     "Robin) into Starling's graph and corroborate it on the clearnet."),
]


def _prompt_arguments(func):
    arguments = []
    for pname, param in inspect.signature(func).parameters.items():
        if pname in ("self", "cls") or param.kind in (
                param.VAR_POSITIONAL, param.VAR_KEYWORD):
            continue
        arguments.append({
            "name": pname,
            "description": pname,
            "required": param.default is inspect.Parameter.empty,
        })
    return arguments


def prompt_catalog():
    return [
        {"name": name, "description": desc, "arguments": _prompt_arguments(func)}
        for name, func, desc in PROMPTS
    ]


def run_prompt(name, arguments):
    """Render a registered prompt by name, converting errors to [error] text."""
    return dispatch_prompt(name, arguments, transport="python").text


def run_tool(name, arguments):
    """Dispatch a tool by name, converting exceptions into readable errors."""
    return dispatch_tool(name, arguments, transport="python").text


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
    try:
        return FastMCP(SERVER_NAME, version=SERVER_VERSION)
    except TypeError:
        # FastMCP v1 accepts no ``version`` keyword (MCPServer v2 does); the
        # server name alone is enough — the reported version is cosmetic.
        return FastMCP(SERVER_NAME)


class _SdkToolMetadata:
    """Bridge FastMCP's tool runner to Starling's unified dispatcher.

    Argument validation and schema generation deliberately live in server.py
    (``_schema_for`` / ``_validate_arguments``), not in a second Pydantic
    validation layer, so SDK and raw JSON-RPC clients see identical behavior.
    """

    output_schema = None

    async def call_fn_with_arg_validation(self, fn, fn_is_async, arguments,
                                          arguments_to_pass_directly=None):
        return fn(arguments or {})

    def convert_result(self, result):
        from mcp.types import CallToolResult, TextContent

        kwargs = {
            "content": [TextContent(type="text", text=result.text)],
            "isError": bool(result.is_error),
        }
        if result.structured is not None:
            kwargs["structuredContent"] = result.structured
        return CallToolResult(**kwargs)


def _sdk_tool_result(result):
    return _SdkToolMetadata().convert_result(result)


def _sdk_tool_wrapper(name):
    def wrapper(arguments):
        return dispatch_tool(name, arguments, transport="sdk")

    wrapper.__name__ = f"dispatch_{name}"
    return wrapper


def _sdk_prompt_wrapper(name):
    def wrapper(**kwargs):
        return dispatch_prompt(name, kwargs, transport="sdk").text

    wrapper.__name__ = f"prompt_{name}"
    return wrapper


def _register_sdk_tools(mcp):
    manager = getattr(mcp, "_tool_manager", None)
    if manager is not None and hasattr(manager, "add_tool"):
        for name, func, desc in TOOLS:
            tool = manager.add_tool(
                _sdk_tool_wrapper(name), name=name, description=desc)
            if tool is not None:
                tool.parameters = _schema_for(func)
                tool.fn_metadata = _SdkToolMetadata()
        if manager.get_tool is not None:
            original_call = manager.call_tool

            async def unified_call_tool(name, arguments, context=None,
                                        convert_result=False):
                if manager.get_tool(name) is None:
                    return _sdk_tool_result(
                        dispatch_tool(name, arguments, transport="sdk"))
                return await original_call(
                    name, arguments, context=context,
                    convert_result=convert_result)

            manager.call_tool = unified_call_tool
        return
    # Compatibility fallback for an older MCP SDK without ToolManager internals.
    for name, func, desc in TOOLS:
        def fallback(**kwargs):
            return dispatch_tool(name, kwargs, transport="sdk").text
        try:
            fallback.__signature__ = inspect.signature(func)
        except (TypeError, ValueError):
            pass
        mcp.tool(name=name, description=desc)(fallback)


def _register_sdk_prompts(mcp):
    manager = getattr(mcp, "_prompt_manager", None)
    if manager is not None and hasattr(manager, "add_prompt"):
        try:
            from mcp.server.fastmcp.prompts.base import Prompt
            from mcp.types import PromptArgument
        except ImportError:
            Prompt = None
            PromptArgument = None
        catalog = {entry["name"]: entry for entry in prompt_catalog()}
        for name, func, desc in PROMPTS:
            try:
                prompt = Prompt.from_function(
                    _sdk_prompt_wrapper(name), name=name, description=desc)
                prompt.arguments = [
                    PromptArgument(
                        name=arg["name"], description=arg["description"],
                        required=bool(arg["required"]))
                    for arg in catalog.get(name, {}).get("arguments", [])
                ]
                manager.add_prompt(prompt)
                continue
            except Exception:  # noqa: BLE001 - try the public decorator next
                pass
            try:
                mcp.prompt(name=name, description=desc)(
                    _sdk_prompt_wrapper(name))
            except Exception as exc:  # noqa: BLE001 - older SDKs may lack prompts
                sys.stderr.write(
                    f"[starling] prompt {name} not registered: "
                    f"{utils.redact_secrets(str(exc))}\n")
        return
    for name, func, desc in PROMPTS:
        try:
            mcp.prompt(name=name, description=desc)(
                _sdk_prompt_wrapper(name))
        except Exception as exc:  # noqa: BLE001 - older SDKs may lack prompts
            sys.stderr.write(
                f"[starling] prompt {name} not registered: "
                f"{utils.redact_secrets(str(exc))}\n")


def serve_fastmcp():
    mcp = _make_mcp_server()
    _register_sdk_tools(mcp)
    _register_sdk_prompts(mcp)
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
                "capabilities": {"tools": {"listChanged": False},
                                 "prompts": {"listChanged": False}},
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
            args = params.get("arguments")
            result = dispatch_tool(name, args, transport="jsonrpc")
            if is_notification:  # side effects only; no response per JSON-RPC
                continue
            send({"jsonrpc": "2.0", "id": req_id,
                  "result": _mcp_result_payload(result)})
        elif method == "prompts/list":
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {"prompts": prompt_catalog()}})
        elif method == "prompts/get":
            prompt_name = params.get("name", "")
            prompt_args = params.get("arguments")
            descriptions = {name: desc for name, _, desc in PROMPTS}
            result = dispatch_prompt(
                prompt_name, prompt_args, transport="jsonrpc")
            if prompt_name not in descriptions:
                if is_notification:
                    continue
                send({"jsonrpc": "2.0", "id": req_id,
                      "error": {"code": -32602,
                                "message": utils.redact_secrets(
                                    f"unknown prompt: {prompt_name}")}})
                continue
            if is_notification:
                continue
            send({"jsonrpc": "2.0", "id": req_id, "result": {
                "description": descriptions[prompt_name],
                "messages": [{"role": "user",
                              "content": {"type": "text",
                                          "text": result.text}}],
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
                  "error": {"code": -32601,
                            "message": utils.redact_secrets(
                                f"method not found: {method}")}})


def main(argv):
    try:  # keep Unicode tool output intact under a C/POSIX locale
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    modules_arg = parse_modules_arg(argv)
    if modules_arg is not None:
        selected = parse_modules_value(modules_arg)
        unknown = [tok.strip() for tok in str(modules_arg).split(",")
                   if tok.strip() and not _canonical_module(tok)]
        if unknown:
            sys.stderr.write(
                f"[starling] ignoring unknown module(s): {', '.join(unknown)} "
                f"(known: {', '.join(KNOWN_MODULES)})\n")
        # Mutate in place: tests/other holders of the TOOLS reference see it.
        TOOLS[:] = build_tools(selected)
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
    except Exception as exc:  # noqa: BLE001 - never die secret-blind: fall back
        sys.stderr.write(
            f"[starling] MCP SDK transport failed ({utils.redact_secrets(str(exc))}); "
            "using JSON-RPC stdio fallback\n")
        traceback.print_exc(file=sys.stderr)
        try:
            serve_jsonrpc()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
