# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Phase 2A automatic, sanitized observation capture.

This module is the single authority for:

* mapping registered tools to allowed observation sources and provider names;
* validating structured internal outcome metadata;
* fail-closed fallback classification of unannotated tool text;
* URL minimization and sanitization for persisted provenance;
* safe, rate-limited diagnostics and database-independent counters.

Automatic capture writes observations only. It never creates evidence,
assessments, links, or entities; promotion is always an explicit analyst
service call in :mod:`correlation`.
"""

from __future__ import annotations

import ipaddress
import math
import re
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import unquote, urlsplit

import correlation
import evidence

OUTCOMES = (
    "success",
    "empty",
    "not_found",
    "transient_error",
    "incomplete",
    "error",
)
PROMOTABLE_OUTCOMES = ("success", "empty", "not_found")
ASSERTED_OUTCOME = "asserted"

RETENTION_DAYS = {
    "success": 90,
    "empty": 90,
    "not_found": 90,
    "transient_error": 30,
    "incomplete": 30,
    "error": 30,
}

_FIXED_URLS = {
    "crt.sh": "https://crt.sh/",
    "ip_geo": "http://ip-api.com/",
    "shodan_internetdb": "https://internetdb.shodan.io/",
    "shodan": "https://api.shodan.io/",
    "ripestat": "https://stat.ripe.net/",
    "rdap": "https://rdap.org/",
    "gravatar": "https://gravatar.com/",
    "github_osint": "https://api.github.com/",
    "hibp": "https://haveibeenpwned.com/",
    "wayback": "https://web.archive.org/",
    "duckduckgo": "https://duckduckgo.com/",
    "virustotal": "https://www.virustotal.com/",
}


def _entry(
    tool: str,
    *,
    capture: bool = True,
    source_key: str = "",
    sources: Mapping[str, str] | None = None,
    provider: str = "",
    query_fields: Sequence[str] = (),
    url_policy: str = "none",
    url_field: str = "",
    literal_path: str = "",
    provider_scoped: bool = False,
    disabled_reason: str = "",
    classifier: str = "",
) -> dict[str, Any]:
    if capture:
        if sources is None:
            sources = {source_key: provider}
        allowed = tuple(sources.keys())
    else:
        sources = {}
        allowed = ()
    return {
        "tool": tool,
        "capture": bool(capture),
        "disabled_reason": disabled_reason,
        "allowed_source_keys": allowed,
        "providers": dict(sources),
        "query_fields": tuple(query_fields),
        "url_policy": url_policy if capture else "none",
        "url_field": url_field,
        "literal_path": literal_path,
        "provider_scoped": bool(provider_scoped),
        "classifier": classifier or tool,
    }


# The registry is the sole authority for attribution. Provider names, allowed
# source keys, query-field allowlists and URL policy never come from tool
# metadata or user arguments.
REGISTRY: dict[str, dict[str, Any]] = {
    "crt_subdomains": _entry(
        "crt_subdomains", source_key="crt.sh",
        provider="crt.sh certificate transparency logs",
        query_fields=("domain", "include_apex"), url_policy="fixed",
        classifier="crt_subdomains",
    ),
    "dns_lookup": _entry(
        "dns_lookup", source_key="dns", provider="DNS resolver",
        query_fields=("domain", "record_type"), classifier="dns_lookup",
    ),
    "whois_lookup": _entry(
        "whois_lookup", source_key="whois_lookup", provider="WHOIS registration service",
        query_fields=("domain",), classifier="whois_lookup",
    ),
    "email_security": _entry(
        "email_security", source_key="dns", provider="DNS resolver (mail TXT records)",
        query_fields=("domain",), classifier="email_security",
    ),
    "domain_permutations": _entry(
        "domain_permutations", capture=False,
        disabled_reason="local_derivation_and_mixed_dns",
    ),
    "ip_geo": _entry(
        "ip_geo", source_key="ip_geo", provider="ip-api.com public IP geolocation",
        query_fields=("ip",), url_policy="fixed", classifier="ip_geo",
    ),
    "ip_ports": _entry(
        "ip_ports",
        sources={
            "shodan_internetdb": "Shodan InternetDB",
            "shodan": "Shodan API",
        },
        query_fields=("ip",), url_policy="fixed",
        provider_scoped=True, classifier="ip_ports",
    ),
    "ip_reverse_dns": _entry(
        "ip_reverse_dns", source_key="dns", provider="DNS resolver (PTR records)",
        query_fields=("ip",), classifier="ip_reverse_dns",
    ),
    "ip_rdap": _entry(
        "ip_rdap", source_key="rdap", provider="RDAP bootstrap service",
        query_fields=("ip",), url_policy="fixed", classifier="ip_rdap",
    ),
    "ip_bgp": _entry(
        "ip_bgp", source_key="ripestat", provider="RIPEstat routing registry",
        query_fields=("ip",), url_policy="fixed", classifier="ip_bgp",
    ),
    "virustotal_lookup": _entry(
        "virustotal_lookup", source_key="virustotal", provider="VirusTotal API",
        query_fields=("indicator",), url_policy="fixed", classifier="virustotal_lookup",
    ),
    "email_validate": _entry(
        "email_validate", source_key="dns", provider="DNS resolver (MX/A records)",
        query_fields=("email",), classifier="email_validate",
    ),
    "email_gravatar": _entry(
        "email_gravatar", source_key="gravatar", provider="Gravatar public profile service",
        query_fields=("email",), url_policy="fixed", classifier="email_gravatar",
    ),
    "username_search": _entry(
        "username_search",
        sources={
            "username_enumeration": "Sherlock/Maigret username enumeration",
            "username_probe": "Direct username HTTP probe",
        },
        query_fields=("username",), classifier="username_search",
    ),
    "username_variants": _entry(
        "username_variants", capture=False, disabled_reason="local_derivation",
    ),
    "github_osint": _entry(
        "github_osint", source_key="github_osint", provider="GitHub public REST API",
        query_fields=("username",), url_policy="fixed", classifier="github_osint",
    ),
    "hibp_lookup": _entry(
        "hibp_lookup", source_key="hibp", provider="Have I Been Pwned breach API",
        query_fields=("email",), url_policy="fixed", classifier="hibp_lookup",
    ),
    "http_fingerprint": _entry(
        "http_fingerprint", source_key="http_fingerprint",
        provider="Direct target HTTP fingerprint",
        query_fields=("url",), url_policy="origin", url_field="url",
        classifier="http_fingerprint",
    ),
    "page_metadata": _entry(
        "page_metadata", source_key="http_page",
        provider="Direct target HTTP page fetch",
        query_fields=("url",), url_policy="origin", url_field="url",
        classifier="page_metadata",
    ),
    "robots_txt": _entry(
        "robots_txt", source_key="robots_txt",
        provider="Direct target robots.txt fetch",
        query_fields=("url",), url_policy="literal_path", url_field="url",
        literal_path="/robots.txt", classifier="robots_txt",
    ),
    "web_search": _entry(
        "web_search", source_key="duckduckgo", provider="DuckDuckGo search",
        query_fields=("query", "max_results"), url_policy="fixed",
        classifier="web_search",
    ),
    "wayback_urls": _entry(
        "wayback_urls", source_key="wayback", provider="Internet Archive Wayback CDX",
        query_fields=("domain", "limit"), url_policy="fixed",
        classifier="wayback_urls",
    ),
}

_DISABLED_TOOLS = {
    "add_entity": "correlation_service",
    "link_entities": "correlation_service",
    "list_entities": "correlation_service",
    "get_investigation_graph": "correlation_service",
    "generate_report": "correlation_service",
    "suggest_pivots": "correlation_service",
    "export_graph": "correlation_service",
    "cache_stats": "core_status",
    "starling_status": "core_status",
}
for _tool_name, _why in _DISABLED_TOOLS.items():
    REGISTRY[_tool_name] = _entry(
        _tool_name, capture=False, disabled_reason=_why,
    )


class TaggedText(str):
    """Visible tool text carrying private, registry-validated metadata."""

    capture_metadata: tuple[dict[str, Any], ...]

    def __new__(cls, value: Any,
                metadata: Iterable[Mapping[str, Any]] = ()) -> "TaggedText":
        obj = super().__new__(cls, str(value))
        copied: list[dict[str, Any]] = []
        for item in metadata:
            if isinstance(item, Mapping):
                copied.append(dict(item))
            else:
                copied.append({"__invalid__": item})
        obj.capture_metadata = tuple(copied)
        return obj


def annotate(text: Any, *, source_key: str, outcome: str,
             complete: bool = True, reason_code: str = "",
             raw_output: str | None = None) -> TaggedText:
    """Attach one structured observation metadata entry to tool output."""
    entry: dict[str, Any] = {
        "source_key": source_key,
        "outcome": outcome,
        "complete": bool(complete),
        "reason_code": reason_code,
    }
    if raw_output is not None:
        entry["raw_output"] = raw_output
    return TaggedText(text, (entry,))


def annotate_entries(text: Any,
                     entries: Iterable[Mapping[str, Any]]) -> TaggedText:
    """Attach provider-scoped metadata entries (used by ip_ports)."""
    return TaggedText(text, entries)


def extract_metadata(result: Any) -> Any:
    """Return raw metadata from the original result object, if any."""
    return getattr(result, "capture_metadata", None)


class MetadataError(ValueError):
    """Metadata failed registry validation; capture must be rejected."""

    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


_METADATA_KEYS = {
    "source_key", "outcome", "complete", "reason_code", "raw_output",
}
_REASON_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SAFE_ERROR_TYPES = {
    "RuntimeError", "ValueError", "TypeError", "KeyError", "AttributeError",
    "OSError", "IOError", "Exception", "Error", "SanitizationError",
    "MetadataError", "DatabaseError", "InterfaceError", "OperationalError",
    "IntegrityError", "ProgrammingError", "DataError", "InternalError",
    "NotSupportedError",
}
_TRANSIENT_MARKERS = (
    "timed out", "timeout", "http 429", "rate limit", "rate-limit",
    "ratelimit", "servfail", "nonameservers", "try again later",
    "retry later", "temporarily unavailable", "upstream failure",
    "connection reset", "connection refused", "connection error",
    "connecterror", "readerror", "writeerror", "pool timeout",
    "probe incomplete", "failed transiently", "transient",
)
_HTTP_5XX_RE = re.compile(r"\bhttp\s+5\d{2}\b", re.IGNORECASE)


def _safe_error_type(name: Any) -> str:
    text = str(name or "")
    return text if text in _SAFE_ERROR_TYPES else "Error"


def exception_outcome(exc: Any) -> str:
    """Classify an exception as transient or general without storing text."""
    name = type(exc).__name__
    if name.startswith(("Timeout", "Connect", "Read", "Write", "Pool")):
        return "transient_error"
    text = str(exc).lower()
    if any(marker in text for marker in _TRANSIENT_MARKERS):
        return "transient_error"
    if _HTTP_5XX_RE.search(text):
        return "transient_error"
    return "error"


def _is_error_text(text: str) -> bool:
    return str(text or "").startswith("[error]")


def _nonerror_source_key(entry: Mapping[str, Any], text: str) -> str | None:
    """Resolve a single provider only where the tool has one allowed source."""
    keys = entry["allowed_source_keys"]
    if len(keys) == 1:
        return str(keys[0])
    if entry["tool"] == "username_search":
        lower = text.lower()
        method = ""
        if ("via http probe" in lower or "(http probe)" in lower
                or "http probe" in lower or "username probe" in lower
                or "direct username" in lower):
            method = "username_probe"
        elif ("sherlock/maigret" in lower or "via sherlock" in lower
              or "via maigret" in lower or "username enumeration" in lower):
            method = "username_enumeration"
        return method or None
    return None


def _base_fallback(tool: str, text: str) -> dict[str, Any] | None:
    """Return ``{outcome, reason_code}`` for explicit tested patterns only."""
    stripped = text.strip()
    lower = stripped.lower()
    if not stripped:
        return None

    if tool in ("dns_lookup", "email_validate", "ip_reverse_dns"):
        if tool == "dns_lookup":
            if ": nxdomain" in lower or lower.endswith("nxdomain"):
                return {"outcome": "not_found", "reason_code": "dns_nxdomain"}
            if ": noanswer" in lower or ": no records" in lower:
                return {"outcome": "empty", "reason_code": "dns_noanswer"}
            if re.search(r":\s*\d+\s+record\(s\)", stripped, re.IGNORECASE):
                return {"outcome": "success", "reason_code": "dns_records"}
        elif tool == "email_validate":
            if "nxdomain" in lower:
                return {"outcome": "not_found", "reason_code": "email_domain_nxdomain"}
            if "no mx/a records" in lower:
                return {"outcome": "empty", "reason_code": "email_no_mail_records"}
            if "deliverable:" in lower or "- mx:" in lower or "- a fallback:" in lower:
                return {"outcome": "success", "reason_code": "email_dns_records"}
        else:
            if "no ptr record" in lower:
                return {"outcome": "empty", "reason_code": "ptr_no_records"}
            if lower.startswith("ptr "):
                return {"outcome": "success", "reason_code": "ptr_records"}

    if tool == "crt_subdomains":
        if "crt.sh subdomains for" in lower:
            return {"outcome": "success", "reason_code": "ct_names"}
        if ("no subdomains found" in lower
                or "no certificate-transparency names found" in lower):
            return {"outcome": "empty", "reason_code": "ct_no_names"}

    if tool == "whois_lookup":
        if lower.startswith("whois "):
            if "\n- " in stripped:
                return {"outcome": "success", "reason_code": "whois_fields"}
            return {"outcome": "error", "reason_code": "whois_ambiguous_empty"}

    if tool == "email_security":
        if lower.startswith("email security for "):
            if "spf: present" in lower or "dmarc: present" in lower or "dkim: present" in lower:
                return {"outcome": "success", "reason_code": "mail_security_records"}
            # All-missing output cannot distinguish "no mail" from a domain
            # that does not exist or publishes no TXT data; fail closed.
            return {"outcome": "error", "reason_code": "mail_security_ambiguous_missing"}

    if tool == "ip_geo":
        if "no geolocation data for" in lower:
            return {"outcome": "not_found", "reason_code": "ip_geo_not_found"}
        if lower.startswith("ip ") and "- location:" in lower:
            return {"outcome": "success", "reason_code": "ip_geo_record"}

    if tool == "ip_ports":
        # Combined output from two providers is never split by text parsing.
        if "shodan internetdb has no observations" in lower:
            if "shodan full api" in lower:
                return None
            return {"outcome": "empty", "reason_code": "internetdb_no_observations"}
        if (lower.startswith("shodan internetdb ")
                and "- shodan full record:" not in lower
                and "shodan full api" not in lower):
            return {"outcome": "success", "reason_code": "internetdb_observations"}
        return None

    if tool == "ip_rdap":
        if "no rdap record for" in lower:
            return {"outcome": "not_found", "reason_code": "rdap_no_record"}
        if lower.startswith("rdap "):
            return {"outcome": "success", "reason_code": "rdap_record"}

    if tool == "ip_bgp":
        if "no ripestat bgp data" in lower:
            return {"outcome": "empty", "reason_code": "bgp_no_data"}
        if lower.startswith("bgp "):
            if "ripestat returned no prefix/asn data" in lower:
                return {"outcome": "empty", "reason_code": "bgp_empty"}
            return {"outcome": "success", "reason_code": "bgp_record"}

    if tool == "virustotal_lookup":
        if "no virustotal report" in lower:
            return {"outcome": "not_found", "reason_code": "vt_no_report"}
        if lower.startswith("virustotal ") and "no summary fields" not in lower:
            return {"outcome": "success", "reason_code": "vt_report"}
        if "virustotal returned no summary fields" in lower:
            return {"outcome": "empty", "reason_code": "vt_no_fields"}

    if tool == "email_gravatar":
        if "no gravatar profile for" in lower:
            return {"outcome": "empty", "reason_code": "gravatar_absent"}
        if lower.startswith("gravatar profile for "):
            return {"outcome": "success", "reason_code": "gravatar_profile"}

    if tool == "username_search":
        if "no profile found for" in lower:
            return {"outcome": "empty", "reason_code": "username_no_profiles"}
        if lower.startswith("profiles for '"):
            if "coverage incomplete" in lower:
                return {"outcome": "incomplete", "reason_code": "username_probe_partial"}
            return {"outcome": "success", "reason_code": "username_profiles"}
        return None

    if tool == "github_osint":
        if "no public github profile" in lower:
            return {"outcome": "not_found", "reason_code": "github_profile_absent"}
        if lower.startswith("github @"):
            return {"outcome": "success", "reason_code": "github_profile"}

    if tool == "hibp_lookup":
        if "no hibp breach records" in lower:
            return {"outcome": "empty", "reason_code": "hibp_no_breaches"}
        if lower.startswith("hibp breaches for "):
            return {"outcome": "success", "reason_code": "hibp_breaches"}

    if tool == "http_fingerprint":
        if lower.startswith("http fingerprint ") and "- status:" in lower:
            return {"outcome": "success", "reason_code": "http_fingerprint_response"}

    if tool == "page_metadata":
        if lower.startswith("page metadata ") and "- status:" in lower:
            return {"outcome": "success", "reason_code": "http_page_metadata"}

    if tool == "robots_txt":
        if "robots.txt" in lower and (": http 404" in lower or ": http 410" in lower):
            return {"outcome": "not_found", "reason_code": "robots_not_found"}
        if lower.startswith("robots.txt "):
            return {"outcome": "success", "reason_code": "robots_rules"}

    if tool == "web_search":
        if lower.startswith("no results for "):
            return {"outcome": "empty", "reason_code": "search_no_results"}
        if lower.startswith("search ") and " result(s)" in lower:
            return {"outcome": "success", "reason_code": "search_results"}

    if tool == "wayback_urls":
        if "no archived urls found for" in lower:
            return {"outcome": "empty", "reason_code": "wayback_no_urls"}
        if lower.startswith("wayback urls for "):
            return {"outcome": "success", "reason_code": "wayback_urls"}

    return None


def classify_text(tool_name: str, text: str,
                  entry: Mapping[str, Any] | None = None) -> list[dict[str, Any]] | None:
    """Classify unannotated tool text fail-closed; None means skip capture."""
    entry = entry or REGISTRY.get(tool_name)
    if not entry or not entry.get("capture"):
        return None
    stripped = str(text or "")
    if _is_error_text(stripped):
        # Provider-specific/multi-source failures are only captured through
        # structured metadata; text cannot safely attribute them.
        if entry.get("provider_scoped"):
            return None
        source_key = _nonerror_source_key(entry, stripped)
        if not source_key:
            return None
        lower = stripped.lower()
        if "incomplete" in lower:
            outcome = "incomplete"
            complete = False
            reason = "backup_incomplete"
        elif (any(marker in lower for marker in _TRANSIENT_MARKERS)
              or _HTTP_5XX_RE.search(lower)):
            outcome = "transient_error"
            complete = False
            reason = "backup_transient_error"
        else:
            outcome = "error"
            complete = True
            reason = "backup_error"
        return [{
            "source_key": source_key,
            "outcome": outcome,
            "complete": complete,
            "reason_code": reason,
        }]

    base = _base_fallback(tool_name, stripped)
    if not base:
        return None
    source_key = _nonerror_source_key(entry, stripped)
    if not source_key:
        return None
    outcome = base["outcome"]
    complete = outcome != "incomplete"
    if outcome == "incomplete":
        complete = False
    return [{
        "source_key": source_key,
        "outcome": outcome,
        "complete": complete,
        "reason_code": base["reason_code"],
    }]


# --------------------------------------------------------------------------- #
# URL sanitization
# --------------------------------------------------------------------------- #
_EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b")
_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\b")
_JWT_RE = re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_HEX_SEGMENT_RE = re.compile(r"(?i)^[0-9a-f]{16,}$")
_PERSONAL_MARKERS = (
    "token", "secret", "password", "passwd", "session", "sessid", "sid",
    "api_key", "apikey", "auth", "bearer", "jwt", "credential", "signature",
    "email", "e-mail", "user", "username", "account", "profile",
)


def _path_has_personal_data(path: str) -> bool:
    if not path or len(path) > 256 or path.count("/") > 12:
        return True
    if "@" in path or "\\" in path:
        return True
    decoded = unquote(path)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        return True
    if "@" in decoded or "\\" in decoded:
        return True
    if _EMAIL_RE.search(decoded) or _UUID_RE.search(decoded) or _JWT_RE.search(decoded):
        return True
    for segment in decoded.split("/"):
        if not segment:
            continue
        if segment in (".", ".."):
            return True
        if len(segment) > 64:
            return True
        if not re.fullmatch(r"[A-Za-z0-9._~-]+", segment):
            return True
        if _HEX_SEGMENT_RE.fullmatch(segment):
            return True
        lower = segment.lower()
        if any(marker in lower for marker in _PERSONAL_MARKERS):
            return True
        if len(segment) >= 24:
            counts = Counter(segment)
            entropy = -sum((count / len(segment)) * math.log2(count / len(segment))
                           for count in counts.values())
            if entropy >= 3.6:
                return True
        if len(segment) >= 16 and any(ch.isalpha() for ch in segment) \
                and any(ch.isdigit() for ch in segment):
            return True
    return False


def _origin_for(url: str) -> tuple[str, str] | None:
    """Return ``(origin, netloc)`` with userinfo/query/fragment removed."""
    text = str(url or "").strip()
    if (not text or len(text) > 2048 or "\\" in text
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)):
        return None
    try:
        parsed = urlsplit(text)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not hostname:
        return None
    host = hostname.strip().rstrip(".").lower()
    if not host or any(ch.isspace() for ch in host):
        return None
    if ":" in host:
        # IPv6 literals are already ASCII; do not run them through IDNA.
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError:
            return None
        host = f"[{host}]"
    else:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    netloc = host
    if port is not None and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)):
        if port < 1 or port > 65535:
            return None
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}", netloc


def sanitize_url(value: Any, policy: str = "origin",
                 literal_path: str = "") -> str | None:
    """Return a minimized safe URL or None; never falls back to raw input.

    Policies:
      origin        origin only (``scheme://host[:port]/``)
      literal_path  origin plus a registry-fixed literal path
      safe_path     origin plus a path only if it passes the conservative
                    personal-data/entropy allowlist
    """
    origin = _origin_for(str(value or ""))
    if origin is None:
        return None
    base = origin[0] + "/"
    if policy == "safe_path":
        try:
            parsed = urlsplit(str(value).strip())
        except ValueError:
            return base
        path = parsed.path or ""
        if not path or path == "/" or _path_has_personal_data(path):
            return base
        return origin[0] + path
    if policy == "literal_path":
        path = str(literal_path or "")
        if not path.startswith("/") or path.startswith("//") or "?" in path \
                or "#" in path or ".." in path:
            return base
        if _path_has_personal_data(path):
            return base
        return origin[0] + path
    return base


# --------------------------------------------------------------------------- #
# Diagnostics: counters + rate-limited stderr + safe audit events
# --------------------------------------------------------------------------- #
_DIAG_LOCK = threading.Lock()
_STDERR_LOCK = threading.Lock()
_DIAG: dict[str, Any] = {
    "attempts": 0,
    "persisted_calls": 0,
    "persisted_observations": 0,
    "skipped": 0,
    "failures": 0,
    "failure_stages": {},
    "skip_reasons": {},
    "suppressed_stderr": 0,
    "stderr_emitted": 0,
    "last_failure_at": None,
    "last_error_type": "",
    "last_reason_code": "",
}
_STDERR_WINDOW_SECONDS = 60.0
_STDERR_PER_KEY_LIMIT = 1
_STDERR_GLOBAL_LIMIT = 20
_STDERR_STATE: dict[str, Any] = {
    "window_start": 0.0,
    "global_count": 0,
    "keys": {},
    "suppressed": 0,
}


def _safe_token(value: Any, fallback: str = "unknown") -> str:
    text = str(value or "")
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", text):
        return text
    return fallback


def _safe_reason(value: Any, fallback: str = "unspecified") -> str:
    text = str(value or "")
    if _REASON_RE.fullmatch(text):
        return text
    return fallback


def _emit_stderr(tool: str, stage: str, reason: str,
                 outcome: str = "", source_key: str = "",
                 error_type: str = "", action: str = "capture_failed") -> None:
    now = time.monotonic()
    tool_tok = _safe_token(tool)
    stage_tok = _safe_token(stage, "unknown")
    reason_tok = _safe_reason(reason)
    outcome_tok = outcome if outcome in OUTCOMES else ""
    source_tok = _safe_reason(source_key, "") if source_key else ""
    error_tok = _safe_error_type(error_type) if error_type else ""
    key = f"{tool_tok}|{stage_tok}|{reason_tok}"
    suppressed_now = 0
    emit = False
    with _STDERR_LOCK:
        if now - float(_STDERR_STATE["window_start"]) >= _STDERR_WINDOW_SECONDS:
            _STDERR_STATE["window_start"] = now
            _STDERR_STATE["global_count"] = 0
            _STDERR_STATE["keys"] = {}
        if _STDERR_STATE["global_count"] < _STDERR_GLOBAL_LIMIT:
            count = int(_STDERR_STATE["keys"].get(key, 0))
            if count < _STDERR_PER_KEY_LIMIT:
                _STDERR_STATE["keys"][key] = count + 1
                _STDERR_STATE["global_count"] += 1
                emit = True
                suppressed_now = int(_STDERR_STATE["suppressed"])
                _STDERR_STATE["suppressed"] = 0
            else:
                _STDERR_STATE["suppressed"] += 1
        else:
            _STDERR_STATE["suppressed"] += 1
    if not emit:
        with _DIAG_LOCK:
            _DIAG["suppressed_stderr"] += 1
        return
    fields = [
        f"event={action}",
        f"tool={tool_tok}",
        f"stage={stage_tok}",
        f"reason={reason_tok}",
    ]
    if outcome_tok:
        fields.append(f"outcome={outcome_tok}")
    if source_tok:
        fields.append(f"source_key={source_tok}")
    if error_tok:
        fields.append(f"error_type={error_tok}")
    if suppressed_now:
        fields.append(f"suppressed_since_last={suppressed_now}")
    try:
        sys.stderr.write("[starling-capture] " + " ".join(fields) + "\n")
    except Exception:  # noqa: BLE001 - diagnostics must never break dispatch
        return
    with _DIAG_LOCK:
        _DIAG["stderr_emitted"] += 1
        _DIAG["suppressed_stderr"] += suppressed_now


def _now():
    return datetime.now(timezone.utc)


def _utc_stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expiry_for(outcome: str, now: datetime) -> str:
    days = RETENTION_DAYS.get(outcome, 30)
    return _utc_stamp(now + timedelta(days=days))


def _audit_safe(action: str, tool: str, outcome: str, detail: dict[str, Any]) -> None:
    try:
        correlation.audit_event(
            action, case_name="default", tool_name=_safe_token(tool),
            target_type="capture", target_id=_safe_token(tool),
            outcome=outcome, detail=detail,
        )
    except Exception:  # noqa: BLE001 - diagnostics are best effort
        pass


def _record_skip(tool: str, reason: str, *, stage: str = "metadata",
                 audit: bool = False) -> None:
    reason_tok = _safe_reason(reason, "unknown_outcome")
    with _DIAG_LOCK:
        _DIAG["skipped"] += 1
        skips = _DIAG["skip_reasons"]
        assert isinstance(skips, dict)
        skips[reason_tok] = int(skips.get(reason_tok, 0)) + 1
    if audit:
        safe_detail = {"stage": _safe_token(stage, "metadata"),
                       "reason": reason_tok}
        _audit_safe("observation.capture_skipped", tool, "skipped", safe_detail)
        _emit_stderr(tool, stage, reason_tok, action="capture_skipped")


def _record_failure(tool: str, stage: str, reason: str,
                    error_type: str = "") -> None:
    stage_tok = _safe_token(stage, "unknown")
    reason_tok = _safe_reason(reason, "capture_failed")
    err_tok = _safe_error_type(error_type) if error_type else ""
    with _DIAG_LOCK:
        _DIAG["failures"] += 1
        stages = _DIAG["failure_stages"]
        assert isinstance(stages, dict)
        stages[stage_tok] = int(stages.get(stage_tok, 0)) + 1
        _DIAG["last_failure_at"] = _utc_stamp(_now())
        _DIAG["last_error_type"] = err_tok
        _DIAG["last_reason_code"] = reason_tok
    detail = {
        "stage": stage_tok,
        "reason": reason_tok,
    }
    if err_tok:
        detail["error_type"] = err_tok
    _audit_safe("observation.capture_failed", tool, "failed", detail)
    _emit_stderr(tool, stage_tok, reason_tok, error_type=err_tok,
                 action="capture_failed")


def diagnostics() -> dict[str, Any]:
    """Return a thread-safe snapshot of capture counters and last failure."""
    with _DIAG_LOCK:
        out = {
            "attempts": _DIAG["attempts"],
            "attempted": _DIAG["attempts"],
            "persisted": _DIAG["persisted_observations"],
            "persisted_calls": _DIAG["persisted_calls"],
            "persisted_observations": _DIAG["persisted_observations"],
            "skipped": _DIAG["skipped"],
            "failures": _DIAG["failures"],
            "failure_stages": dict(_DIAG["failure_stages"]),
            "skip_reasons": dict(_DIAG["skip_reasons"]),
            "suppressed_stderr": _DIAG["suppressed_stderr"],
            "stderr_emitted": _DIAG["stderr_emitted"],
            "last_failure_at": _DIAG["last_failure_at"],
            "last_error_type": _DIAG["last_error_type"],
            "last_reason_code": _DIAG["last_reason_code"],
        }
    return out


def reset_diagnostics() -> None:
    """Reset in-process counters and stderr rate-limit state (tests/admin)."""
    with _DIAG_LOCK:
        _DIAG.update({
            "attempts": 0,
            "persisted_calls": 0,
            "persisted_observations": 0,
            "skipped": 0,
            "failures": 0,
            "failure_stages": {},
            "skip_reasons": {},
            "suppressed_stderr": 0,
            "stderr_emitted": 0,
            "last_failure_at": None,
            "last_error_type": "",
            "last_reason_code": "",
        })
    with _STDERR_LOCK:
        _STDERR_STATE.update({
            "window_start": 0.0,
            "global_count": 0,
            "keys": {},
            "suppressed": 0,
        })


# --------------------------------------------------------------------------- #
# Validation, URL/query minimization and capture orchestration
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CaptureReport:
    attempted: bool
    committed: tuple[dict[str, str], ...] = ()
    skipped_reason: str = ""
    failure_stage: str = ""
    failure_reason: str = ""
    error_type: str = ""

    def audit_detail(self) -> dict[str, Any]:
        detail: dict[str, Any] = {}
        if self.committed:
            entries = [
                {"observation_id": item["observation_id"],
                 "source_key": item["source_key"],
                 "outcome": item["outcome"]}
                for item in self.committed
            ]
            if len(entries) == 1:
                detail["observation_id"] = entries[0]["observation_id"]
                detail["source_key"] = entries[0]["source_key"]
                detail["observation_outcome"] = entries[0]["outcome"]
            else:
                detail["observations"] = entries
                detail["observation_outcomes"] = [
                    item["outcome"] for item in entries]
        elif self.failure_reason:
            failure = {
                "stage": _safe_token(self.failure_stage, "unknown"),
                "reason": _safe_reason(self.failure_reason),
            }
            if self.error_type:
                failure["error_type"] = _safe_error_type(self.error_type)
            detail["capture_failure"] = failure
        elif self.skipped_reason and self.skipped_reason not in (
                "disabled", "unregistered_tool"):
            detail["capture_skipped"] = _safe_reason(self.skipped_reason)
        return detail


def _validate_metadata(entry: Mapping[str, Any],
                       raw_metadata: Any,
                       text: str) -> list[dict[str, Any]]:
    if not isinstance(raw_metadata, (tuple, list)) or not raw_metadata:
        raise MetadataError("metadata_invalid")
    allowed = entry["allowed_source_keys"]
    max_entries = 2 if entry.get("provider_scoped") else 1
    if len(raw_metadata) > max_entries:
        raise MetadataError("metadata_invalid")
    validated: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_metadata:
        if not isinstance(raw, Mapping):
            raise MetadataError("metadata_invalid")
        keys = set(raw.keys())
        if not keys.issubset(_METADATA_KEYS):
            raise MetadataError("metadata_invalid")
        if "source_key" not in raw or "outcome" not in raw:
            raise MetadataError("metadata_invalid")
        source_key = raw.get("source_key")
        if not isinstance(source_key, str) or source_key not in allowed:
            raise MetadataError("source_not_allowed")
        if source_key in seen:
            raise MetadataError("duplicate_source")
        seen.add(source_key)
        outcome = raw.get("outcome")
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise MetadataError("invalid_outcome")
        complete = raw.get("complete", True)
        if not isinstance(complete, bool):
            raise MetadataError("metadata_invalid")
        if not complete and outcome in PROMOTABLE_OUTCOMES:
            raise MetadataError("inconsistent_completeness")
        if complete and outcome == "incomplete":
            raise MetadataError("inconsistent_completeness")
        if outcome == "incomplete" and complete:
            raise MetadataError("inconsistent_completeness")
        reason_code = raw.get("reason_code", "")
        if not isinstance(reason_code, str) or (
                reason_code and not _REASON_RE.fullmatch(reason_code)):
            raise MetadataError("metadata_invalid")
        item: dict[str, Any] = {
            "source_key": source_key,
            "outcome": outcome,
            "complete": complete,
            "reason_code": reason_code or "unspecified",
        }
        if "raw_output" in raw:
            if not entry.get("provider_scoped"):
                raise MetadataError("metadata_invalid")
            raw_output = raw.get("raw_output")
            if not isinstance(raw_output, str):
                raise MetadataError("metadata_invalid")
            item["raw_output"] = raw_output
        elif entry.get("provider_scoped"):
            raise MetadataError("metadata_invalid")
        validated.append(item)
    if entry.get("provider_scoped") and len(validated) != len(seen):
        raise MetadataError("duplicate_source")
    if (len(validated) == 1
            and not entry.get("provider_scoped")
            and _is_error_text(text)
            and validated[0]["outcome"] in PROMOTABLE_OUTCOMES + ("incomplete",)):
        raise MetadataError("metadata_inconsistent")
    return validated


def _sanitize_query_value(field: str, value: Any,
                          entry: Mapping[str, Any]) -> tuple[bool, Any]:
    url_field = entry.get("url_field") or ""
    is_url_field = bool(url_field) and field == url_field
    candidate = value
    if is_url_field and isinstance(value, str):
        # Direct-target tools prepend https:// when no scheme was supplied.
        if "://" not in value.strip():
            candidate = "https://" + value.strip()
    if isinstance(candidate, str):
        looks_url = bool(re.match(
            r"^[A-Za-z][A-Za-z0-9+.-]*://", candidate.strip()))
    else:
        looks_url = False
    if is_url_field or looks_url:
        policy = "literal_path" if (
            is_url_field and entry.get("url_policy") == "literal_path"
        ) else "origin"
        safe = sanitize_url(
            candidate, policy=policy,
            literal_path=entry.get("literal_path", "") if is_url_field else "",
        )
        if safe is None:
            return False, None
        return True, safe
    if isinstance(value, str):
        return True, evidence.sanitize_text(value)
    return True, value


def _source_url_for(entry: Mapping[str, Any], source_key: str,
                    query_args: Mapping[str, Any]) -> str:
    policy = entry.get("url_policy", "none")
    if policy == "fixed":
        fixed = _FIXED_URLS.get(source_key, "")
        if not fixed:
            return ""
        return sanitize_url(fixed, policy="origin") or ""
    if policy in ("origin", "literal_path"):
        field = entry.get("url_field") or ""
        value = query_args.get(field)
        if not isinstance(value, str):
            return ""
        if policy == "literal_path":
            return sanitize_url(
                value, policy="literal_path",
                literal_path=entry.get("literal_path", ""),
            ) or ""
        return sanitize_url(value, policy="origin") or ""
    return ""


def _build_observations(entry: Mapping[str, Any], arguments: Mapping[str, Any],
                        redacted_text: str,
                        classified: list[dict[str, Any]]) -> list[dict[str, Any]]:
    query_args: dict[str, Any] = {}
    for field in entry["query_fields"]:
        if field not in arguments:
            continue
        ok, safe = _sanitize_query_value(str(field), arguments[field], entry)
        if ok:
            query_args[field] = safe
    primary_field = entry["query_fields"][0] if entry["query_fields"] else ""
    primary = query_args.get(primary_field, "")
    query = "" if primary is None else str(primary)
    now = _now()
    observed_at = _utc_stamp(now)
    observations: list[dict[str, Any]] = []
    for item in classified:
        source_key = str(item["source_key"])
        raw_output = item.get("raw_output", redacted_text)
        if entry.get("provider_scoped") and "raw_output" not in item:
            # Fail closed instead of attributing combined public text.
            raise MetadataError("metadata_invalid")
        outcome = str(item["outcome"])
        observations.append({
            "case_name": "default",
            "tool_name": entry["tool"],
            "provider": entry["providers"][source_key],
            "source_key": source_key,
            "origin": "tool",
            "query": query,
            "query_args": query_args,
            "raw_output": raw_output,
            "outcome": outcome,
            "source_url": _source_url_for(entry, source_key, query_args),
            "observed_at": observed_at,
            "expires_at": _expiry_for(outcome, now),
        })
    return observations


def _correlation_failure(report: Any) -> CaptureReport:
    ok = bool(getattr(report, "ok", False))
    if ok:
        return CaptureReport(attempted=True)
    error_type = _safe_error_type(getattr(report, "error_type", ""))
    stage = _safe_token(getattr(report, "error_stage", "storage"), "storage")
    reason = _safe_reason(getattr(report, "reason", "storage_failed"))
    return CaptureReport(
        attempted=True, failure_stage=stage, failure_reason=reason,
        error_type=error_type,
    )


def observe_tool_result(tool_name: str, result: Any, redacted_text: str,
                        arguments: Mapping[str, Any] | None = None) -> CaptureReport:
    """Best-effort observation capture after tool execution.

    Never raises and never changes caller-visible tool output. Returns a
    report whose committed IDs exist only after a successful commit.
    """
    entry = REGISTRY.get(str(tool_name or ""))
    if not entry:
        _record_skip(str(tool_name or ""), "unregistered_tool")
        return CaptureReport(attempted=False, skipped_reason="unregistered_tool")
    if not entry.get("capture"):
        _record_skip(str(tool_name), "disabled")
        return CaptureReport(attempted=False, skipped_reason="disabled")
    with _DIAG_LOCK:
        _DIAG["attempts"] += 1

    args = dict(arguments) if isinstance(arguments, Mapping) else {}
    text = str(redacted_text or "")
    raw_metadata = extract_metadata(result)
    try:
        if raw_metadata is None:
            try:
                classified = classify_text(entry["tool"], text, entry)
            except Exception as exc:  # noqa: BLE001 - fail closed
                _record_failure(entry["tool"], "classification",
                                "classifier_error", type(exc).__name__)
                return CaptureReport(
                    attempted=True, failure_stage="classification",
                    failure_reason="classifier_error",
                    error_type=type(exc).__name__,
                )
            if not classified:
                _record_skip(entry["tool"], "unknown_outcome",
                             stage="classification", audit=True)
                return CaptureReport(attempted=True,
                                     skipped_reason="unknown_outcome")
        else:
            try:
                classified = _validate_metadata(entry, raw_metadata, text)
            except MetadataError as exc:
                _record_failure(entry["tool"], "metadata",
                                exc.reason_code, "MetadataError")
                return CaptureReport(
                    attempted=True, failure_stage="metadata",
                    failure_reason=exc.reason_code,
                    error_type="MetadataError",
                )
            if not classified:
                _record_failure(entry["tool"], "metadata",
                                "metadata_invalid", "MetadataError")
                return CaptureReport(
                    attempted=True, failure_stage="metadata",
                    failure_reason="metadata_invalid",
                    error_type="MetadataError",
                )
        try:
            specs = _build_observations(entry, args, text, classified)
        except MetadataError as exc:
            _record_failure(entry["tool"], "metadata",
                            exc.reason_code, "MetadataError")
            return CaptureReport(
                attempted=True, failure_stage="metadata",
                failure_reason=exc.reason_code, error_type="MetadataError",
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            _record_failure(entry["tool"], "classification",
                            "observation_build_failed", type(exc).__name__)
            return CaptureReport(
                attempted=True, failure_stage="classification",
                failure_reason="observation_build_failed",
                error_type=type(exc).__name__,
            )
        try:
            result_report = correlation.capture_observations(specs)
        except Exception as exc:  # noqa: BLE001 - never break dispatch
            err_name = type(exc).__name__
            _record_failure(entry["tool"], "storage",
                            "storage_failed", err_name)
            return CaptureReport(
                attempted=True, failure_stage="storage",
                failure_reason="storage_failed", error_type=err_name,
            )
        if not bool(getattr(result_report, "ok", False)):
            failure = _correlation_failure(result_report)
            _record_failure(entry["tool"], failure.failure_stage,
                            failure.failure_reason, failure.error_type)
            return failure
        ids = tuple(getattr(result_report, "observation_ids", ()) or ())
        if len(ids) != len(specs):
            # Never claim an observation ID without a matching committed row.
            _record_failure(entry["tool"], "storage",
                            "commit_count_mismatch", "RuntimeError")
            return CaptureReport(
                attempted=True, failure_stage="storage",
                failure_reason="commit_count_mismatch",
                error_type="RuntimeError",
            )
        committed = tuple({
            "observation_id": str(ids[index]),
            "source_key": str(specs[index]["source_key"]),
            "outcome": str(specs[index]["outcome"]),
        } for index in range(len(ids)))
        with _DIAG_LOCK:
            _DIAG["persisted_calls"] += 1
            _DIAG["persisted_observations"] += len(committed)
        return CaptureReport(attempted=True, committed=committed)
    except Exception as exc:  # noqa: BLE001 - absolute best-effort boundary
        err_name = type(exc).__name__
        _record_failure(entry["tool"], "unexpected", "unexpected_error",
                        err_name)
        return CaptureReport(
            attempted=True, failure_stage="unexpected",
            failure_reason="unexpected_error", error_type=err_name,
        )


def observe_tool_exception(tool_name: str, redacted_text: str,
                           arguments: Mapping[str, Any] | None = None,
                           exception: BaseException | None = None) -> CaptureReport:
    """Capture a dispatch-level exception as a direct, non-promotable error."""
    entry = REGISTRY.get(str(tool_name or ""))
    if not entry:
        _record_skip(str(tool_name or ""), "unregistered_tool")
        return CaptureReport(attempted=False, skipped_reason="unregistered_tool")
    if not entry.get("capture"):
        _record_skip(str(tool_name), "disabled")
        return CaptureReport(attempted=False, skipped_reason="disabled")
    with _DIAG_LOCK:
        _DIAG["attempts"] += 1
    allowed = entry["allowed_source_keys"]
    if entry.get("provider_scoped") or len(allowed) != 1:
        _record_skip(entry["tool"], "unattributable_source",
                     stage="classification", audit=True)
        return CaptureReport(attempted=True, skipped_reason="unattributable_source")
    outcome = "error"
    if exception is not None:
        try:
            outcome = exception_outcome(exception)
        except Exception:  # noqa: BLE001 - fail closed to non-promotable error
            outcome = "error"
    try:
        specs = _build_observations(
            entry,
            dict(arguments) if isinstance(arguments, Mapping) else {},
            str(redacted_text or ""),
            [{
                "source_key": str(allowed[0]),
                "outcome": outcome,
                "complete": outcome != "transient_error",
                "reason_code": "tool_exception",
            }],
        )
        result_report = correlation.capture_observations(specs)
    except Exception as exc:  # noqa: BLE001 - never break dispatch
        err_name = type(exc).__name__
        _record_failure(entry["tool"], "storage", "storage_failed", err_name)
        return CaptureReport(
            attempted=True, failure_stage="storage",
            failure_reason="storage_failed", error_type=err_name,
        )
    if not bool(getattr(result_report, "ok", False)):
        failure = _correlation_failure(result_report)
        _record_failure(entry["tool"], failure.failure_stage,
                        failure.failure_reason, failure.error_type)
        return failure
    ids = tuple(getattr(result_report, "observation_ids", ()) or ())
    if len(ids) != 1:
        _record_failure(entry["tool"], "storage",
                        "commit_count_mismatch", "RuntimeError")
        return CaptureReport(
            attempted=True, failure_stage="storage",
            failure_reason="commit_count_mismatch",
            error_type="RuntimeError",
        )
    committed = ({"observation_id": str(ids[0]),
                  "source_key": str(specs[0]["source_key"]),
                  "outcome": outcome},)
    with _DIAG_LOCK:
        _DIAG["persisted_calls"] += 1
        _DIAG["persisted_observations"] += 1
    return CaptureReport(attempted=True, committed=committed)


def capture_summary_for_tool(tool_name: str) -> dict[str, Any]:
    """Registry lookup helper used by tests/diagnostics (safe, read-only copy)."""
    entry = REGISTRY.get(str(tool_name or ""))
    if not entry:
        return {"registered": False}
    return {
        "registered": True,
        "capture": bool(entry["capture"]),
        "allowed_source_keys": tuple(entry["allowed_source_keys"]),
        "providers": dict(entry["providers"]),
        "disabled_reason": entry["disabled_reason"],
        "query_fields": tuple(entry["query_fields"]),
    }
