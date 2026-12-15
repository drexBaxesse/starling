# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Output sanitizers and context-window protection helpers.

Every tool response should pass through :func:`finalize`, which strips markup,
collapses whitespace, and hard-caps the string to ``MAX_CHARS`` (default 3500).
"""

import html
import json
import os
import re

try:  # optional; a regex fallback is used when BeautifulSoup is absent
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None

def _env_int(primary, legacy, default):
    """Read an integer setting, accepting the legacy OSINT_* name too."""
    raw = os.environ.get(primary) or os.environ.get(legacy)
    try:
        return int(raw) if raw is not None else int(default)
    except (TypeError, ValueError):
        return int(default)


MAX_CHARS = _env_int("STARLING_MAX_CHARS", "OSINT_MAX_CHARS", 3500)
DEFAULT_LIST_CAP = _env_int("STARLING_LIST_CAP", "OSINT_LIST_CAP", 100)

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SCRIPT = re.compile(r"(?is)<(script|style|noscript|template)\b.*?</\1>")
_TAG = re.compile(r"(?s)</?[a-zA-Z][^>]*>")
_WS = re.compile(r"[ \t\r\f\v]+")
_UNICODE_WS = re.compile(r"[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")


def strip_html(value):
    """Return human-readable text from an HTML string (or the input as-is)."""
    if value is None:
        return ""
    text = str(value)
    if "<" not in text:
        return text
    try:
        if BeautifulSoup is not None:
            soup = BeautifulSoup(text, "html.parser")
            for tag in soup(["script", "style", "noscript", "template"]):
                tag.decompose()
            return soup.get_text(" ", strip=True)
    except Exception:
        pass
    text = _SCRIPT.sub(" ", text)
    text = _TAG.sub(" ", text)
    return html.unescape(text)


def clean_text(value):
    """Strip HTML, remove control characters, and normalize whitespace.

    Leading indentation is preserved on multi-line text so nested bullets in
    tool output survive sanitization; single-line values are fully stripped.
    """
    text = _CTRL.sub(" ", strip_html(value))
    text = _UNICODE_WS.sub(" ", text)
    raw_lines = text.splitlines()
    if len(raw_lines) <= 1:
        return _WS.sub(" ", text).strip()
    out = []
    for raw in raw_lines:
        raw = raw.replace("\t", "  ")
        stripped = raw.lstrip(" ")
        indent = " " * min(len(raw) - len(stripped), 8)
        body = _WS.sub(" ", stripped).strip()
        if body:
            out.append(indent + body)
        elif out and out[-1] != "":
            out.append("")
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


def truncate(text, limit=None):
    """Hard-cap *text* to *limit* characters with an explicit marker."""
    limit = MAX_CHARS if limit is None else int(limit)
    text = str(text)
    if len(text) <= limit:
        return text
    marker = "\n... [truncated]"
    if limit <= len(marker):
        return text[: max(0, limit)]
    return text[: limit - len(marker)] + marker


def finalize(text, limit=None):
    """Sanitize and truncate a tool response in one step."""
    return truncate(clean_text(text), limit)


def error(message):
    """Format a concise, non-fatal error string suitable for an MCP tool."""
    return truncate("[error] " + clean_text(message))


def project_path(value, default, base_dir):
    """Resolve an optional file path against the project, not the CWD.

    Relative paths supplied through the environment are anchored to the
    project directory so the server behaves the same no matter where it is
    launched from (background service, IDE, or a shell in another folder).
    """
    if not value:
        return os.path.abspath(default)
    path = os.path.expanduser(str(value))
    if not os.path.isabs(path):
        path = os.path.join(base_dir, path)
    return os.path.abspath(path)


def dedupe(items, key=None):
    """Order-preserving deduplication of a list.

    ``key`` may be a callable or a tuple/dict field name. Dict items without a
    key are deduplicated by their canonical JSON representation.
    """
    seen = set()
    out = []
    for item in items or []:
        if key is None:
            if isinstance(item, dict):
                marker = json.dumps(item, sort_keys=True, default=str)
            else:
                marker = str(item)
        elif callable(key):
            marker = key(item)
        elif isinstance(item, dict):
            marker = item.get(key)
        else:
            marker = getattr(item, key, item)
        if marker is None:  # nothing to compare; never collapse unrelated items
            out.append(item)
            continue
        try:
            hash(marker)
        except TypeError:
            marker = json.dumps(marker, sort_keys=True, default=str)
        if marker in seen:
            continue
        seen.add(marker)
        out.append(item)
    return out


def dedupe_dicts(rows, keys=None):
    """Deduplicate a list of dictionaries on *keys* (all keys by default)."""
    def marker(row):
        if keys:
            return tuple(str(row.get(k, "")) for k in keys)
        return json.dumps(row, sort_keys=True, default=str)
    return dedupe(rows, key=marker)


def cap_list(items, limit=DEFAULT_LIST_CAP):
    """Return at most *limit* items, preserving order."""
    items = list(items or [])
    return items[: max(0, int(limit))]


def fmt_json(value, limit=None):
    """Pretty-print JSON, then sanitize/truncate it for an LLM context."""
    try:
        text = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(value)
    return truncate(clean_text(text), limit)


def section(title, body=""):
    """Small helper for consistent multi-line tool output."""
    title = clean_text(title)
    body = clean_text(body)
    if not body:
        return title
    return f"{title}\n{body}"
