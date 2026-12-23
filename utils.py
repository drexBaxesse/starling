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
import threading
import time
from urllib.parse import quote, urlparse

try:  # optional; a regex fallback is used when BeautifulSoup is absent
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None  # type: ignore[misc, assignment]

def _env_int(primary, legacy, default):
    """Read an integer setting, accepting the legacy OSINT_* name too."""
    raw = os.environ.get(primary) or os.environ.get(legacy)
    try:
        return int(raw) if raw is not None else int(default)
    except (TypeError, ValueError):
        return int(default)


MAX_CHARS = _env_int("STARLING_MAX_CHARS", "OSINT_MAX_CHARS", 3500)
DEFAULT_LIST_CAP = _env_int("STARLING_LIST_CAP", "OSINT_LIST_CAP", 100)

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))

# --------------------------------------------------------------------------- #
# Optional API-key secrets (zero-leak by design)
# --------------------------------------------------------------------------- #
# Starling is 100% functional with no API keys. Keys, when configured, are
# read server-side only -- from the environment (``STARLING_<SERVICE>_KEY``),
# from a Docker/systemd-style file secret (``STARLING_<SERVICE>_KEY_FILE``),
# or from a project ``.env`` file used as a fallback for names that are not
# already set in the environment. Secret *values* are never accepted as tool
# parameters, never returned by any tool, and are scrubbed from every output
# (see ``redact_secrets`` / ``finalize``) before they can reach the model or
# the SQLite cache.

_SERVICE_ALIASES = {
    "SHODAN": "SHODAN",
    "VT": "VT",
    "VIRUSTOTAL": "VT",
    "VIRUS_TOTAL": "VT",
    "GITHUB": "GITHUB",
    "GH": "GITHUB",
    "HIBP": "HIBP",
    "HAVEIBEENPWNED": "HIBP",
    "HAVE_I_BEEN_PWNED": "HIBP",
    "SECURITYTRAILS": "SECURITYTRAILS",
    "SECURITY_TRAILS": "SECURITYTRAILS",
}
# Canonical service id -> every env-var suffix that may hold its key.
_SERVICE_ENV_SUFFIXES = {
    "SHODAN": ("SHODAN",),
    "VT": ("VT", "VIRUSTOTAL"),
    "GITHUB": ("GITHUB",),
    "HIBP": ("HIBP", "HAVEIBEENPWNED"),
    "SECURITYTRAILS": ("SECURITYTRAILS",),
}
KNOWN_SERVICES = tuple(_SERVICE_ENV_SUFFIXES)


def _canonical_service(service):
    text = str(service or "").strip().upper().replace("-", "_")
    if text.startswith("STARLING_"):
        text = text[len("STARLING_"):]
    if text.endswith("_KEY_FILE"):
        text = text[: -len("_KEY_FILE")]
    elif text.endswith("_KEY"):
        text = text[: -len("_KEY")]
    return _SERVICE_ALIASES.get(text, text)


def _parse_dotenv(path):
    """Parse a ``KEY=value`` dotenv file with zero dependencies.

    Blank lines and ``#`` comments are ignored, an optional ``export ``
    prefix is accepted, and matching single/double quotes around a value are
    stripped. Malformed lines are skipped rather than raising.
    """
    values = {}
    try:
        with open(path, encoding="utf-8-sig") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        elif " #" in value:  # trailing comment on an unquoted value
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def _read_secret_file(path):
    try:
        with open(os.path.expanduser(str(path)), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


class Secrets:
    """Server-side-only access to optional API keys.

    ``environ`` defaults to the live ``os.environ`` mapping, so keys set by
    the MCP client at launch (or injected via ``{env:VAR}`` / ``{file:path}``
    client config) are honoured. Keys not present in the environment fall
    back to ``STARLING_<SERVICE>_KEY_FILE`` file secrets and finally to the
    project ``.env`` file (``<PROJECT_DIR>/.env`` unless overridden).
    """

    def __init__(self, environ=None, dotenv_path=None, env_file=None,
                 project_dir=None):
        self._environ = os.environ if environ is None else environ
        if dotenv_path or env_file:
            self.dotenv_path = os.path.abspath(
                os.path.expanduser(str(dotenv_path or env_file)))
        elif project_dir:
            self.dotenv_path = os.path.join(
                os.path.abspath(os.path.expanduser(str(project_dir))), ".env")
        else:
            override = (self._environ.get("STARLING_ENV_FILE")
                        or self._environ.get("STARLING_DOTENV"))
            if override:
                self.dotenv_path = os.path.abspath(os.path.expanduser(str(override)))
            else:
                # Resolved through the module global so tests/tools can point
                # utils.PROJECT_DIR at a fixture directory.
                self.dotenv_path = os.path.join(
                    globals().get("PROJECT_DIR", PROJECT_DIR), ".env")
        self._dotenv = {}
        self._dotenv_stamp = None
        self.reload()

    # -- .env handling ---------------------------------------------------- #
    def _stamp(self):
        try:
            st = os.stat(self.dotenv_path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def reload(self):
        self._dotenv = _parse_dotenv(self.dotenv_path)
        self._dotenv_stamp = self._stamp()
        return self._dotenv

    def _refresh_dotenv(self):
        if self._stamp() != self._dotenv_stamp:
            self.reload()

    # -- lookup ----------------------------------------------------------- #
    def _env_names(self, canonical):
        suffixes = _SERVICE_ENV_SUFFIXES.get(canonical, (canonical,))
        return [f"STARLING_{suffix}_KEY" for suffix in suffixes]

    def _file_env_names(self, canonical):
        suffixes = _SERVICE_ENV_SUFFIXES.get(canonical, (canonical,))
        return [f"STARLING_{suffix}_KEY_FILE" for suffix in suffixes]

    def get(self, service, default=""):
        """Return the configured key for *service*, or *default*.

        Precedence: environment variable, ``*_KEY_FILE`` file secret, then
        the ``.env`` fallback (only consulted for names not already set in
        the environment).
        """
        canonical = _canonical_service(service)
        self._refresh_dotenv()
        for name in self._env_names(canonical):
            value = self._environ.get(name)
            if value is not None and str(value).strip():
                return str(value).strip()
        for name in self._file_env_names(canonical):
            path = self._environ.get(name) or self._dotenv.get(name)
            if path and str(path).strip():
                value = _read_secret_file(str(path).strip())
                if value:
                    return value
        for name in self._env_names(canonical):
            value = self._dotenv.get(name)
            if value is not None and str(value).strip():
                return str(value).strip()
        return default

    # Aliases kept deliberately forgiving for internal callers/tests.
    def get_key(self, service, default=""):
        return self.get(service, default)

    def has(self, service):
        return bool(self.get(service))

    def configured(self, service):
        return self.has(service)

    def __contains__(self, service):
        return self.has(service)

    def status(self):
        """Boolean configured/not-configured map. Never includes values.

        SecurityTrails is parsed/redacted for legacy compatibility but has no
        active integration, so it is not advertised in status maps.
        """
        out = {}
        for canonical in KNOWN_SERVICES:
            if canonical == "SECURITYTRAILS":
                continue
            out[canonical.lower()] = self.has(canonical)
        # Friendly long-form aliases point at the same boolean.
        out["virustotal"] = out.get("vt", False)
        out["haveibeenpwned"] = out.get("hibp", False)
        return out

    def configured_services(self):
        return [name for name, on in self.status().items() if on]

    def _values_for_redaction(self):
        """All distinct configured secret values (internal use only)."""
        self._refresh_dotenv()
        found = []
        for canonical in KNOWN_SERVICES:
            value = self.get(canonical)
            if value:
                found.append(value)
        for source in (self._environ, self._dotenv):
            try:
                items = source.items()
            except AttributeError:
                continue
            for name, value in items:
                if not (str(name).startswith("STARLING_")
                        and str(name).endswith("_KEY")):
                    continue
                if value is not None and str(value).strip():
                    found.append(str(value).strip())
            for name, value in items:
                if str(name).startswith("STARLING_") and str(name).endswith("_KEY_FILE"):
                    if value:
                        secret = _read_secret_file(str(value).strip())
                        if secret:
                            found.append(secret)
        seen, out = set(), []
        for value in found:
            if value not in seen:
                seen.add(value)
                out.append(value)
        return out


secrets = Secrets()
SECRET = secrets  # alias; values are internal-only, never tool output


def get_secret(service, default=""):
    """Return the server-side key for *service* (internal callers only)."""
    return secrets.get(service, default)


def has_secret(service):
    return secrets.has(service)


def secret_status():
    """Boolean configured/not-configured status for every integration."""
    return secrets.status()


_CREDENTIAL_PATTERNS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)([?&](?:key|api[_-]?key|apikey|access[_-]?token|token)=)"
                r"[^&\s\"',;\]\)}]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
                r"token|x-apikey|hibp-api-key)\b(\s*[:=]\s*)\"?"
                r"[^\s\"',;\]\)}]+"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\b(authorization)(\s*[:=]\s*)\"?(?:Bearer\s+)?"
                r"[^\s\"',;\]\)}]+"), r"\1\2[REDACTED]"),
)


def redact_secrets(text, secret_values=None):
    """Scrub configured secret values and credential patterns from *text*.

    Every distinct configured secret value (plus its URL-encoded form) and
    common ``api_key=`` / ``apikey=`` / ``token=`` / ``Bearer ...`` patterns
    are replaced with ``[REDACTED]``. Safe to apply to tool output, error
    strings and values destined for the SQLite cache.
    """
    out = "" if text is None else str(text)
    if secret_values is None:
        values = secrets._values_for_redaction()
    elif isinstance(secret_values, Secrets):
        values = secret_values._values_for_redaction()
    elif isinstance(secret_values, str):
        values = [secret_values]
    else:
        values = [str(v) for v in secret_values]
    for value in sorted((v for v in values if v and len(str(v)) >= 3),
                        key=lambda v: len(str(v)), reverse=True):
        value = str(value)
        out = out.replace(value, "[REDACTED]")
        encoded = quote(value, safe="")
        if encoded != value:
            out = out.replace(encoded, "[REDACTED]")
    for pattern, replacement in _CREDENTIAL_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sanitize_error_message(text):
    """Return *text* with any credential material scrubbed (for [error])."""
    return redact_secrets("" if text is None else str(text))


safe_error_text = sanitize_error_message


def sanitize_exception(exc, prefix=""):
    """Format an exception for an ``[error]`` string without leaking keys."""
    message = sanitize_error_message(f"{exc}")
    return f"{prefix}{message}" if prefix else message


class HostRateLimiter:
    """Lightweight per-host minimum-interval guard for public endpoints.

    Chained calls to rate-limited public APIs (crt.sh, DuckDuckGo, the
    Wayback CDX API, GitHub, RIPEstat, ...) are spaced by at least
    ``min_interval`` seconds per host. The slot is reserved under a lock and
    the sleep happens outside it, so concurrent probes for *different* hosts
    never block each other.
    """

    def __init__(self, min_interval=None, clock=None, sleep_func=None):
        if min_interval is None:
            raw_interval = os.environ.get("STARLING_MIN_INTERVAL")
            if raw_interval is None:
                raw_interval = os.environ.get("STARLING_RATE_INTERVAL")
            min_interval = _env_float("STARLING_MIN_INTERVAL", 0.35) \
                if raw_interval is not None else 0.35
            if raw_interval is not None:
                # _env_float above reads STARLING_MIN_INTERVAL; honour the
                # legacy RATE_INTERVAL name when only it is set.
                if os.environ.get("STARLING_MIN_INTERVAL") is None:
                    min_interval = _env_float("STARLING_RATE_INTERVAL", 0.35)
        try:
            self.min_interval = max(0.0, float(min_interval))
        except (TypeError, ValueError):
            self.min_interval = 0.35
        self._clock = clock or time.monotonic
        self._sleep = sleep_func or time.sleep
        self._lock = threading.Lock()
        self._next = {}

    @staticmethod
    def _host_key(host_or_url):
        text = str(host_or_url or "").strip()
        if "://" in text:
            host = urlparse(text).hostname or text
        else:
            host = text.split("/", 1)[0].split(":", 1)[0]
        return host.strip().lower().strip("[]")

    def wait(self, host_or_url):
        """Block until this host's next allowed slot; return seconds waited."""
        if self.min_interval <= 0:
            return 0.0
        host = self._host_key(host_or_url)
        if not host:
            return 0.0
        with self._lock:
            now = self._clock()
            scheduled = max(now, self._next.get(host, now))
            delay = scheduled - now
            self._next[host] = scheduled + self.min_interval
        if delay > 0:
            self._sleep(delay)
        return delay

    acquire = wait
    throttle = wait
    __call__ = wait

    def reset(self, host_or_url=None):
        with self._lock:
            if host_or_url is None:
                self._next.clear()
            else:
                self._next.pop(self._host_key(host_or_url), None)


def _env_float(name, default):
    raw = os.environ.get(name)
    try:
        return float(raw) if raw is not None else float(default)
    except (TypeError, ValueError):
        return float(default)


rate_limiter = HostRateLimiter()


def throttle(host_or_url):
    """Wait for the shared per-host rate-limit slot (see HostRateLimiter)."""
    return rate_limiter.wait(host_or_url)


def wait_for_rate_limit(host_or_url):
    return rate_limiter.wait(host_or_url)


rate_limit = throttle


def reset_rate_limiter(host_or_url=None):
    rate_limiter.reset(host_or_url)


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
    """Sanitize, redact any credential material, and truncate a response."""
    return truncate(redact_secrets(clean_text(text)), limit)


def error(message):
    """Format a concise, non-fatal error string suitable for an MCP tool."""
    return truncate("[error] " + redact_secrets(clean_text(message)))


def secure_file(path, mode=0o600):
    """Best-effort restrictive permissions for a sensitive local file."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


def secure_dir(path, mode=0o700):
    """Create a directory and apply restrictive permissions best-effort."""
    os.makedirs(path, mode=mode, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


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


_SENSITIVE_JSON_KEY = re.compile(
    r"(?i)^(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"x[-_]?api[-_]?key|hibp[-_]?api[-_]?key|x[-_]?functions[-_]?key|"
    r"api[-_]?key|apikey|key|access[-_]?token|refresh[-_]?token|"
    r"id[-_]?token|auth[-_]?token|token|password|passwd|pwd|secret|"
    r"client[-_]?secret|credential|credentials|session|session[-_]?id|"
    r"sessid|jwt|bearer|private[-_]?key|signature|sig|"
    r".*_(?:key|secret|token|password|passwd|cookie|credential|session)"
    r")$"
)


def _json_redact(value, depth=0):
    """Copy a JSON-compatible value with secret strings scrubbed."""
    if depth > 40:
        return "[TRUNCATED_DEPTH]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return str(value)
        return value
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            safe_key = redact_secrets(str(key))
            out[safe_key] = (
                "[REDACTED]"
                if _SENSITIVE_JSON_KEY.match(str(key).strip())
                else _json_redact(item, depth + 1)
            )
        return out
    if isinstance(value, (list, tuple)):
        return [_json_redact(item, depth + 1) for item in value]
    return redact_secrets(str(value))


def _json_dump(value, *, indent=None):
    kwargs = {"ensure_ascii": False, "default": str}
    if indent is None:
        kwargs["separators"] = (",", ":")
    else:
        kwargs["indent"] = indent
    try:
        text = json.dumps(value, **kwargs)
        text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        kwargs["ensure_ascii"] = True
        text = json.dumps(value, **kwargs)
    return redact_secrets(text)


def fmt_json(value, limit=None):
    """Serialize valid JSON, sanitizing secrets and capping its size safely.

    Unlike generic text truncation this never cuts a JSON document in half:
    when pretty output is too large it first tries compact encoding, then a
    compact ``{"truncated": true, "original_chars": ..., "preview": ...}``
    envelope whose preview is a properly escaped string prefix.
    """
    try:
        cap = max(2, int(MAX_CHARS if limit is None else limit))
    except (TypeError, ValueError):
        cap = max(2, MAX_CHARS)
    safe = _json_redact(value)
    pretty = _json_dump(safe, indent=2)
    if len(pretty) <= cap:
        return pretty
    compact = _json_dump(safe)
    if len(compact) <= cap:
        return compact

    def envelope(prefix):
        return _json_dump({
            "truncated": True,
            "original_chars": len(pretty),
            "preview": prefix,
        })

    if len(envelope("")) > cap:
        for fallback in ({"truncated": True}, {}):
            text = _json_dump(fallback)
            if len(text) <= cap:
                return text
        return "{}"
    lo, hi, best = 0, len(compact), 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if len(envelope(compact[:mid])) <= cap:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return envelope(compact[:best])


def section(title, body=""):
    """Small helper for consistent multi-line tool output."""
    title = redact_secrets(clean_text(title))
    body = redact_secrets(clean_text(body))
    if not body:
        return title
    return f"{title}\n{body}"
