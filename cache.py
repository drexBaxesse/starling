# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""SQLite-backed response cache with TTL support.

The cache prevents duplicate API calls (and therefore rate-limit bans) across
tool invocations and MCP sessions. Values are JSON-serializable Python objects.
"""

import json
import os
import sqlite3
from contextlib import contextmanager
import threading
import time

import utils

_ROOT = os.path.dirname(os.path.abspath(__file__))
_DEFAULT = os.path.join(_ROOT, "data", "starling_cache.db")
DB_PATH = utils.project_path(
    os.environ.get("STARLING_CACHE_DB") or os.environ.get("OSINT_CACHE_DB"),
    _DEFAULT,
    _ROOT,
)
_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache(expires_at);
"""


def _connect():
    utils.secure_dir(os.path.dirname(os.path.abspath(DB_PATH)), 0o700)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(_SCHEMA)
    utils.secure_file(DB_PATH, 0o600)
    return conn


@contextmanager
def _session():
    """Yield a connection that is committed/rolled back and always closed."""
    conn = _connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _safe_key(key):
    return utils.redact_secrets(str(key))


def _redacted(value):
    """Deep-redact strings so secret values never reach starling_cache.db."""
    if isinstance(value, str):
        return utils.redact_secrets(value)
    if isinstance(value, dict):
        return {utils.redact_secrets(str(k)): _redacted(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(v) for v in value]
    return value


def get(key):
    """Return the cached value for *key*, or ``None`` if absent/expired."""
    value, _hit = _read(key)
    return value if _hit else None


def _read(key):
    """Return ``(value, hit)``; distinguishes a cached ``None`` from a miss."""
    key = _safe_key(key)
    now = time.time()
    try:
        with _LOCK:
            with _session() as conn:
                row = conn.execute(
                    "SELECT value, expires_at FROM cache WHERE key = ?", (key,)
                ).fetchone()
                if not row:
                    return None, False
                raw, expires_at = row
                if expires_at < now:
                    conn.execute("DELETE FROM cache WHERE key = ?", (key,))
                    return None, False
                return json.loads(raw), True
    except (sqlite3.Error, ValueError, TypeError):
        return None, False


def set(key, value, ttl=3600):
    """Store *value* under *key* for *ttl* seconds. Returns True on success."""
    key = _safe_key(key)
    value = _redacted(value)
    now = time.time()
    try:
        raw = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return False
    try:
        with _LOCK:
            with _session() as conn:
                conn.execute(
                    "INSERT INTO cache(key, value, expires_at, created_at) VALUES(?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
                    "expires_at=excluded.expires_at, created_at=excluded.created_at",
                    (key, raw, now + max(0, int(ttl)), now),
                )
        return True
    except sqlite3.Error:
        return False


def cached(key, ttl, producer):
    """Return ``(value, hit)``; call *producer* and cache on a miss.

    Producer exceptions are allowed to propagate so callers can format a
    concise error. ``producer`` must return a JSON-serializable object.
    """
    value, hit = _read(key)
    if hit:
        return value, True
    value = producer()
    set(key, value, ttl)
    return value, False


def purge_expired():
    """Delete expired rows; return the number removed."""
    try:
        with _LOCK:
            with _session() as conn:
                cur = conn.execute("DELETE FROM cache WHERE expires_at < ?", (time.time(),))
                return cur.rowcount or 0
    except sqlite3.Error:
        return 0


def stats():
    """Return cache statistics (total/live/expired and DB path)."""
    try:
        with _LOCK:
            with _session() as conn:
                now = time.time()
                total = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
                live = conn.execute(
                    "SELECT COUNT(*) FROM cache WHERE expires_at >= ?", (now,)
                ).fetchone()[0]
        return {
            "db": DB_PATH,
            "total": total,
            "live": live,
            "expired": total - live,
        }
    except sqlite3.Error as exc:
        return {"db": DB_PATH, "error": utils.redact_secrets(str(exc))}
