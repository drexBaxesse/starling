# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Phase 1A storage foundation: migrations, backups and fail-closed sanitization.

This module owns the versioned SQLite schema for the investigation store and
the safety-critical primitives that must run before anything reaches disk:

* explicit schema versions plus recorded migration checksums;
* verified, inventoried pre-migration backups with retention metadata;
* fail-closed persistence sanitization (credentials are never stored);
* source-independence policy metadata used by corroboration assessments.

It intentionally performs no outbound collection. Tool/transport integration
remains outside this module so Phase 1A can land without changing MCP behavior.
"""

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

import utils

try:  # POSIX only; Windows falls back to SQLite's own locking.
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = 3
SOURCE_POLICY_VERSION = 2
# Historical migration/policy versions remain available for migration paths.
_V1_SCHEMA_VERSION = 1
_V2_SCHEMA_VERSION = 2
_V1_POLICY_VERSION = 1
_V2_POLICY_VERSION = 2
SANITIZER_VERSION = "starling-p1a-1"

_OBSERVATION_LIMIT = 200_000
_CLAIM_LIMIT = 4_000
_RATIONALE_LIMIT = 4_000
_QUERY_ARGS_LIMIT = 20_000

_MIGRATION_LOCK = threading.RLock()
_BACKUP_LOCK = threading.RLock()


class SanitizationError(ValueError):
    """Raised when persistence sanitization cannot be completed safely."""


# --------------------------------------------------------------------------- #
# Fail-closed persistence sanitization
# --------------------------------------------------------------------------- #
_SENSITIVE_KEY = re.compile(
    r"(?i)^(?:"
    r"authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"x[-_]?api[-_]?key|hibp[-_]?api[-_]?key|x[-_]?functions[-_]?key|"
    r"api[-_]?key|apikey|key|access[-_]?token|refresh[-_]?token|"
    r"id[-_]?token|auth[-_]?token|token|password|passwd|pwd|secret|"
    r"client[-_]?secret|credential|credentials|session|session[-_]?id|"
    r"sessid|jwt|bearer|private[-_]?key|signature|sig|"
    r".*_(?:key|secret|token|password|passwd|cookie|credential|session)"
    r")$"
)

_HEADER_LINE = re.compile(
    r"(?im)^\s*(authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|hibp-api-key|x-functions-key|x-auth-token|"
    r"x-access-token)\s*:\s*.*$"
)
_JSON_SECRET = re.compile(
    r'(?i)("(?:authorization|proxy-authorization|cookie|set-cookie|'
    r'x-api-key|hibp-api-key|api[_-]?key|apikey|access[_-]?token|'
    r'refresh[_-]?token|token|password|passwd|secret|credential|session)"'
    r'\s*:\s*)"(?:\\.|[^"\\])*"'
)
_JSON_SECRET_SINGLE = re.compile(
    r"(?i)('(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|hibp-api-key|api[_-]?key|apikey|access[_-]?token|"
    r"refresh[_-]?token|token|password|passwd|secret|credential|session)'"
    r"\s*:\s*)'(?:\\.|[^'\\])*'"
)
_URL_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+(?::[^/\s@]*)?)@")
_BEARER_BASIC = re.compile(
    r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"
)
_ASSIGNED_SECRET = re.compile(
    r"(?i)([?&;,\s]|^)((?:api[_-]?key|apikey|access[_-]?token|"
    r"refresh[_-]?token|token|password|passwd|pwd|secret|auth|"
    r"authorization|session|sessionid|sessid|sid|cookie|signature|sig)=)"
    r"[^&\s\"',;\]\)}]+"
)


def _sanitize_text_impl(value, max_length=None):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SanitizationError("persistence value must be text")
    out = utils.redact_secrets(value)
    out = _HEADER_LINE.sub("[REDACTED_HEADER]", out)
    out = _JSON_SECRET.sub(r'\1"[REDACTED]"', out)
    out = _JSON_SECRET_SINGLE.sub(r"\1'[REDACTED]'", out)
    out = _URL_USERINFO.sub(r"\1[REDACTED]@", out)
    out = _BEARER_BASIC.sub(r"\1 [REDACTED]", out)
    out = _ASSIGNED_SECRET.sub(r"\1\2[REDACTED]", out)
    if max_length is not None and len(out) > int(max_length):
        limit = max(0, int(max_length))
        marker = "\n... [truncated]"
        if limit <= len(marker):
            out = out[:limit]
        else:
            out = out[: limit - len(marker)] + marker
    return out


def sanitize_text(value, max_length=None):
    """Sanitize text for persistence, failing closed on any error."""
    try:
        return _sanitize_text_impl(value, max_length=max_length)
    except SanitizationError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed, never fall back
        raise SanitizationError("persistence sanitization failed") from exc


def _sanitize_data_impl(value, depth=0):
    if depth > 20:
        raise SanitizationError("structured value nesting too deep")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise SanitizationError("non-finite number in persistence value")
        return value
    if isinstance(value, str):
        return _sanitize_text_impl(value, max_length=None)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            key_text = _sanitize_text_impl(str(key), max_length=None)
            if _SENSITIVE_KEY.match(str(key).strip()):
                out[key_text] = "[REDACTED]"
            else:
                out[key_text] = _sanitize_data_impl(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_data_impl(item, depth + 1) for item in value]
    raise SanitizationError("unsupported persistence value type")


def sanitize_data(value):
    """Recursively sanitize JSON-like data, stripping credential fields."""
    try:
        return _sanitize_data_impl(value)
    except SanitizationError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed
        raise SanitizationError("structured persistence sanitization failed") from exc


def sanitize_json(value, max_length=None):
    """Sanitize *value* and return compact JSON text (or raise)."""
    try:
        safe = sanitize_data(value)
        raw = json.dumps(safe, ensure_ascii=False, sort_keys=True, default=str)
        return sanitize_text(raw, max_length=max_length)
    except SanitizationError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed
        raise SanitizationError("JSON persistence sanitization failed") from exc


def sanitized_sha256(text):
    """Hash already-sanitized stored text; never hash an unredacted value."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Migration and backup helpers
# --------------------------------------------------------------------------- #
def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _table_exists(conn, name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _columns(conn, table):
    return [row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]


def _has_user_tables(conn):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%' LIMIT 1"
    ).fetchone()
    return row is not None


@contextmanager
def _file_lock(path):
    if fcntl is None:  # pragma: no cover - Windows fallback
        yield
        return
    lock_path = path + ".lock"
    utils.secure_file(lock_path, 0o600)
    fh = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def backup_dir_for(db_path):
    override = os.environ.get("STARLING_BACKUP_DIR")
    if override:
        path = os.path.abspath(os.path.expanduser(override))
    else:
        path = os.path.join(os.path.dirname(os.path.abspath(db_path)), "backups")
    utils.secure_dir(path, 0o700)
    return path


def _inventory_path(backup_dir):
    return os.path.join(backup_dir, "backup_inventory.json")


def _empty_inventory():
    return {"version": 1, "backups": []}


def _load_inventory_locked(backup_dir):
    path = _inventory_path(backup_dir)
    if not os.path.exists(path):
        return _empty_inventory()
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001 - corrupt inventory is fail-closed
        raise RuntimeError("backup inventory is unreadable or corrupt") from exc
    if not isinstance(data, dict) or not isinstance(data.get("backups"), list):
        raise RuntimeError("backup inventory has an invalid structure")
    return data


def _write_inventory_locked(backup_dir, data):
    path = _inventory_path(backup_dir)
    tmp = f"{path}.{uuid.uuid4().hex}.tmp"
    payload = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        utils.secure_file(tmp, 0o600)
        os.replace(tmp, path)
        utils.secure_file(path, 0o600)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


@contextmanager
def _inventory_guard(backup_dir):
    with _BACKUP_LOCK:
        with _file_lock(_inventory_path(backup_dir)):
            yield


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _create_backup(db_path, from_version, target_version):
    """Create a verified, standalone pre-migration backup + inventory entry."""
    backup_dir = backup_dir_for(db_path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    backup_id = "bak_" + uuid.uuid4().hex
    stem = os.path.splitext(os.path.basename(db_path))[0]
    backup_path = os.path.join(
        backup_dir, f"{stem}.pre-v{target_version}.{stamp}.{backup_id[-8:]}.db"
    )
    tmp_path = backup_path + ".tmp"
    source = sqlite3.connect(db_path, timeout=30)
    dest = sqlite3.connect(tmp_path)
    try:
        source.backup(dest)
        dest.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        try:
            dest.close()
        finally:
            source.close()
    try:
        check_conn = sqlite3.connect(tmp_path)
        try:
            result = check_conn.execute("PRAGMA integrity_check").fetchone()
        finally:
            check_conn.close()
        if not result or result[0] != "ok":
            raise RuntimeError("backup integrity check failed")
        with open(tmp_path, "rb") as fh:
            os.fsync(fh.fileno())
        utils.secure_file(tmp_path, 0o600)
        os.replace(tmp_path, backup_path)
        utils.secure_file(backup_path, 0o600)
        entry = {
            "id": backup_id,
            "database": os.path.abspath(db_path),
            "path": os.path.abspath(backup_path),
            "created_at": _utc_now(),
            "created_epoch": time.time(),
            "from_version": int(from_version),
            "target_version": int(target_version),
            "sensitivity": "pre_redaction_sensitive",
            "sensitivity_reason": (
                "Pre-migration backup may contain previously stored secrets; "
                "handle as sensitive local data."
            ),
            "status": "verified",
            "retention_status": "retained",
            "recoverable": True,
            "sha256": _sha256_file(backup_path),
            "size_bytes": os.path.getsize(backup_path),
        }
        with _inventory_guard(backup_dir):
            inventory = _load_inventory_locked(backup_dir)
            # Idempotency guard: never register an existing path twice.
            if not any(item.get("path") == entry["path"]
                       for item in inventory["backups"]):
                inventory["backups"].append(entry)
            _write_inventory_locked(backup_dir, inventory)
        return entry
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def _update_backup_entry(backup_path, **updates):
    backup_dir = os.path.dirname(os.path.abspath(backup_path))
    with _inventory_guard(backup_dir):
        inventory = _load_inventory_locked(backup_dir)
        changed = False
        for entry in inventory["backups"]:
            if entry.get("path") == os.path.abspath(backup_path):
                entry.update(updates)
                changed = True
                break
        if changed:
            _write_inventory_locked(backup_dir, inventory)


def get_backup_inventory(db_path=None):
    """Return a copy of the backup inventory for *db_path*'s backup dir."""
    if db_path is None:
        db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "data", "starling_entities.db")
    backup_dir = backup_dir_for(db_path)
    with _inventory_guard(backup_dir):
        return json.loads(json.dumps(_load_inventory_locked(backup_dir)))


def _best_effort_secure_delete(path):
    """Overwrite regular file bytes before unlink, then remove it.

    This is best-effort only: SSD wear levelling, copy-on-write filesystems and
    snapshots may retain old blocks. Operators must use encrypted storage for
    stronger guarantees (documented in SECURITY.md).
    """
    if not os.path.exists(path):
        return
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            remaining = size
            zero = b"\x00" * (1024 * 256)
            while remaining > 0:
                chunk = zero[: min(len(zero), remaining)]
                fh.write(chunk)
                remaining -= len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    os.remove(path)


def prune_backups(now_epoch=None, retention_days=None, max_keep=None,
                  db_path=None):
    """Prune only old surplus backups; never remove the last recoverable one."""
    if db_path is None:
        db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "data", "starling_entities.db")
    backup_dir = backup_dir_for(db_path)
    if now_epoch is None:
        now_epoch = time.time()
    if retention_days is None:
        try:
            retention_days = int(os.environ.get("STARLING_BACKUP_RETENTION_DAYS", "7"))
        except ValueError:
            retention_days = 7
    if max_keep is None:
        try:
            max_keep = int(os.environ.get("STARLING_BACKUP_MAX", "5"))
        except ValueError:
            max_keep = 5
    retention_days = max(0, int(retention_days))
    max_keep = max(1, int(max_keep))
    removed = []
    with _inventory_guard(backup_dir):
        inventory = _load_inventory_locked(backup_dir)
        entries = inventory["backups"]
        recoverable = [
            entry for entry in entries
            if entry.get("recoverable")
            and entry.get("status") in ("verified", "migration_succeeded")
            and os.path.exists(entry.get("path", ""))
        ]
        if len(recoverable) <= 1:
            return removed
        newest = sorted(
            entries,
            key=lambda e: (e.get("created_epoch", 0), e.get("created_at", "")),
            reverse=True,
        )[:max_keep]
        newest_ids = {entry.get("id") for entry in newest}
        cutoff = float(now_epoch) - retention_days * 86400
        for entry in entries:
            if entry.get("retention_status") in ("purged_best_effort", "purged"):
                continue
            if entry.get("id") in newest_ids:
                entry["retention_status"] = "retained_recent"
                continue
            if entry.get("status") == "migration_failed":
                entry["retention_status"] = "retained_failed_migration"
                continue
            if float(entry.get("created_epoch", 0)) >= cutoff:
                entry["retention_status"] = "retained_within_retention"
                continue
            current_recoverable = [
                item for item in entries
                if item.get("recoverable")
                and item.get("status") in ("verified", "migration_succeeded")
                and os.path.exists(item.get("path", ""))
            ]
            if len(current_recoverable) <= 1:
                entry["retention_status"] = "retained_only_recoverable"
                continue
            path = entry.get("path", "")
            try:
                _best_effort_secure_delete(path)
            except OSError as exc:
                entry["retention_status"] = "delete_failed"
                entry["retention_error"] = type(exc).__name__
                continue
            entry["recoverable"] = False
            entry["retention_status"] = "purged_best_effort"
            entry["purged_at"] = _utc_now()
            removed.append(entry.get("id"))
        _write_inventory_locked(backup_dir, inventory)
    return removed


# --------------------------------------------------------------------------- #
# Schema SQL
# --------------------------------------------------------------------------- #
_V1_ENTITIES_SQL = """
CREATE TABLE IF NOT EXISTS entities (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    type       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'manual',
    confidence TEXT NOT NULL DEFAULT 'unknown',
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    case_name  TEXT NOT NULL DEFAULT 'default',
    UNIQUE(case_name, type, value)
)
"""

_V1_LINKS_SQL = """
CREATE TABLE IF NOT EXISTS links (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation   TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(src_id, dst_id, relation)
)
"""

_V2_TABLE_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS source_policy (
        policy_version         INTEGER NOT NULL,
        source_key             TEXT NOT NULL,
        independence_group     TEXT NOT NULL,
        corroboration_eligible INTEGER NOT NULL
                               CHECK (corroboration_eligible IN (0, 1)),
        reviewed_at            TEXT NOT NULL,
        notes                  TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (policy_version, source_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS observations (
        observation_id    TEXT PRIMARY KEY,
        case_name         TEXT NOT NULL
                          REFERENCES investigations(case_name)
                          ON UPDATE CASCADE ON DELETE RESTRICT,
        tool_name         TEXT NOT NULL,
        provider          TEXT NOT NULL DEFAULT '',
        source_key        TEXT NOT NULL,
        origin            TEXT NOT NULL
                          CHECK (origin IN ('tool', 'manual', 'external')),
        query             TEXT NOT NULL,
        query_args_json   TEXT NOT NULL DEFAULT '{}',
        raw_output        TEXT NOT NULL,
        output_sha256     TEXT NOT NULL,
        output_truncated  INTEGER NOT NULL DEFAULT 0
                          CHECK (output_truncated IN (0, 1)),
        source_url        TEXT NOT NULL DEFAULT '',
        outcome           TEXT NOT NULL
                          CHECK (outcome IN (
                              'success', 'empty', 'not_found', 'asserted',
                              'transient_error', 'error'
                          )),
        sanitizer_version TEXT NOT NULL,
        observed_at       TEXT NOT NULL,
        collected_at      TEXT NOT NULL,
        expires_at        TEXT,
        created_at        TEXT NOT NULL,
        UNIQUE (observation_id, case_name)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence (
        evidence_id            TEXT PRIMARY KEY,
        case_name              TEXT NOT NULL
                               REFERENCES investigations(case_name)
                               ON UPDATE CASCADE ON DELETE RESTRICT,
        observation_id         TEXT,
        claim                  TEXT NOT NULL,
        claim_kind             TEXT NOT NULL
                               CHECK (claim_kind IN (
                                   'observation', 'assertion',
                                   'inference', 'hypothesis'
                               )),
        confidence             TEXT NOT NULL DEFAULT 'unknown'
                               CHECK (confidence IN (
                                   'unknown', 'low', 'medium', 'high'
                               )),
        confidence_rationale   TEXT NOT NULL DEFAULT '',
        supersedes_evidence_id TEXT,
        sanitizer_version      TEXT NOT NULL,
        created_at             TEXT NOT NULL,
        CHECK (
            claim_kind NOT IN ('observation', 'assertion')
            OR observation_id IS NOT NULL
        ),
        CHECK (
            supersedes_evidence_id IS NULL
            OR supersedes_evidence_id <> evidence_id
        ),
        UNIQUE (evidence_id, case_name),
        FOREIGN KEY (observation_id, case_name)
            REFERENCES observations(observation_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (supersedes_evidence_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entity_evidence (
        entity_id   INTEGER NOT NULL,
        evidence_id TEXT NOT NULL,
        case_name   TEXT NOT NULL,
        PRIMARY KEY (entity_id, evidence_id),
        FOREIGN KEY (entity_id, case_name)
            REFERENCES entities(id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (evidence_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS link_evidence (
        link_id     INTEGER NOT NULL,
        evidence_id TEXT NOT NULL,
        case_name   TEXT NOT NULL,
        PRIMARY KEY (link_id, evidence_id),
        FOREIGN KEY (link_id, case_name)
            REFERENCES links(id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (evidence_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_links (
        derived_id    TEXT NOT NULL,
        supporting_id TEXT NOT NULL,
        relation      TEXT NOT NULL
                      CHECK (relation IN ('supports', 'contradicts', 'context')),
        case_name     TEXT NOT NULL,
        PRIMARY KEY (derived_id, supporting_id, relation),
        CHECK (derived_id <> supporting_id),
        FOREIGN KEY (derived_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (supporting_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_assessments (
        assessment_id            TEXT PRIMARY KEY,
        case_name                TEXT NOT NULL,
        evidence_id              TEXT NOT NULL,
        status                   TEXT NOT NULL
                                 CHECK (status IN (
                                     'unverified', 'corroborated',
                                     'verified', 'disputed'
                                 )),
        rationale                TEXT NOT NULL DEFAULT '',
        policy_version           INTEGER NOT NULL,
        supersedes_assessment_id TEXT,
        created_at               TEXT NOT NULL,
        UNIQUE (assessment_id, case_name),
        CHECK (
            supersedes_assessment_id IS NULL
            OR supersedes_assessment_id <> assessment_id
        ),
        FOREIGN KEY (evidence_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (supersedes_assessment_id, case_name)
            REFERENCES evidence_assessments(assessment_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS assessment_sources (
        assessment_id          TEXT NOT NULL,
        supporting_evidence_id TEXT NOT NULL,
        independence_group     TEXT NOT NULL,
        case_name              TEXT NOT NULL,
        PRIMARY KEY (assessment_id, independence_group),
        FOREIGN KEY (assessment_id, case_name)
            REFERENCES evidence_assessments(assessment_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        FOREIGN KEY (supporting_evidence_id, case_name)
            REFERENCES evidence(evidence_id, case_name)
            ON UPDATE CASCADE ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entity_aliases (
        alias_id    INTEGER PRIMARY KEY AUTOINCREMENT,
        case_name   TEXT NOT NULL
                    REFERENCES investigations(case_name)
                    ON UPDATE CASCADE ON DELETE RESTRICT,
        entity_id   INTEGER NOT NULL,
        alias_type  TEXT NOT NULL,
        alias_value TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        UNIQUE (case_name, alias_type, alias_value),
        FOREIGN KEY (entity_id, case_name)
            REFERENCES entities(id, case_name)
            ON UPDATE CASCADE ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id          TEXT NOT NULL UNIQUE,
        created_at        TEXT NOT NULL,
        action            TEXT NOT NULL,
        case_name         TEXT NOT NULL DEFAULT '',
        tool_name         TEXT NOT NULL DEFAULT '',
        target_type       TEXT NOT NULL DEFAULT '',
        target_id         TEXT NOT NULL DEFAULT '',
        outcome           TEXT NOT NULL DEFAULT '',
        detail_json       TEXT NOT NULL DEFAULT '{}',
        sanitizer_version TEXT NOT NULL
    )
    """,
]

_V2_INDEX_STATEMENTS = [
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_id_case ON entities(id, case_name)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_links_id_case ON links(id, case_name)",
    "CREATE INDEX IF NOT EXISTS idx_observations_case ON observations(case_name)",
    "CREATE INDEX IF NOT EXISTS idx_observations_tool ON observations(tool_name)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_name)",
    "CREATE INDEX IF NOT EXISTS idx_evidence_observation ON evidence(observation_id)",
    "CREATE INDEX IF NOT EXISTS idx_assessments_case ON evidence_assessments(case_name)",
    "CREATE INDEX IF NOT EXISTS idx_assessments_evidence ON evidence_assessments(evidence_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action)",
    "CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_log(case_name)",
]

_V2_OBSERVATION_GUARDS = [
    """
    CREATE TRIGGER IF NOT EXISTS observations_no_update
    BEFORE UPDATE ON observations
    BEGIN
        SELECT RAISE(ABORT, 'observations are immutable; create a new observation');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS observations_no_delete
    BEFORE DELETE ON observations
    BEGIN
        SELECT RAISE(ABORT, 'observations cannot be deleted; create a corrective record');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_no_update
    BEFORE UPDATE ON evidence
    BEGIN
        SELECT RAISE(ABORT, 'evidence is immutable; append a corrective record');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_no_delete
    BEFORE DELETE ON evidence
    BEGIN
        SELECT RAISE(ABORT, 'evidence cannot be deleted; append a corrective record');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_assessments_no_update
    BEFORE UPDATE ON evidence_assessments
    BEGIN
        SELECT RAISE(ABORT, 'assessments are immutable; append a superseding assessment');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_assessments_no_delete
    BEFORE DELETE ON evidence_assessments
    BEGIN
        SELECT RAISE(ABORT, 'assessments cannot be deleted');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS assessment_sources_no_update
    BEFORE UPDATE ON assessment_sources
    BEGIN
        SELECT RAISE(ABORT, 'assessment sources are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS assessment_sources_no_delete
    BEFORE DELETE ON assessment_sources
    BEGIN
        SELECT RAISE(ABORT, 'assessment source snapshots cannot be deleted');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_update
    BEFORE UPDATE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
    BEFORE DELETE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS source_policy_no_update
    BEFORE UPDATE ON source_policy
    BEGIN
        SELECT RAISE(ABORT, 'source policy is versioned; insert a new policy version');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS source_policy_no_delete
    BEFORE DELETE ON source_policy
    BEGIN
        SELECT RAISE(ABORT, 'source policy history cannot be deleted');
    END
    """,
]

_V2_SEMANTIC_GUARDS = [
    """
    CREATE TRIGGER IF NOT EXISTS links_same_case_insert
    BEFORE INSERT ON links
    WHEN NOT EXISTS (
        SELECT 1 FROM entities s
        JOIN entities d ON d.id = NEW.dst_id
        WHERE s.id = NEW.src_id
          AND s.case_name = NEW.case_name
          AND d.case_name = NEW.case_name
    )
    BEGIN
        SELECT RAISE(ABORT, 'link endpoints must belong to the same investigation');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS links_same_case_update
    BEFORE UPDATE ON links
    WHEN NOT EXISTS (
        SELECT 1 FROM entities s
        JOIN entities d ON d.id = NEW.dst_id
        WHERE s.id = NEW.src_id
          AND s.case_name = NEW.case_name
          AND d.case_name = NEW.case_name
    )
    BEGIN
        SELECT RAISE(ABORT, 'link endpoints must belong to the same investigation');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_observation_guard
    BEFORE INSERT ON evidence
    WHEN NEW.claim_kind = 'observation'
    BEGIN
        SELECT CASE WHEN NOT EXISTS (
            SELECT 1 FROM observations o
            WHERE o.observation_id = NEW.observation_id
              AND o.case_name = NEW.case_name
              AND o.origin = 'tool'
              AND o.outcome IN ('success', 'empty', 'not_found')
        ) THEN RAISE(ABORT,
            'observation evidence requires a successful retained tool observation')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_assertion_guard
    BEFORE INSERT ON evidence
    WHEN NEW.claim_kind = 'assertion'
    BEGIN
        SELECT CASE WHEN NOT EXISTS (
            SELECT 1 FROM observations o
            WHERE o.observation_id = NEW.observation_id
              AND o.case_name = NEW.case_name
              AND o.origin IN ('manual', 'external')
              AND o.outcome = 'asserted'
        ) THEN RAISE(ABORT,
            'assertion evidence requires a manual or external asserted observation')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS evidence_assessments_corroboration_guard
    BEFORE INSERT ON evidence_assessments
    WHEN NEW.status IN ('corroborated', 'verified')
    BEGIN
        SELECT CASE WHEN (
            WITH RECURSIVE support(eid) AS (
                SELECT NEW.evidence_id
                UNION
                SELECT el.supporting_id
                FROM evidence_links el
                JOIN support s ON el.derived_id = s.eid
                WHERE el.case_name = NEW.case_name
                  AND el.relation = 'supports'
            )
            SELECT COUNT(DISTINCT sp.independence_group)
            FROM support x
            JOIN evidence e
              ON e.evidence_id = x.eid AND e.case_name = NEW.case_name
            JOIN observations o
              ON o.observation_id = e.observation_id AND o.case_name = NEW.case_name
            JOIN source_policy sp
              ON sp.source_key = o.source_key
             AND sp.policy_version = NEW.policy_version
            WHERE e.claim_kind = 'observation'
              AND o.origin = 'tool'
              AND o.outcome IN ('success', 'empty', 'not_found')
              AND sp.corroboration_eligible = 1
        ) < 2 THEN RAISE(ABORT,
            'corroborated/verified assessment requires at least two independent eligible sources')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS assessment_sources_guard
    BEFORE INSERT ON assessment_sources
    BEGIN
        SELECT CASE WHEN NOT EXISTS (
            WITH RECURSIVE root(eid) AS (
                SELECT a.evidence_id
                FROM evidence_assessments a
                WHERE a.assessment_id = NEW.assessment_id
                  AND a.case_name = NEW.case_name
            ),
            support(eid) AS (
                SELECT eid FROM root
                UNION
                SELECT el.supporting_id
                FROM evidence_links el
                JOIN support s ON el.derived_id = s.eid
                WHERE el.case_name = NEW.case_name
                  AND el.relation = 'supports'
            )
            SELECT 1
            FROM support s
            JOIN evidence e
              ON e.evidence_id = s.eid AND e.case_name = NEW.case_name
            JOIN observations o
              ON o.observation_id = e.observation_id AND o.case_name = NEW.case_name
            JOIN evidence_assessments a
              ON a.assessment_id = NEW.assessment_id AND a.case_name = NEW.case_name
            JOIN source_policy sp
              ON sp.source_key = o.source_key
             AND sp.policy_version = a.policy_version
            WHERE s.eid = NEW.supporting_evidence_id
              AND e.claim_kind = 'observation'
              AND o.origin = 'tool'
              AND o.outcome IN ('success', 'empty', 'not_found')
              AND sp.corroboration_eligible = 1
              AND sp.independence_group = NEW.independence_group
        ) THEN RAISE(ABORT,
            'assessment source must be an eligible, independently grouped observation linked to the assessed evidence')
        END;
    END
    """,
]

_V3_OBSERVATIONS_SQL = """
CREATE TABLE observations_v3_new (
    observation_id    TEXT PRIMARY KEY,
    case_name         TEXT NOT NULL
                      REFERENCES investigations(case_name)
                      ON UPDATE CASCADE ON DELETE RESTRICT,
    tool_name         TEXT NOT NULL,
    provider          TEXT NOT NULL DEFAULT '',
    source_key        TEXT NOT NULL,
    origin            TEXT NOT NULL
                      CHECK (origin IN ('tool', 'manual', 'external')),
    query             TEXT NOT NULL,
    query_args_json   TEXT NOT NULL DEFAULT '{}',
    raw_output        TEXT NOT NULL,
    output_sha256     TEXT NOT NULL,
    output_truncated  INTEGER NOT NULL DEFAULT 0
                      CHECK (output_truncated IN (0, 1)),
    source_url        TEXT NOT NULL DEFAULT '',
    outcome           TEXT NOT NULL
                      CHECK (outcome IN (
                          'success', 'empty', 'not_found', 'asserted',
                          'transient_error', 'incomplete', 'error'
                      )),
    sanitizer_version TEXT NOT NULL,
    observed_at       TEXT NOT NULL,
    collected_at      TEXT NOT NULL,
    expires_at        TEXT,
    created_at        TEXT NOT NULL,
    UNIQUE (observation_id, case_name)
)
"""

_V3_OBSERVATION_INDEX_STATEMENTS = [
    "CREATE INDEX IF NOT EXISTS idx_observations_case ON observations(case_name)",
    "CREATE INDEX IF NOT EXISTS idx_observations_tool ON observations(tool_name)",
]

_V3_OBSERVATION_GUARDS = [
    """
    CREATE TRIGGER IF NOT EXISTS observations_no_update
    BEFORE UPDATE ON observations
    BEGIN
        SELECT RAISE(ABORT, 'observations are immutable; create a new observation');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS observations_no_delete
    BEFORE DELETE ON observations
    BEGIN
        SELECT RAISE(ABORT, 'observations cannot be deleted; create a corrective record');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS observations_asserted_origin_guard
    BEFORE INSERT ON observations
    WHEN NEW.outcome = 'asserted'
     AND NEW.origin NOT IN ('manual', 'external')
    BEGIN
        SELECT RAISE(ABORT,
            'asserted observations require a manual or external origin');
    END
    """,
]

_V3_OBSERVATION_COLUMNS = (
    "observation_id", "case_name", "tool_name", "provider", "source_key",
    "origin", "query", "query_args_json", "raw_output", "output_sha256",
    "output_truncated", "source_url", "outcome", "sanitizer_version",
    "observed_at", "collected_at", "expires_at", "created_at",
)

_POLICY_SEED = [
    # source_key, independence_group, eligible, notes
    ("dns", "dns", 1, "DNS resolution/email-security records"),
    ("crt.sh", "ct_logs", 1, "Certificate Transparency logs; shares group with CT mirrors"),
    ("certspotter", "ct_logs", 1, "CT mirror; same underlying CT logs as crt.sh"),
    ("whois_lookup", "registration_data", 1, "WHOIS registration records"),
    ("rdap", "registration_data", 1, "RDAP/WHOIS-related registration records"),
    ("ip_geo", "geo_allocation", 1, "Public IP geolocation/allocation data"),
    ("shodan", "shodan", 1, "Shodan observations; multiple Shodan products share group"),
    ("shodan_internetdb", "shodan", 1, "Shodan InternetDB; same provider group as Shodan"),
    ("ripestat", "routing_registry", 1, "BGP/routing registry data"),
    ("github", "github_public", 1, "GitHub public profile/repository data"),
    ("github_osint", "github_public", 1, "GitHub public profile/repository data"),
    ("gravatar", "gravatar", 1, "Gravatar public profile data"),
    ("wayback", "internet_archive", 1, "Wayback/Internet Archive snapshots"),
    ("hibp", "hibp", 1, "Have I Been Pwned breach index (single provider)"),
    ("duckduckgo", "search_duckduckgo", 0, "Search aggregator; not eligible without review"),
    ("virustotal", "vt_aggregator", 0, "Multi-engine aggregator; not eligible without review"),
    ("sherlock", "username_enumeration", 0, "Username enumeration aggregator; not eligible without review"),
    ("maigret", "username_enumeration", 0, "Username enumeration aggregator; not eligible without review"),
    ("manual", "manual_assertion", 0, "Manual/model assertion; not an independent source"),
    ("model", "model_assertion", 0, "Model-generated assertion; not an independent source"),
    ("robin", "external_robin", 0, "External dark-web source; independence not reviewed"),
    ("unknown", "unknown", 0, "Unclassified source; never eligible"),
]

# Source policy v2 keeps every v1 entry unchanged and adds the new Phase 2A
# source keys. Existing v1 policy rows stay untouched in source_policy.
_POLICY_SEED_V2 = _POLICY_SEED + [
    ("username_enumeration", "username_enumeration", 0,
     "Sherlock/Maigret username enumeration; not eligible without review"),
    ("username_probe", "username_probe", 0,
     "Direct username HTTP probe; single-provider heuristic, not eligible"),
    ("http_fingerprint", "direct_http", 1,
     "Direct target HTTP fingerprint response"),
    ("http_page", "direct_http", 1,
     "Direct target HTTP page metadata; shares direct_http group"),
    ("robots_txt", "direct_http", 1,
     "Direct target robots.txt response; shares direct_http group"),
]


def _migration_checksum(version):
    if version == 1:
        source = "v1:" + _V1_ENTITIES_SQL + _V1_LINKS_SQL
    elif version == 2:
        source = "v2:" + "\n".join(
            _V2_TABLE_STATEMENTS + _V2_INDEX_STATEMENTS
            + _V2_OBSERVATION_GUARDS + _V2_SEMANTIC_GUARDS
        )
    elif version == 3:
        source = "v3:" + _V3_OBSERVATIONS_SQL + "\n".join(
            _V3_OBSERVATION_INDEX_STATEMENTS + _V3_OBSERVATION_GUARDS
        )
    else:
        raise ValueError(f"unknown migration version: {version}")
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _verify_checksums(conn, current_version):
    if not _table_exists(conn, "schema_migrations"):
        return
    rows = conn.execute(
        "SELECT version, checksum FROM schema_migrations ORDER BY version"
    ).fetchall()
    for version, checksum in rows:
        if version > current_version or version > SCHEMA_VERSION:
            continue
        if checksum != _migration_checksum(version):
            raise RuntimeError(
                f"schema migration checksum mismatch for version {version}"
            )


def _apply_v1(conn):
    cols = _columns(conn, "entities") if _table_exists(conn, "entities") else []
    if not cols:
        conn.execute(_V1_ENTITIES_SQL)
    elif "case_name" not in cols:
        conn.execute("DROP TABLE IF EXISTS entities_case_new")
        conn.execute(
            """
            CREATE TABLE entities_case_new (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                type       TEXT NOT NULL,
                value      TEXT NOT NULL,
                source     TEXT NOT NULL DEFAULT 'manual',
                confidence TEXT NOT NULL DEFAULT 'unknown',
                notes      TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                case_name  TEXT NOT NULL DEFAULT 'default',
                UNIQUE(case_name, type, value)
            )
            """
        )
        conn.execute(
            """
            INSERT INTO entities_case_new
                (id, type, value, source, confidence, notes, created_at, case_name)
            SELECT id, type, value, source, confidence, notes, created_at, 'default'
            FROM entities
            """
        )
        conn.execute("DROP TABLE entities")
        conn.execute("ALTER TABLE entities_case_new RENAME TO entities")
    if not _table_exists(conn, "links"):
        conn.execute(_V1_LINKS_SQL)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_name)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_links_src ON links(src_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_id)")


def _redact_existing_rows(conn):
    """Remove previously persisted secrets from live legacy rows in-place."""
    changed_entities = 0
    rows = conn.execute(
        "SELECT id, type, value, source, confidence, notes, case_name FROM entities"
    ).fetchall()
    for eid, etype, value, source, confidence, notes, case_name in rows:
        safe = (
            sanitize_text(etype),
            sanitize_text(value),
            sanitize_text(source),
            sanitize_text(confidence),
            sanitize_text(notes),
            sanitize_text(case_name) or "default",
        )
        original = (etype, value, source, confidence, notes, case_name)
        if safe != original:
            try:
                conn.execute(
                    "UPDATE entities SET type=?, value=?, source=?, confidence=?, "
                    "notes=?, case_name=? WHERE id=?",
                    (*safe, eid),
                )
            except sqlite3.IntegrityError as exc:
                raise RuntimeError(
                    "redaction would create duplicate legacy entities; migration stopped"
                ) from exc
            changed_entities += 1
    changed_links = 0
    rows = conn.execute("SELECT id, relation, notes FROM links").fetchall()
    for lid, relation, notes in rows:
        safe_rel = sanitize_text(relation)
        safe_notes = sanitize_text(notes)
        if (safe_rel, safe_notes) != (relation, notes):
            conn.execute(
                "UPDATE links SET relation=?, notes=? WHERE id=?",
                (safe_rel, safe_notes, lid),
            )
            changed_links += 1
    return changed_entities, changed_links


def _apply_v2(conn):
    now = _utc_now()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS investigations (
            case_name  TEXT PRIMARY KEY,
            title      TEXT NOT NULL DEFAULT '',
            scope      TEXT NOT NULL DEFAULT '',
            status     TEXT NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'paused', 'closed', 'archived')),
            notes      TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    link_cols = _columns(conn, "links")
    additions = [
        ("case_name", "TEXT NOT NULL DEFAULT 'default'"),
        ("source", "TEXT NOT NULL DEFAULT ''"),
        ("confidence", "TEXT NOT NULL DEFAULT 'unknown'"),
        (
            "claim_kind",
            "TEXT NOT NULL DEFAULT 'unknown' CHECK (claim_kind IN "
            "('unknown','assertion','observation','inference','hypothesis'))",
        ),
        ("confidence_rationale", "TEXT NOT NULL DEFAULT ''"),
    ]
    for column, definition in additions:
        if column not in link_cols:
            conn.execute(f"ALTER TABLE links ADD COLUMN {column} {definition}")

    changed_entities, changed_links = _redact_existing_rows(conn)

    # Verify legacy links never cross cases before assigning their case.
    rows = conn.execute(
        "SELECT l.id, s.case_name, d.case_name FROM links l "
        "LEFT JOIN entities s ON s.id=l.src_id "
        "LEFT JOIN entities d ON d.id=l.dst_id"
    ).fetchall()
    cross = [(lid, sc, dc) for lid, sc, dc in rows if sc is None or dc is None or sc != dc]
    if cross:
        ids = ", ".join(str(item[0]) for item in cross[:10])
        raise RuntimeError(
            "legacy links cross investigation boundaries or reference missing "
            f"entities (link ids: {ids}); migration stopped without modifying them"
        )
    conn.execute(
        "UPDATE links SET case_name = "
        "(SELECT case_name FROM entities WHERE entities.id = links.src_id)"
    )

    # One investigation record per existing case, plus the default workspace.
    conn.execute(
        """
        INSERT OR IGNORE INTO investigations
            (case_name, title, scope, status, notes, created_at, updated_at)
        SELECT case_name, case_name, '', 'active', '',
               COALESCE(MIN(created_at), ?), COALESCE(MIN(created_at), ?)
        FROM entities
        GROUP BY case_name
        """,
        (now, now),
    )
    conn.execute(
        "INSERT OR IGNORE INTO investigations "
        "(case_name, title, scope, status, notes, created_at, updated_at) "
        "VALUES('default', 'default', '', 'active', '', ?, ?)",
        (now, now),
    )
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_id_case "
                 "ON entities(id, case_name)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_links_id_case "
                 "ON links(id, case_name)")
    for statement in _V2_TABLE_STATEMENTS:
        conn.execute(statement)
    for statement in _V2_INDEX_STATEMENTS:
        conn.execute(statement)
    for source_key, group, eligible, notes in _POLICY_SEED:
        conn.execute(
            "INSERT OR IGNORE INTO source_policy "
            "(policy_version, source_key, independence_group, "
            "corroboration_eligible, reviewed_at, notes) VALUES(?,?,?,?,?,?)",
            (_V1_POLICY_VERSION, source_key, group, eligible, now, notes),
        )
    for statement in _V2_OBSERVATION_GUARDS:
        conn.execute(statement)
    for statement in _V2_SEMANTIC_GUARDS:
        conn.execute(statement)
    detail = {
        "changed_entities_redacted": changed_entities,
        "changed_links_redacted": changed_links,
        "source_policy_version": _V1_POLICY_VERSION,
    }
    conn.execute(
        "INSERT OR IGNORE INTO audit_log "
        "(event_id, created_at, action, case_name, tool_name, target_type, "
        "target_id, outcome, detail_json, sanitizer_version) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            "audit_" + uuid.uuid4().hex, now, "schema.migrated", "", "migration",
            "schema", str(_V2_SCHEMA_VERSION), "success",
            sanitize_json(detail, max_length=2000), SANITIZER_VERSION,
        ),
    )


def _apply_v3(conn):
    """Add automatic-capture outcome and source-policy v2 support.

    Preserves every historical observation row and ID while extending the
    outcome CHECK constraint for ``incomplete``. Foreign keys are disabled
    outside the transaction by the migration wrapper.
    """
    now = _utc_now()
    # Cross-table triggers reference observations; SQLite reparses triggers
    # during ALTER TABLE RENAME, so remove them before the table swap and
    # recreate the exact v2 semantic guards afterwards.
    for trigger in (
        "evidence_observation_guard",
        "evidence_assertion_guard",
        "evidence_assessments_corroboration_guard",
        "assessment_sources_guard",
    ):
        conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
    conn.execute("DROP TABLE IF EXISTS observations_v3_new")
    conn.execute(_V3_OBSERVATIONS_SQL)
    names = ", ".join(_V3_OBSERVATION_COLUMNS)
    conn.execute(
        f"INSERT INTO observations_v3_new ({names}) "
        f"SELECT {names} FROM observations"
    )
    conn.execute("DROP TABLE observations")
    conn.execute("ALTER TABLE observations_v3_new RENAME TO observations")
    for statement in _V3_OBSERVATION_INDEX_STATEMENTS:
        conn.execute(statement)
    for statement in _V3_OBSERVATION_GUARDS:
        conn.execute(statement)
    for statement in _V2_SEMANTIC_GUARDS:
        conn.execute(statement)
    for source_key, group, eligible, notes in _POLICY_SEED_V2:
        conn.execute(
            "INSERT OR IGNORE INTO source_policy "
            "(policy_version, source_key, independence_group, "
            "corroboration_eligible, reviewed_at, notes) VALUES(?,?,?,?,?,?)",
            (_V2_POLICY_VERSION, source_key, group, eligible, now, notes),
        )
    detail = {
        "outcome_incomplete_added": True,
        "source_policy_version": _V2_POLICY_VERSION,
        "source_policy_entries": len(_POLICY_SEED_V2),
    }
    conn.execute(
        "INSERT OR IGNORE INTO audit_log "
        "(event_id, created_at, action, case_name, tool_name, target_type, "
        "target_id, outcome, detail_json, sanitizer_version) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            "audit_" + uuid.uuid4().hex, now, "schema.migrated", "", "migration",
            "schema", str(SCHEMA_VERSION), "success",
            sanitize_json(detail, max_length=2000), SANITIZER_VERSION,
        ),
    )


def _record_migration(conn, version, name):
    conn.execute(
        "INSERT INTO schema_migrations(version, name, applied_at, checksum) "
        "VALUES(?,?,?,?)",
        (int(version), name, _utc_now(), _migration_checksum(int(version))),
    )
    conn.execute(f"PRAGMA user_version = {int(version)}")


def _migrate_locked(db_path):
    db_path = os.path.abspath(db_path)
    utils.secure_dir(os.path.dirname(db_path), 0o700)
    if not os.path.exists(db_path):
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(db_path, flags, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
    utils.secure_file(db_path, 0o600)
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    backup_entry = None
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA foreign_keys=OFF")
        current = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if current > SCHEMA_VERSION:
            raise RuntimeError(
                f"database schema version {current} is newer than supported "
                f"{SCHEMA_VERSION}; refusing to downgrade or guess"
            )
        if current == SCHEMA_VERSION:
            _verify_checksums(conn, current)
            return
        had_tables = _has_user_tables(conn)
        if had_tables:
            backup_entry = _create_backup(db_path, current, SCHEMA_VERSION)
        try:
            conn.execute("BEGIN IMMEDIATE")
            locked_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if locked_version >= SCHEMA_VERSION:
                _verify_checksums(conn, locked_version)
                conn.execute("ROLLBACK")
                return
            if locked_version != current:
                current = locked_version
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version    INTEGER PRIMARY KEY,
                    name       TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    checksum   TEXT NOT NULL
                )
                """
            )
            _verify_checksums(conn, current)
            if current < 1:
                _apply_v1(conn)
                _record_migration(conn, 1, "baseline_entity_graph")
            if current < 2:
                _apply_v2(conn)
                _record_migration(conn, 2, "evidence_provenance_foundation")
            if current < 3:
                _apply_v3(conn)
                _record_migration(conn, 3, "automatic_observation_capture")
            fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_errors:
                raise RuntimeError(
                    f"foreign key check failed after migration ({len(fk_errors)} rows)"
                )
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise RuntimeError("database integrity check failed after migration")
            conn.execute("COMMIT")
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if backup_entry is not None:
                try:
                    _update_backup_entry(
                        backup_entry["path"],
                        status="migration_failed",
                        retention_status="retained_failed_migration",
                    )
                except Exception:  # noqa: BLE001 - preserve original failure
                    pass
            raise
        finally:
            try:
                conn.execute("PRAGMA foreign_keys=ON")
            except sqlite3.Error:
                pass
    except Exception as exc:
        if backup_entry is not None:
            raise RuntimeError(
                f"schema migration failed; original database was left unchanged. "
                f"Recovery backup: {backup_entry['path']}. Cause: {exc}"
            ) from exc
        raise RuntimeError(f"schema migration failed: {exc}") from exc
    finally:
        conn.close()
    if backup_entry is not None:
        try:
            _update_backup_entry(
                backup_entry["path"],
                status="migration_succeeded",
                retention_status="retained",
            )
            prune_backups(db_path=db_path)
        except Exception:  # noqa: BLE001 - migration already committed; do not lie
            pass


def ensure_migrated(db_path):
    """Ensure *db_path* is at ``SCHEMA_VERSION``, with backups and locking."""
    with _MIGRATION_LOCK:
        with _file_lock(os.path.abspath(db_path) + ".migrate"):
            _migrate_locked(db_path)
