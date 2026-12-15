# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""SQLite entity graph and unified Markdown dossier generation.

This is the cross-MCP bridge: indicators found by clearnet modules *and* by
external servers (for example Robin's dark-web results) can be stored with
``add_entity`` and connected with ``link_entities``, then exported with
``generate_report``.
"""

import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

import utils

_ROOT = os.path.dirname(os.path.abspath(__file__))
_DEFAULT = os.path.join(_ROOT, "data", "starling_entities.db")
DB_PATH = utils.project_path(
    os.environ.get("STARLING_ENTITIES_DB") or os.environ.get("OSINT_ENTITIES_DB"),
    _DEFAULT,
    _ROOT,
)
REPORT_DIR = utils.project_path(
    os.environ.get("STARLING_REPORT_DIR") or os.environ.get("OSINT_REPORT_DIR"),
    os.path.join(_ROOT, "reports"),
    _ROOT,
)
_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    type       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'manual',
    confidence TEXT NOT NULL DEFAULT 'unknown',
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS links (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation   TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(src_id, dst_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);
CREATE INDEX IF NOT EXISTS idx_links_src ON links(src_id);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_id);
"""


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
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


def _norm_type(entity_type):
    value = re.sub(r"[^a-z0-9_.-]+", "_", str(entity_type or "").strip().lower())
    value = value.strip("_")
    if not value:
        raise ValueError("entity_type must not be empty")
    if len(value) > 48:
        raise ValueError("entity_type too long (max 48)")
    return value


def _clean(value, limit=1000):
    text = utils.clean_text(value)
    if not text:
        raise ValueError("value must not be empty")
    return text[:limit]


_CONFIDENCE_RANK = {"unknown": 0, "unverified": 1, "low": 1, "medium": 2, "high": 3}


def _merge_sources(existing, new):
    """Accumulate provenance instead of replacing it on an upsert."""
    parts = [p.strip() for p in str(existing or "").split(",") if p.strip()]
    candidate = str(new or "").strip()
    if candidate and candidate not in parts:
        parts.append(candidate)
    return ", ".join(parts)[:120] or "manual"


def _stronger_confidence(existing, new):
    """Never silently downgrade a stored confidence on an upsert."""
    old = str(existing or "unknown").strip().lower()
    fresh = str(new or "unknown").strip().lower()
    if _CONFIDENCE_RANK.get(fresh, 0) > _CONFIDENCE_RANK.get(old, 0):
        return fresh
    return old


def _find(conn, ref):
    """Resolve an entity reference: numeric id, ``type:value``, or value."""
    ref = str(ref).strip()
    if not ref:
        return None
    if ref.isdigit():
        return conn.execute(
            "SELECT id, type, value FROM entities WHERE id = ?", (int(ref),)
        ).fetchone()
    if ":" in ref:
        etype, evalue = ref.split(":", 1)
        row = conn.execute(
            "SELECT id, type, value FROM entities WHERE type = ? AND value = ?",
            (_norm_type(etype), evalue.strip()),
        ).fetchone()
        if row:
            return row
    rows = conn.execute(
        "SELECT id, type, value FROM entities WHERE value = ? LIMIT 5", (ref,)
    ).fetchall()
    if len(rows) == 1:
        return rows[0]
    if len(rows) > 1:
        choices = ", ".join(f"#{r[0]}:{r[1]}" for r in rows)
        raise ValueError(f"ambiguous value '{ref}' ({choices}); use 'type:value' or an id")
    return None


def add_entity(entity_type: str, value: str, source: str = "manual",
               confidence: str = "unknown", notes: str = "") -> str:
    """Store or update an indicator (domain, IP, email, username, onion URL,
    leak mention, hash, wallet, etc.). Safe to call repeatedly.

    Use this for clearnet findings *and* for indicators returned by external
    MCP servers such as Robin.
    """
    try:
        etype = _norm_type(entity_type)
        evalue = _clean(value)
        source = utils.clean_text(source)[:120] or "manual"
        confidence = utils.clean_text(confidence)[:32] or "unknown"
        notes = utils.clean_text(notes)[:1000]
        with _LOCK:
            with _session() as conn:
                row = conn.execute(
                    "SELECT id, notes, source, confidence FROM entities "
                    "WHERE type = ? AND value = ?",
                    (etype, evalue),
                ).fetchone()
                if row:
                    merged = row[1]
                    if notes and notes not in merged:
                        merged = (merged + " | " + notes).strip(" |")[:1000]
                    merged_source = _merge_sources(row[2], source)
                    merged_conf = _stronger_confidence(row[3], confidence)
                    conn.execute(
                        "UPDATE entities SET source=?, confidence=?, notes=? WHERE id=?",
                        (merged_source, merged_conf, merged, row[0]),
                    )
                    return f"updated entity #{row[0]} [{etype}] {evalue}"
                cur = conn.execute(
                    "INSERT INTO entities(type, value, source, confidence, notes, created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (etype, evalue, source, confidence, notes, _now()),
                )
                return f"added entity #{cur.lastrowid} [{etype}] {evalue}"
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"add_entity: {exc}")


def link_entities(source: str, target: str, relation: str, notes: str = "") -> str:
    """Create a directed edge between two stored entities.

    ``source``/``target`` accept an entity id (`12`), a `type:value` pair, or a
    unique value. Both entities must exist (call ``add_entity`` first).
    """
    try:
        relation = utils.clean_text(relation)[:120]
        if not relation:
            raise ValueError("relation must not be empty")
        notes = utils.clean_text(notes)[:1000]
        with _LOCK:
            with _session() as conn:
                src = _find(conn, source)
                dst = _find(conn, target)
                if not src:
                    raise ValueError(f"source entity not found: {source}")
                if not dst:
                    raise ValueError(f"target entity not found: {target}")
                if src[0] == dst[0]:
                    raise ValueError("refusing to link an entity to itself")
                cur = conn.execute(
                    "INSERT OR IGNORE INTO links(src_id, dst_id, relation, notes, created_at) "
                    "VALUES(?,?,?,?,?)",
                    (src[0], dst[0], relation, notes, _now()),
                )
                if not cur.rowcount:
                    return (
                        f"relationship already exists: #{src[0]} --{relation}--> #{dst[0]}"
                    )
                return (
                    f"linked #{src[0]} [{src[1]}] {src[2]} "
                    f"--{relation}--> #{dst[0]} [{dst[1]}] {dst[2]}"
                )
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"link_entities: {exc}")


def list_entities(entity_type: str = "", limit: int = 100) -> str:
    """List stored entities, optionally filtered by type (newest first)."""
    try:
        limit = max(1, min(int(limit), 500))
        with _LOCK:
            with _session() as conn:
                if entity_type:
                    rows = conn.execute(
                        "SELECT id, type, value, source, confidence, created_at "
                        "FROM entities WHERE type = ? ORDER BY id DESC LIMIT ?",
                        (_norm_type(entity_type), limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, type, value, source, confidence, created_at "
                        "FROM entities ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
        if not rows:
            return "no entities stored"
        lines = [f"{len(rows)} entity(ies):"]
        for r in rows:
            lines.append(
                f"#{r[0]} [{r[1]}] {r[2]}  (source={r[3]}, confidence={r[4]}, {r[5]})"
            )
        return utils.finalize("\n".join(lines))
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"list_entities: {exc}")


def get_investigation_graph(limit: int = 200) -> str:
    """Return the current entity graph as a compact Markdown summary."""
    try:
        limit = max(1, min(int(limit), 1000))
        with _LOCK:
            with _session() as conn:
                entities = conn.execute(
                    "SELECT id, type, value, source, confidence FROM entities "
                    "ORDER BY id LIMIT ?",
                    (limit,),
                ).fetchall()
                links = conn.execute(
                    "SELECT l.src_id, s.value, l.relation, l.dst_id, d.value "
                    "FROM links l JOIN entities s ON s.id=l.src_id "
                    "JOIN entities d ON d.id=l.dst_id ORDER BY l.id LIMIT ?",
                    (limit,),
                ).fetchall()
        if not entities:
            return "investigation graph is empty; use add_entity first"
        by_type = {}
        for eid, etype, value, source, confidence in entities:
            by_type.setdefault(etype, []).append(
                f"  - #{eid} {value} (source={source}, confidence={confidence})"
            )
        lines = [f"# Investigation graph ({len(entities)} nodes, {len(links)} edges)", ""]
        for etype in sorted(by_type):
            lines.append(f"## {etype}")
            lines.extend(by_type[etype])
            lines.append("")
        if links:
            lines.append("## Relationships")
            for sid, sval, rel, did, dval in links:
                lines.append(f"  - #{sid} {sval} --{rel}--> #{did} {dval}")
        else:
            lines.append("_no relationships recorded_")
        return utils.finalize("\n".join(lines))
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"get_investigation_graph: {exc}")


def generate_report(title: str = "Starling Investigation", limit: int = 500) -> str:
    """Export a unified Markdown dossier (entities + links) to disk and return
    a truncated preview plus the file path."""
    try:
        title = utils.clean_text(title)[:160] or "Starling Investigation"
        limit = max(1, min(int(limit), 2000))
        with _LOCK:
            with _session() as conn:
                entities = conn.execute(
                    "SELECT id, type, value, source, confidence, notes, created_at "
                    "FROM entities ORDER BY type, id LIMIT ?",
                    (limit,),
                ).fetchall()
                links = conn.execute(
                    "SELECT l.src_id, s.value, l.relation, l.dst_id, d.value, l.notes "
                    "FROM links l JOIN entities s ON s.id=l.src_id "
                    "JOIN entities d ON d.id=l.dst_id ORDER BY l.id LIMIT ?",
                    (limit,),
                ).fetchall()

        stamp = datetime.now(timezone.utc)
        lines = [
            f"# {title}",
            "",
            f"- generated: {stamp.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            f"- entities: {len(entities)}",
            f"- relationships: {len(links)}",
            "",
        ]
        by_type = {}
        for eid, etype, value, source, confidence, notes, created in entities:
            flat_value = " ".join(str(value).split())
            line = f"- **#{eid}** `{flat_value}` — source: {source}, confidence: {confidence}, seen: {created}"
            if notes:
                flat_notes = " ".join(str(notes).split())
                line += f"\n  - notes: {flat_notes}"
            by_type.setdefault(etype, []).append(line)
        if by_type:
            for etype in sorted(by_type):
                lines += [f"## Entities: {etype}", ""] + by_type[etype] + [""]
        else:
            lines += ["_No entities recorded._", ""]
        lines += ["## Relationships", ""]
        if links:
            for sid, sval, rel, did, dval, lnotes in links:
                line = f"- #{sid} `{sval}` --**{rel}**--> #{did} `{dval}`"
                if lnotes:
                    line += f" ({lnotes})"
                lines.append(line)
        else:
            lines.append("_No relationships recorded._")
        lines += [
            "",
            "---",
            "_Generated by Starling, the clearnet OSINT MCP server. Clearnet results are "
            "separate from external dark-web findings but are correlated here._",
            "",
        ]
        content = "\n".join(lines)

        os.makedirs(REPORT_DIR, exist_ok=True)
        path = os.path.join(
            REPORT_DIR, f"starling_{stamp.strftime('%Y%m%d_%H%M%S_%f')[:-3]}.md"
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        preview = utils.truncate(content, 3000)
        return utils.finalize(f"Report written: {path}\n\n{preview}")
    except (TypeError, ValueError, OSError, sqlite3.Error) as exc:
        return utils.error(f"generate_report: {exc}")
