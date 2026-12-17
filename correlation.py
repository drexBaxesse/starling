# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""SQLite entity graph and unified Markdown dossier generation.

This is the cross-MCP bridge: indicators found by clearnet modules *and* by
external servers (for example Robin's dark-web results) can be stored with
``add_entity`` and connected with ``link_entities``, then exported with
``generate_report``.
"""

import json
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
    case_name  TEXT NOT NULL DEFAULT 'default',
    UNIQUE(case_name, type, value)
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


def _migrate_case_column(conn):
    """Rebuild a pre-case ``entities`` table, preserving ids and links.

    SQLite cannot alter a UNIQUE constraint in place, so an old table
    (``UNIQUE(type, value)`` and no ``case_name``) is copied into the new
    shape with every row assigned to the ``default`` case. Foreign keys are
    disabled by the caller during the rebuild so existing link rows (which
    reference the preserved ids) survive the DROP/RENAME.
    """
    columns = [row[1] for row in conn.execute("PRAGMA table_info(entities)").fetchall()]
    if not columns or "case_name" in columns:
        return
    conn.executescript("""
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
);
INSERT INTO entities_case_new(id, type, value, source, confidence, notes, created_at, case_name)
    SELECT id, type, value, source, confidence, notes, created_at, 'default' FROM entities;
DROP TABLE entities;
ALTER TABLE entities_case_new RENAME TO entities;
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);
CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_name);
""")


def _connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    # OFF only until the (possible) case migration has run; ON afterwards.
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.executescript(_SCHEMA)
    _migrate_case_column(conn)
    # Created after migration: a legacy entities table has no case_name yet.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_name)")
    conn.execute("PRAGMA foreign_keys=ON")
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


def _norm_case(case):
    """Normalize an investigation-workspace (case) name; empty -> default."""
    text = utils.clean_text(case if case is not None else "default")[:64].strip()
    return text or "default"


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


def _find(conn, ref, case_name="default"):
    """Resolve an entity reference within a case.

    Accepts a numeric id, ``type:value``, or a unique value. When
    *case_name* is given, entities from other cases are invisible.
    """
    ref = str(ref).strip()
    if not ref:
        return None
    scoped = case_name is not None
    if ref.isdigit():
        row = conn.execute(
            "SELECT id, type, value, case_name FROM entities WHERE id = ?", (int(ref),)
        ).fetchone()
        if row and scoped and row[3] != case_name:
            return None
        return row
    if ":" in ref:
        etype, evalue = ref.split(":", 1)
        if scoped:
            row = conn.execute(
                "SELECT id, type, value, case_name FROM entities "
                "WHERE case_name = ? AND type = ? AND value = ?",
                (case_name, _norm_type(etype), evalue.strip()),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT id, type, value, case_name FROM entities "
                "WHERE type = ? AND value = ?",
                (_norm_type(etype), evalue.strip()),
            ).fetchone()
        if row:
            return row
    if scoped:
        rows = conn.execute(
            "SELECT id, type, value, case_name FROM entities "
            "WHERE case_name = ? AND value = ? LIMIT 5", (case_name, ref)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, type, value, case_name FROM entities WHERE value = ? LIMIT 5", (ref,)
        ).fetchall()
    if len(rows) == 1:
        return rows[0]
    if len(rows) > 1:
        choices = ", ".join(f"#{r[0]}:{r[1]}" for r in rows)
        raise ValueError(f"ambiguous value '{ref}' ({choices}); use 'type:value' or an id")
    return None


def add_entity(entity_type: str, value: str, source: str = "manual",
               confidence: str = "unknown", notes: str = "",
               case: str = "default") -> str:
    """Store or update an indicator (domain, IP, email, username, onion URL,
    leak mention, hash, wallet, etc.). Safe to call repeatedly.

    Use this for clearnet findings *and* for indicators returned by external
    MCP servers such as Robin. ``case`` selects an isolated investigation
    workspace (default is ``"default"`` for backward compatibility); the
    same type/value may exist independently in different cases.
    """
    try:
        etype = _norm_type(entity_type)
        evalue = _clean(value)
        case_name = _norm_case(case)
        source = utils.redact_secrets(utils.clean_text(source)[:120]) or "manual"
        confidence = utils.clean_text(confidence)[:32] or "unknown"
        notes = utils.redact_secrets(utils.clean_text(notes)[:1000])
        suffix = f" (case={case_name})" if case_name != "default" else ""
        with _LOCK:
            with _session() as conn:
                row = conn.execute(
                    "SELECT id, notes, source, confidence FROM entities "
                    "WHERE case_name = ? AND type = ? AND value = ?",
                    (case_name, etype, evalue),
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
                    return utils.redact_secrets(
                        f"updated entity #{row[0]} [{etype}] {evalue}{suffix}")
                cur = conn.execute(
                    "INSERT INTO entities(type, value, source, confidence, notes, "
                    "created_at, case_name) VALUES(?,?,?,?,?,?,?)",
                    (etype, evalue, source, confidence, notes, _now(), case_name),
                )
                return utils.redact_secrets(
                    f"added entity #{cur.lastrowid} [{etype}] {evalue}{suffix}")
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"add_entity: {exc}")


def link_entities(source: str, target: str, relation: str, notes: str = "",
                  case: str = "default") -> str:
    """Create a directed edge between two stored entities in one case.

    ``source``/``target`` accept an entity id (`12`), a `type:value` pair, or a
    unique value. Both entities must exist in the same investigation case
    (call ``add_entity`` first).
    """
    try:
        relation = utils.clean_text(relation)[:120]
        if not relation:
            raise ValueError("relation must not be empty")
        notes = utils.redact_secrets(utils.clean_text(notes)[:1000])
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                src = _find(conn, source, case_name)
                dst = _find(conn, target, case_name)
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
                    return utils.redact_secrets(
                        f"relationship already exists: #{src[0]} --{relation}--> #{dst[0]}"
                    )
                return utils.redact_secrets(
                    f"linked #{src[0]} [{src[1]}] {src[2]} "
                    f"--{relation}--> #{dst[0]} [{dst[1]}] {dst[2]}"
                )
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"link_entities: {exc}")


def list_entities(entity_type: str = "", limit: int = 100,
                  case: str = "default") -> str:
    """List entities in a case, optionally filtered by type (newest first)."""
    try:
        limit = max(1, min(int(limit), 500))
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                if entity_type:
                    rows = conn.execute(
                        "SELECT id, type, value, source, confidence, created_at "
                        "FROM entities WHERE case_name = ? AND type = ? "
                        "ORDER BY id DESC LIMIT ?",
                        (case_name, _norm_type(entity_type), limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, type, value, source, confidence, created_at "
                        "FROM entities WHERE case_name = ? ORDER BY id DESC LIMIT ?",
                        (case_name, limit),
                    ).fetchall()
        if not rows:
            return f"no entities stored in case '{case_name}'"
        heading = f"{len(rows)} entity(ies):"
        if case_name != "default":
            heading = f"{len(rows)} entity(ies) (case={case_name}):"
        lines = [heading]
        for r in rows:
            lines.append(
                f"#{r[0]} [{r[1]}] {r[2]}  (source={r[3]}, confidence={r[4]}, {r[5]})"
            )
        return utils.finalize("\n".join(lines))
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"list_entities: {exc}")


def _scoped_graph(conn, case_name, limit):
    """Fetch (entities, links) for one case; links join within the case."""
    entities = conn.execute(
        "SELECT id, type, value, source, confidence FROM entities "
        "WHERE case_name = ? ORDER BY id LIMIT ?",
        (case_name, limit),
    ).fetchall()
    links = conn.execute(
        "SELECT l.src_id, s.value, l.relation, l.dst_id, d.value "
        "FROM links l JOIN entities s ON s.id=l.src_id "
        "JOIN entities d ON d.id=l.dst_id "
        "WHERE s.case_name = ? AND d.case_name = ? ORDER BY l.id LIMIT ?",
        (case_name, case_name, limit),
    ).fetchall()
    return entities, links


def get_investigation_graph(limit: int = 200, case: str = "default") -> str:
    """Return the entity graph for a case as a compact Markdown summary."""
    try:
        limit = max(1, min(int(limit), 1000))
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                entities, links = _scoped_graph(conn, case_name, limit)
        if not entities:
            return f"investigation graph is empty in case '{case_name}'; use add_entity first"
        by_type: dict[str, list[str]] = {}
        for eid, etype, value, source, confidence in entities:
            by_type.setdefault(etype, []).append(
                f"  - #{eid} {value} (source={source}, confidence={confidence})"
            )
        lines = [f"# Investigation graph (case={case_name}, {len(entities)} nodes, "
                 f"{len(links)} edges)", ""]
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


def generate_report(title: str = "Starling Investigation", limit: int = 500,
                    case: str = "default") -> str:
    """Export a unified Markdown dossier for one case to disk and return
    a truncated preview plus the file path."""
    try:
        title = utils.clean_text(title)[:160] or "Starling Investigation"
        limit = max(1, min(int(limit), 2000))
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                entities = conn.execute(
                    "SELECT id, type, value, source, confidence, notes, created_at "
                    "FROM entities WHERE case_name = ? ORDER BY type, id LIMIT ?",
                    (case_name, limit),
                ).fetchall()
                links = conn.execute(
                    "SELECT l.src_id, s.value, l.relation, l.dst_id, d.value, l.notes "
                    "FROM links l JOIN entities s ON s.id=l.src_id "
                    "JOIN entities d ON d.id=l.dst_id "
                    "WHERE s.case_name = ? AND d.case_name = ? ORDER BY l.id LIMIT ?",
                    (case_name, case_name, limit),
                ).fetchall()

        stamp = datetime.now(timezone.utc)
        lines = [
            f"# {title}",
            "",
            f"- generated: {stamp.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            f"- case: {case_name}",
            f"- entities: {len(entities)}",
            f"- relationships: {len(links)}",
            "",
        ]
        by_type: dict[str, list[str]] = {}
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
        content = utils.redact_secrets("\n".join(lines))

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


_PIVOT_PRIORITY = {
    "domain": 0, "hostname": 0, "subdomain": 0, "host": 0,
    "ip": 1, "ipv4": 1, "ipv6": 1, "ip_address": 1,
    "email": 2, "email_address": 2,
    "username": 3, "handle": 3, "user": 3,
    "url": 4, "website": 4, "onion_url": 4, "onion": 4, "link": 4,
    "hash": 5, "file_hash": 5,
}


def _pivot_hint(entity_type, value):
    """Recommended next tool calls for one stored indicator."""
    etype = str(entity_type or "").lower()
    hint_value = str(value or "").replace("'", "")
    if etype in ("domain", "hostname", "subdomain", "host"):
        return (f"dns_lookup('{hint_value}'), crt_subdomains('{hint_value}'), "
                f"email_security('{hint_value}'), whois_lookup('{hint_value}')")
    if etype in ("ip", "ipv4", "ipv6", "ip_address"):
        return (f"ip_geo('{hint_value}'), ip_ports('{hint_value}'), "
                f"ip_bgp('{hint_value}'), ip_reverse_dns('{hint_value}')")
    if etype in ("email", "email_address"):
        local = hint_value.split("@", 1)[0]
        return (f"email_validate('{hint_value}'), email_gravatar('{hint_value}'), "
                f"github_osint('{local}'), username_search('{local}')")
    if etype in ("username", "handle", "user"):
        return f"username_search('{hint_value}'), github_osint('{hint_value}')"
    if etype in ("url", "website", "link"):
        return (f"http_fingerprint('{hint_value}'), page_metadata('{hint_value}'), "
                f"robots_txt('{hint_value}')")
    if etype in ("onion", "onion_url"):
        return ("corroborate via linked clearnet indicators "
                "(Starling itself never contacts .onion addresses)")
    if etype in ("hash", "file_hash", "md5", "sha1", "sha256"):
        return f"virustotal_lookup('{hint_value}') if STARLING_VT_KEY is configured"
    return (f"enrich '{hint_value}' with the matching recon tool, then "
            f"link_entities('{etype}:{hint_value}', '<related>', '<relation>')")


def suggest_pivots(case: str = "default", limit: int = 15) -> str:
    """Suggest prioritized enrichment pivots for unexplored graph nodes.

    Entities with no relationships are listed first (domains, then IPs,
    emails, usernames), each with the concrete next tool calls Starling
    would make on that indicator; already-linked entities follow as
    lower-priority enrichment hints.
    """
    try:
        case_name = _norm_case(case)
        limit = max(1, min(int(limit), 100))
        with _LOCK:
            with _session() as conn:
                entities = conn.execute(
                    "SELECT id, type, value FROM entities WHERE case_name = ? "
                    "ORDER BY id",
                    (case_name,),
                ).fetchall()
                links = conn.execute(
                    "SELECT l.src_id, l.dst_id FROM links l "
                    "JOIN entities s ON s.id=l.src_id "
                    "JOIN entities d ON d.id=l.dst_id "
                    "WHERE s.case_name = ? AND d.case_name = ?",
                    (case_name, case_name),
                ).fetchall()
        if not entities:
            return (f"no entities in case '{case_name}'; use add_entity first, "
                    "then suggest_pivots to find the next checks")
        linked: set[int] = set()
        for src_id, dst_id in links:
            linked.update((src_id, dst_id))

        def sort_key(row):
            return (_PIVOT_PRIORITY.get(str(row[1]).lower(), 6), row[0])

        unexplored = sorted((r for r in entities if r[0] not in linked), key=sort_key)
        explored = sorted((r for r in entities if r[0] in linked), key=sort_key)
        lines = []
        if unexplored:
            lines.append(f"suggested pivots for case '{case_name}': "
                         f"{len(unexplored)} unexplored indicator(s) "
                         "(call add_entity, then link_entities as results arrive)")
            for i, (_eid, etype, value) in enumerate(unexplored[:limit], 1):
                lines.append(f"{i}. [{etype}] {value} -> {_pivot_hint(etype, value)}")
        else:
            lines.append(f"all entities in case '{case_name}' are linked; "
                         "enrichment pivots:")
            for i, (_eid, etype, value) in enumerate(explored[:limit], 1):
                lines.append(f"{i}. [{etype}] {value} -> {_pivot_hint(etype, value)}")
        if unexplored and explored:
            lines.append("- already linked (enrichment still possible):")
            for _eid, etype, value in explored[:5]:
                lines.append(f"  - [{etype}] {value} -> {_pivot_hint(etype, value)}")
        return utils.finalize("\n".join(lines))
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"suggest_pivots: {exc}")


def _mermaid_safe(text):
    cleaned = utils.clean_text(str(text or ""))
    cleaned = re.sub(r'["\[\]{};|]', " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()[:200]


def export_graph(format: str = "mermaid", case: str = "default") -> str:
    """Export a case's graph as a Mermaid ``graph TD`` diagram or as JSON.

    JSON output contains ``nodes`` (id, type, value, source, confidence,
    case) and directed ``edges`` (source/target ids and values, relation).
    Mermaid node labels embed the same confidence and provenance fields.
    """
    fmt = str(format or "mermaid").strip().lower()
    if fmt not in ("mermaid", "json"):
        return utils.error(f"export_graph: unsupported format {fmt!r}; "
                           "use 'mermaid' or 'json'")
    try:
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                entities = conn.execute(
                    "SELECT id, type, value, source, confidence FROM entities "
                    "WHERE case_name = ? ORDER BY id",
                    (case_name,),
                ).fetchall()
                links = conn.execute(
                    "SELECT l.src_id, s.value, s.type, s.confidence, s.source, "
                    "l.relation, l.dst_id, d.value, d.type, d.confidence, d.source "
                    "FROM links l JOIN entities s ON s.id=l.src_id "
                    "JOIN entities d ON d.id=l.dst_id "
                    "WHERE s.case_name = ? AND d.case_name = ? ORDER BY l.id",
                    (case_name, case_name),
                ).fetchall()
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"export_graph: {exc}")

    nodes = [
        {"id": eid, "type": etype, "value": value, "source": source,
         "confidence": confidence, "case": case_name}
        for eid, etype, value, source, confidence in entities
    ]
    edges = [
        {"source_id": sid, "source": sval, "source_type": stype,
         "source_confidence": sconf, "source_provenance": ssrc,
         "relation": rel, "target_id": did, "target": dval,
         "target_type": dtype, "target_confidence": dconf,
         "target_provenance": dsrc}
        for (sid, sval, stype, sconf, ssrc, rel,
             did, dval, dtype, dconf, dsrc) in links
    ]
    if fmt == "json":
        payload = {"case": case_name, "format": "json",
                   "nodes": nodes, "edges": edges}
        return utils.finalize(json.dumps(payload, indent=2, ensure_ascii=False))
    lines = ["graph TD"]
    if not nodes:
        lines.append(f'    empty["No entities in case {_mermaid_safe(case_name)}"]')
    for node in nodes:
        label = (f"{node['type']}: {node['value']}"
                 f"<br/>confidence={node['confidence']}"
                 f"<br/>source={node['source']}")
        lines.append(f'    n{node["id"]}["{_mermaid_safe(label)}"]')
    for edge in edges:
        lines.append(
            f"    n{edge['source_id']} -->|{_mermaid_safe(edge['relation'])}| "
            f"n{edge['target_id']}")
    return utils.finalize("\n".join(lines))
