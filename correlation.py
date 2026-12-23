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
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

import evidence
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

_AUTOMATIC_OBSERVATION_OUTCOMES = (
    "success", "empty", "not_found", "transient_error", "incomplete", "error",
)
_OBSERVATION_OUTCOMES = (
    "success", "empty", "not_found", "asserted", "transient_error",
    "incomplete", "error",
)


@dataclass(frozen=True)
class CaptureCommitResult:
    """Typed result for an atomic automatic-capture observation commit."""

    ok: bool
    observation_ids: tuple[str, ...] = ()
    error_stage: str = ""
    reason: str = ""
    error_type: str = ""


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect():
    evidence.ensure_migrated(DB_PATH)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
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


def _norm_type(entity_type):
    value = re.sub(r"[^a-z0-9_.-]+", "_",
                   evidence.sanitize_text(str(entity_type or "").strip().lower()))
    value = value.strip("_")
    if not value:
        raise ValueError("entity_type must not be empty")
    if len(value) > 48:
        raise ValueError("entity_type too long (max 48)")
    return value


def _norm_case(case):
    """Normalize an investigation-workspace (case) name; empty -> default."""
    raw = evidence.sanitize_text(case if case is not None else "default")
    text = utils.clean_text(raw)[:64].strip()
    return text or "default"


def _clean(value, limit=1000):
    text = utils.clean_text(evidence.sanitize_text(value))
    if not text:
        raise ValueError("value must not be empty")
    return text[:limit]


_CONFIDENCE_RANK = {"unknown": 0, "unverified": 1, "low": 1, "medium": 2, "high": 3}
_EVIDENCE_CONFIDENCE = {"unknown", "low", "medium", "high"}


def _evidence_confidence(value):
    text = evidence.sanitize_text(value).strip().lower()[:32]
    return text if text in _EVIDENCE_CONFIDENCE else "unknown"


def _merge_sources(existing, new):
    """Accumulate provenance instead of replacing it on an upsert."""
    parts = [p.strip() for p in str(existing or "").split(",") if p.strip()]
    candidate = evidence.sanitize_text(new).strip()
    if candidate and candidate not in parts:
        parts.append(candidate)
    return ", ".join(parts)[:120] or "manual"


def _stronger_confidence(existing, new):
    """Never silently downgrade a stored confidence on an upsert."""
    old = evidence.sanitize_text(existing or "unknown").strip().lower()
    fresh = evidence.sanitize_text(new or "unknown").strip().lower()
    if _CONFIDENCE_RANK.get(fresh, 0) > _CONFIDENCE_RANK.get(old, 0):
        return fresh
    return old


def _ensure_investigation(conn, case_name):
    now = _now()
    conn.execute(
        "INSERT OR IGNORE INTO investigations "
        "(case_name, title, scope, status, notes, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?)",
        (case_name, case_name, "", "active", "", now, now),
    )


def _audit_conn(conn, action, case_name="", tool_name="", target_type="",
                target_id="", outcome="", detail=None):
    safe = {
        "action": evidence.sanitize_text(action, 120),
        "case_name": evidence.sanitize_text(case_name, 64),
        "tool_name": evidence.sanitize_text(tool_name, 120),
        "target_type": evidence.sanitize_text(target_type, 64),
        "target_id": evidence.sanitize_text(target_id, 120),
        "outcome": evidence.sanitize_text(outcome, 64),
        "detail_json": evidence.sanitize_json(detail or {}, 2000),
    }
    conn.execute(
        "INSERT INTO audit_log(event_id, created_at, action, case_name, "
        "tool_name, target_type, target_id, outcome, detail_json, "
        "sanitizer_version) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            "audit_" + uuid.uuid4().hex,
            _now(),
            safe["action"],
            safe["case_name"],
            safe["tool_name"],
            safe["target_type"],
            safe["target_id"],
            safe["outcome"],
            safe["detail_json"],
            evidence.SANITIZER_VERSION,
        ),
    )


def audit_event(action, case_name="", tool_name="", target_type="",
                target_id="", outcome="", detail=None):
    """Append one sanitized audit event; return True when persisted.

    This is a best-effort boundary for transport-level dispatch logging: a
    failure to write the audit row must never break the tool call or echo
    argument/secret material. All fields pass through Phase 1A sanitization
    (including secret redaction) before storage.
    """
    try:
        with _LOCK:
            with _session() as conn:
                _audit_conn(
                    conn, action, case_name=case_name, tool_name=tool_name,
                    target_type=target_type, target_id=target_id,
                    outcome=outcome, detail=detail,
                )
        return True
    except Exception:  # noqa: BLE001 - audit is best-effort, never fatal
        return False


def _insert_observation_conn(conn, case_name, *, tool_name, provider, source_key,
                             origin, query, query_args, raw_output, outcome,
                             source_url="", observed_at="", expires_at=""):
    if origin not in ("tool", "manual", "external"):
        raise ValueError(f"unsupported observation origin: {origin}")
    if outcome not in _OBSERVATION_OUTCOMES:
        raise ValueError(f"unsupported observation outcome: {outcome}")
    _ensure_investigation(conn, case_name)
    raw_text = evidence.sanitize_text(raw_output)
    stored_output = evidence.sanitize_text(raw_text, 200_000)
    truncated = 1 if len(raw_text) > 200_000 else 0
    safe_tool = evidence.sanitize_text(tool_name, 120) or "unknown"
    safe_provider = evidence.sanitize_text(provider, 120)
    safe_source = evidence.sanitize_text(source_key or safe_tool, 120) or "unknown"
    safe_query = evidence.sanitize_text(query, 2000)
    safe_args = evidence.sanitize_json(query_args or {}, 20_000)
    safe_url = evidence.sanitize_text(source_url, 2000)
    stamp = _now()
    observation_id = "obs_" + uuid.uuid4().hex
    conn.execute(
        "INSERT INTO observations(observation_id, case_name, tool_name, "
        "provider, source_key, origin, query, query_args_json, raw_output, "
        "output_sha256, output_truncated, source_url, outcome, "
        "sanitizer_version, observed_at, collected_at, expires_at, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            observation_id, case_name, safe_tool, safe_provider, safe_source,
            origin, safe_query, safe_args, stored_output,
            evidence.sanitized_sha256(stored_output), truncated, safe_url,
            outcome, evidence.SANITIZER_VERSION,
            evidence.sanitize_text(observed_at, 64) or stamp,
            stamp,
            evidence.sanitize_text(expires_at, 64) or None,
            stamp,
        ),
    )
    return observation_id


def _get_observation_conn(conn, observation_id, case_name):
    return conn.execute(
        "SELECT observation_id, case_name, tool_name, provider, source_key, "
        "origin, query, raw_output, outcome FROM observations "
        "WHERE observation_id = ? AND case_name = ?",
        (str(observation_id or "").strip(), case_name),
    ).fetchone()


def _insert_evidence_conn(conn, case_name, *, observation_id, claim, claim_kind,
                          confidence="unknown", rationale="", supersedes="",
                          entity_ids=(), link_ids=(), supporting_ids=()):
    if claim_kind not in ("observation", "assertion", "inference", "hypothesis"):
        raise ValueError(f"unsupported claim_kind: {claim_kind}")
    conf = _evidence_confidence(confidence)
    if str(confidence).strip().lower() not in _EVIDENCE_CONFIDENCE:
        raise ValueError(
            "confidence must be one of: unknown, low, medium, high"
        )
    safe_claim = evidence.sanitize_text(claim, 4000)
    if not safe_claim:
        raise ValueError("evidence claim must not be empty")
    safe_rationale = evidence.sanitize_text(rationale, 4000)
    safe_obs = str(observation_id or "").strip() or None
    safe_super = str(supersedes or "").strip() or None
    if claim_kind in ("observation", "assertion") and not safe_obs:
        raise ValueError(f"{claim_kind} evidence requires an observation_id")
    if claim_kind in ("inference", "hypothesis") and not supporting_ids:
        raise ValueError(f"{claim_kind} evidence requires supporting evidence")
    _ensure_investigation(conn, case_name)
    evidence_id = "ev_" + uuid.uuid4().hex
    conn.execute(
        "INSERT INTO evidence(evidence_id, case_name, observation_id, claim, "
        "claim_kind, confidence, confidence_rationale, supersedes_evidence_id, "
        "sanitizer_version, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            evidence_id, case_name, safe_obs, safe_claim, claim_kind, conf,
            safe_rationale, safe_super, evidence.SANITIZER_VERSION, _now(),
        ),
    )
    for entity_id in entity_ids:
        conn.execute(
            "INSERT INTO entity_evidence(entity_id, evidence_id, case_name) "
            "VALUES(?,?,?)",
            (int(entity_id), evidence_id, case_name),
        )
    for link_id in link_ids:
        conn.execute(
            "INSERT INTO link_evidence(link_id, evidence_id, case_name) "
            "VALUES(?,?,?)",
            (int(link_id), evidence_id, case_name),
        )
    for supporting in supporting_ids:
        conn.execute(
            "INSERT INTO evidence_links(derived_id, supporting_id, relation, "
            "case_name) VALUES(?,?,?,?)",
            (evidence_id, str(supporting), "supports", case_name),
        )
    return evidence_id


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


def capture_observations(specs) -> CaptureCommitResult:
    """Atomically persist automatic-capture observations (default case only).

    All specs are validated before any row is inserted, and all rows commit in
    one transaction so a failure never leaves partial observations. Returns a
    typed result: callers must not infer success from a string or empty IDs.
    """
    try:
        items = list(specs)
    except Exception as exc:  # noqa: BLE001 - typed failure boundary
        return CaptureCommitResult(
            False, error_stage="validation", reason="invalid_specs",
            error_type=type(exc).__name__,
        )
    if not items:
        return CaptureCommitResult(
            False, error_stage="validation", reason="empty_specs",
            error_type="ValueError",
        )
    validated = []
    for spec in items:
        if not isinstance(spec, dict):
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_spec",
                error_type="ValueError",
            )
        if spec.get("case_name", "default") != "default":
            return CaptureCommitResult(
                False, error_stage="validation", reason="case_not_default",
                error_type="ValueError",
            )
        if spec.get("origin") != "tool":
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_origin",
                error_type="ValueError",
            )
        if spec.get("outcome") not in _AUTOMATIC_OBSERVATION_OUTCOMES:
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_outcome",
                error_type="ValueError",
            )
        if not isinstance(spec.get("tool_name"), str) or not spec["tool_name"]:
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_tool_name",
                error_type="ValueError",
            )
        if not isinstance(spec.get("source_key"), str) or not spec["source_key"]:
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_source_key",
                error_type="ValueError",
            )
        if not isinstance(spec.get("raw_output"), str):
            return CaptureCommitResult(
                False, error_stage="validation", reason="invalid_raw_output",
                error_type="ValueError",
            )
        validated.append(spec)

    try:
        with _LOCK:
            with _session() as conn:
                observation_ids = []
                audit_entries = []
                for spec in validated:
                    obs_id = _insert_observation_conn(
                        conn, "default",
                        tool_name=spec["tool_name"],
                        provider=spec.get("provider", ""),
                        source_key=spec["source_key"],
                        origin="tool",
                        query=spec.get("query", ""),
                        query_args=spec.get("query_args") or {},
                        raw_output=spec["raw_output"],
                        outcome=spec["outcome"],
                        source_url=spec.get("source_url", ""),
                        observed_at=spec.get("observed_at", ""),
                        expires_at=spec.get("expires_at", ""),
                    )
                    observation_ids.append(obs_id)
                    audit_entries.append({
                        "observation_id": obs_id,
                        "source_key": spec["source_key"],
                        "outcome": spec["outcome"],
                    })
                _audit_conn(
                    conn, "observation.captured", case_name="default",
                    tool_name=validated[0]["tool_name"],
                    target_type="observation",
                    target_id=(observation_ids[0] if len(observation_ids) == 1
                               else ",".join(observation_ids)),
                    outcome="persisted",
                    detail={"observations": audit_entries},
                )
                return CaptureCommitResult(True, tuple(observation_ids))
    except evidence.SanitizationError as exc:
        return CaptureCommitResult(
            False, error_stage="sanitization", reason="sanitization_failed",
            error_type=type(exc).__name__,
        )
    except (sqlite3.Error, OSError) as exc:
        return CaptureCommitResult(
            False, error_stage="storage", reason="storage_failed",
            error_type=type(exc).__name__,
        )
    except Exception as exc:  # noqa: BLE001 - typed failure boundary
        return CaptureCommitResult(
            False, error_stage="storage", reason="storage_failed",
            error_type=type(exc).__name__,
        )


def record_observation(tool_name: str, query: str = "", raw_output: str = "",
                       source_key: str = "", provider: str = "",
                       origin: str = "tool", outcome: str = "success",
                       query_args=None, source_url: str = "",
                       case: str = "default", observed_at: str = "",
                       expires_at: str = "") -> str:
    """Persist one sanitized observation and return its ``obs_...`` id.

    This is the Phase 1A service boundary. It never creates evidence or a
    finding: collection facts remain raw observations until an explicit
    evidence record references the successful observation.
    """
    try:
        key = (evidence.sanitize_text(source_key, 120).strip().lower()
               or evidence.sanitize_text(tool_name, 120).strip().lower()
               or "unknown")
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                obs_id = _insert_observation_conn(
                    conn, case_name,
                    tool_name=tool_name, provider=provider, source_key=key,
                    origin=origin, query=query, query_args=query_args,
                    raw_output=raw_output, outcome=outcome, source_url=source_url,
                    observed_at=observed_at, expires_at=expires_at,
                )
                _audit_conn(
                    conn, "observation.recorded", case_name=case_name,
                    tool_name=tool_name, target_type="observation",
                    target_id=obs_id, outcome=outcome,
                    detail={"origin": origin, "source_key": key},
                )
                return obs_id
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"record_observation: {exc}")


def record_evidence(claim: str, claim_kind: str = "assertion",
                    observation_id: str = "", confidence: str = "unknown",
                    rationale: str = "", entity: str = "", link_id: str = "",
                    supporting_ids=None, supersedes: str = "",
                    case: str = "default") -> str:
    """Append immutable evidence, attach it to case-scoped targets, return id."""
    try:
        case_name = _norm_case(case)
        supporting = [str(item).strip() for item in (supporting_ids or []) if str(item).strip()]
        with _LOCK:
            with _session() as conn:
                _ensure_investigation(conn, case_name)
                entity_ids = []
                if entity not in ("", None):
                    ent = _find(conn, entity, case_name)
                    if not ent:
                        raise ValueError(f"entity not found in case '{case_name}': {entity}")
                    entity_ids.append(ent[0])
                link_ids = []
                if link_id not in ("", None):
                    try:
                        lid = int(str(link_id).strip())
                    except ValueError as exc:
                        raise ValueError("link_id must be an integer") from exc
                    row = conn.execute(
                        "SELECT l.id FROM links l JOIN entities s ON s.id=l.src_id "
                        "JOIN entities d ON d.id=l.dst_id "
                        "WHERE l.id=? AND s.case_name=? AND d.case_name=?",
                        (lid, case_name, case_name),
                    ).fetchone()
                    if not row:
                        raise ValueError(f"link not found in case '{case_name}': {link_id}")
                    link_ids.append(row[0])
                if not entity_ids and not link_ids:
                    raise ValueError("evidence must target an entity or link in the case")
                if claim_kind == "observation":
                    obs = _get_observation_conn(conn, observation_id, case_name)
                    if not obs or obs[5] != "tool" or obs[8] not in (
                            "success", "empty", "not_found"):
                        raise ValueError(
                            "observation evidence requires a successful tool "
                            "observation in the same case"
                        )
                elif claim_kind == "assertion":
                    obs = _get_observation_conn(conn, observation_id, case_name)
                    if not obs or obs[5] not in ("manual", "external") or obs[8] != "asserted":
                        raise ValueError(
                            "assertion evidence requires a manual/external "
                            "asserted observation in the same case"
                        )
                for support in supporting:
                    row = conn.execute(
                        "SELECT 1 FROM evidence WHERE evidence_id=? AND case_name=?",
                        (support, case_name),
                    ).fetchone()
                    if not row:
                        raise ValueError(
                            f"supporting evidence not found in case '{case_name}': {support}"
                        )
                if supersedes:
                    row = conn.execute(
                        "SELECT 1 FROM evidence WHERE evidence_id=? AND case_name=?",
                        (str(supersedes).strip(), case_name),
                    ).fetchone()
                    if not row:
                        raise ValueError(
                            f"superseded evidence not found in case '{case_name}': {supersedes}"
                        )
                ev_id = _insert_evidence_conn(
                    conn, case_name,
                    observation_id=observation_id, claim=claim,
                    claim_kind=claim_kind, confidence=confidence,
                    rationale=rationale, supersedes=supersedes,
                    entity_ids=entity_ids, link_ids=link_ids,
                    supporting_ids=supporting,
                )
                _audit_conn(
                    conn, "evidence.recorded", case_name=case_name,
                    tool_name="record_evidence", target_type="evidence",
                    target_id=ev_id, outcome="recorded",
                    detail={"claim_kind": claim_kind, "confidence": confidence},
                )
                return ev_id
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"record_evidence: {exc}")


def add_evidence_assessment(evidence_id: str, status: str = "unverified",
                            rationale: str = "",
                            policy_version: int = evidence.SOURCE_POLICY_VERSION,
                            supersedes_assessment: str = "",
                            case: str = "default") -> str:
    """Append a verification assessment, enforced by DB corroboration triggers."""
    try:
        if status not in ("unverified", "corroborated", "verified", "disputed"):
            raise ValueError(
                "status must be one of: unverified, corroborated, verified, disputed"
            )
        try:
            policy = int(policy_version)
        except (TypeError, ValueError) as exc:
            raise ValueError("policy_version must be an integer") from exc
        case_name = _norm_case(case)
        safe_rationale = evidence.sanitize_text(rationale, 4000)
        with _LOCK:
            with _session() as conn:
                row = conn.execute(
                    "SELECT 1 FROM evidence WHERE evidence_id=? AND case_name=?",
                    (str(evidence_id).strip(), case_name),
                ).fetchone()
                if not row:
                    raise ValueError(
                        f"evidence not found in case '{case_name}': {evidence_id}"
                    )
                groups = []
                if status in ("corroborated", "verified"):
                    groups = conn.execute(
                        """
                        WITH RECURSIVE support(eid) AS (
                            SELECT ?
                            UNION
                            SELECT el.supporting_id
                            FROM evidence_links el
                            JOIN support s ON el.derived_id = s.eid
                            WHERE el.case_name = ? AND el.relation = 'supports'
                        )
                        SELECT sp.independence_group, MIN(e.evidence_id)
                        FROM support x
                        JOIN evidence e
                          ON e.evidence_id = x.eid AND e.case_name = ?
                        JOIN observations o
                          ON o.observation_id = e.observation_id
                         AND o.case_name = ?
                        JOIN source_policy sp
                          ON sp.source_key = o.source_key
                         AND sp.policy_version = ?
                        WHERE e.claim_kind = 'observation'
                          AND o.origin = 'tool'
                          AND o.outcome IN ('success', 'empty', 'not_found')
                          AND sp.corroboration_eligible = 1
                        GROUP BY sp.independence_group
                        ORDER BY sp.independence_group
                        """,
                        (str(evidence_id).strip(), case_name, case_name,
                         case_name, policy),
                    ).fetchall()
                    if len(groups) < 2:
                        raise ValueError(
                            "corroborated/verified evidence requires at least two "
                            "independent eligible source groups under the policy"
                        )
                if supersedes_assessment:
                    sup = conn.execute(
                        "SELECT 1 FROM evidence_assessments "
                        "WHERE assessment_id=? AND case_name=?",
                        (str(supersedes_assessment).strip(), case_name),
                    ).fetchone()
                    if not sup:
                        raise ValueError(
                            f"superseded assessment not found in case '{case_name}'"
                        )
                assessment_id = "as_" + uuid.uuid4().hex
                conn.execute(
                    "INSERT INTO evidence_assessments(assessment_id, case_name, "
                    "evidence_id, status, rationale, policy_version, "
                    "supersedes_assessment_id, created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        assessment_id, case_name, str(evidence_id).strip(),
                        status, safe_rationale, policy,
                        str(supersedes_assessment).strip() or None, _now(),
                    ),
                )
                for group, supporting_id in groups:
                    conn.execute(
                        "INSERT INTO assessment_sources(assessment_id, "
                        "supporting_evidence_id, independence_group, case_name) "
                        "VALUES(?,?,?,?)",
                        (assessment_id, supporting_id, group, case_name),
                    )
                _audit_conn(
                    conn, "evidence.assessed", case_name=case_name,
                    tool_name="add_evidence_assessment",
                    target_type="evidence", target_id=str(evidence_id).strip(),
                    outcome=status,
                    detail={"assessment_id": assessment_id,
                            "policy_version": policy,
                            "independent_groups": len(groups)},
                )
                return assessment_id
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"add_evidence_assessment: {exc}")


def get_observation(observation_id: str, case: str = "default"):
    """Return a sanitized observation dict, or None when absent in the case."""
    case_name = _norm_case(case)
    with _LOCK:
        with _session() as conn:
            row = conn.execute(
                "SELECT observation_id, case_name, tool_name, provider, "
                "source_key, origin, query, query_args_json, raw_output, "
                "output_sha256, output_truncated, source_url, outcome, "
                "sanitizer_version, observed_at, collected_at, expires_at, "
                "created_at FROM observations WHERE observation_id=? AND case_name=?",
                (str(observation_id).strip(), case_name),
            ).fetchone()
    if not row:
        return None
    keys = (
        "observation_id", "case_name", "tool_name", "provider", "source_key",
        "origin", "query", "query_args_json", "raw_output", "output_sha256",
        "output_truncated", "source_url", "outcome", "sanitizer_version",
        "observed_at", "collected_at", "expires_at", "created_at",
    )
    return dict(zip(keys, row))


def get_entity_evidence(entity: str, case: str = "default"):
    """Return case-scoped evidence rows for an entity, with latest status."""
    case_name = _norm_case(case)
    with _LOCK:
        with _session() as conn:
            row = _find(conn, entity, case_name)
            if not row:
                raise ValueError(f"entity not found in case '{case_name}': {entity}")
            rows = conn.execute(
                "SELECT e.evidence_id, e.claim, e.claim_kind, e.confidence, "
                "e.confidence_rationale, e.observation_id, e.created_at "
                "FROM evidence e JOIN entity_evidence ee "
                "ON ee.evidence_id=e.evidence_id AND ee.case_name=e.case_name "
                "WHERE ee.entity_id=? AND e.case_name=? ORDER BY e.created_at, e.rowid",
                (row[0], case_name),
            ).fetchall()
            out = []
            for item in rows:
                latest = conn.execute(
                    "SELECT status FROM evidence_assessments "
                    "WHERE evidence_id=? AND case_name=? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (item[0], case_name),
                ).fetchone()
                out.append({
                    "evidence_id": item[0], "claim": item[1],
                    "claim_kind": item[2], "confidence": item[3],
                    "confidence_rationale": item[4],
                    "observation_id": item[5], "created_at": item[6],
                    "verification_status": latest[0] if latest else "unverified",
                })
    return out


def add_entity(entity_type: str, value: str, source: str = "manual",
               confidence: str = "unknown", notes: str = "",
               case: str = "default", observation_id: str = "") -> str:
    """Store or update an indicator (domain, IP, email, username, onion URL,
    leak mention, hash, wallet, etc.). Safe to call repeatedly.

    Use this for clearnet findings *and* for indicators returned by external
    MCP servers such as Robin. ``case`` selects an isolated investigation
    workspace (default is ``"default"`` for backward compatibility); the
    same type/value may exist independently in different cases.

    Every call also appends an immutable provenance record. Without an
    explicit successful tool ``observation_id`` the record is an unverified
    assertion, never a verified finding.
    """
    try:
        etype = _norm_type(entity_type)
        evalue = _clean(value)
        case_name = _norm_case(case)
        source = evidence.sanitize_text(source, 120).strip() or "manual"
        confidence = evidence.sanitize_text(confidence, 32).strip() or "unknown"
        notes = evidence.sanitize_text(notes, 1000)
        suffix = f" (case={case_name})" if case_name != "default" else ""
        with _LOCK:
            with _session() as conn:
                _ensure_investigation(conn, case_name)
                direct_obs = None
                if observation_id:
                    direct_obs = _get_observation_conn(conn, observation_id, case_name)
                    if not direct_obs or direct_obs[5] != "tool" or direct_obs[8] not in (
                            "success", "empty", "not_found"):
                        raise ValueError(
                            "observation_id must reference a successful tool "
                            "observation in the same case"
                        )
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
                    entity_id = row[0]
                    message = f"updated entity #{row[0]} [{etype}] {evalue}{suffix}"
                else:
                    cur = conn.execute(
                        "INSERT INTO entities(type, value, source, confidence, notes, "
                        "created_at, case_name) VALUES(?,?,?,?,?,?,?)",
                        (etype, evalue, source, confidence, notes, _now(), case_name),
                    )
                    entity_id = cur.lastrowid
                    message = f"added entity #{cur.lastrowid} [{etype}] {evalue}{suffix}"
                if direct_obs is not None:
                    ev_obs = direct_obs[0]
                    claim_kind = "observation"
                    ev_conf = confidence.lower() if confidence.lower() in _EVIDENCE_CONFIDENCE else "unknown"
                else:
                    ev_obs = _insert_observation_conn(
                        conn, case_name, tool_name="add_entity",
                        provider=source, source_key=source,
                        origin="manual", outcome="asserted",
                        query=f"{etype}:{evalue}",
                        query_args={
                            "entity_type": etype, "value": evalue,
                            "source": source, "notes": notes,
                        },
                        raw_output=notes or f"{etype}: {evalue}",
                    )
                    claim_kind = "assertion"
                    ev_conf = "unknown"
                ev_id = _insert_evidence_conn(
                    conn, case_name, observation_id=ev_obs,
                    claim=f"{etype}: {evalue}", claim_kind=claim_kind,
                    confidence=ev_conf,
                    rationale=notes or "Recorded without independent verification",
                    entity_ids=(entity_id,),
                )
                _audit_conn(
                    conn, "entity.recorded", case_name=case_name,
                    tool_name="add_entity", target_type="entity",
                    target_id=str(entity_id), outcome="updated" if row else "added",
                    detail={"evidence_id": ev_id, "claim_kind": claim_kind},
                )
                return utils.redact_secrets(f"{message} (evidence={ev_id})")
    except (TypeError, ValueError, sqlite3.Error) as exc:
        return utils.error(f"add_entity: {exc}")


def _claim_kind_rank(value):
    return {
        "unknown": 0, "hypothesis": 1, "assertion": 2,
        "inference": 3, "observation": 4,
    }.get(str(value or "").lower(), 0)


def _merge_claim_kind(existing, new):
    old = str(existing or "unknown").lower()
    fresh = str(new or "unknown").lower()
    return fresh if _claim_kind_rank(fresh) > _claim_kind_rank(old) else old


def link_entities(source: str, target: str, relation: str, notes: str = "",
                  case: str = "default", provenance: str = "",
                  confidence: str = "unknown",
                  observation_id: str = "") -> str:
    """Create a directed edge between two stored entities in one case.

    ``source``/``target`` accept an entity id (`12`), a `type:value` pair, or a
    unique value. Both entities must exist in the same investigation case
    (call ``add_entity`` first). Every call appends evidence for the edge;
    without an explicit successful tool ``observation_id`` it is recorded as
    an unverified assertion.
    """
    try:
        relation = utils.clean_text(evidence.sanitize_text(relation, 120))
        if not relation:
            raise ValueError("relation must not be empty")
        notes = evidence.sanitize_text(notes, 1000)
        prov = evidence.sanitize_text(provenance, 120).strip()
        if str(confidence).strip().lower() not in _EVIDENCE_CONFIDENCE:
            raise ValueError("confidence must be one of: unknown, low, medium, high")
        conf = str(confidence).strip().lower()
        case_name = _norm_case(case)
        with _LOCK:
            with _session() as conn:
                _ensure_investigation(conn, case_name)
                src = _find(conn, source, case_name)
                dst = _find(conn, target, case_name)
                if not src:
                    raise ValueError(f"source entity not found: {source}")
                if not dst:
                    raise ValueError(f"target entity not found: {target}")
                if src[0] == dst[0]:
                    raise ValueError("refusing to link an entity to itself")
                direct_obs = None
                if observation_id:
                    direct_obs = _get_observation_conn(conn, observation_id, case_name)
                    if not direct_obs or direct_obs[5] != "tool" or direct_obs[8] not in (
                            "success", "empty", "not_found"):
                        raise ValueError(
                            "observation_id must reference a successful tool "
                            "observation in the same case"
                        )
                existing = conn.execute(
                    "SELECT id, source, confidence, claim_kind, confidence_rationale "
                    "FROM links WHERE src_id=? AND dst_id=? AND relation=?",
                    (src[0], dst[0], relation),
                ).fetchone()
                if direct_obs is not None:
                    ev_obs = direct_obs[0]
                    claim_kind = "observation"
                    source_name = prov or "observed"
                    ev_conf = conf
                else:
                    ev_obs = _insert_observation_conn(
                        conn, case_name, tool_name="link_entities",
                        provider=prov, source_key=prov or "manual",
                        origin="manual", outcome="asserted",
                        query=f"{src[2]} --{relation}--> {dst[2]}",
                        query_args={
                            "source": source, "target": target,
                            "relation": relation, "notes": notes,
                            "provenance": prov,
                        },
                        raw_output=notes or f"{src[2]} {relation} {dst[2]}",
                    )
                    claim_kind = "assertion"
                    source_name = prov or "manual"
                    ev_conf = "unknown"
                if existing:
                    link_id = existing[0]
                    merged_source = _merge_sources(existing[1], source_name)
                    merged_conf = _stronger_confidence(existing[2], ev_conf)
                    merged_kind = _merge_claim_kind(existing[3], claim_kind)
                    rationale = existing[4] or notes
                    conn.execute(
                        "UPDATE links SET source=?, confidence=?, claim_kind=?, "
                        "confidence_rationale=? WHERE id=?",
                        (merged_source, merged_conf, merged_kind, rationale, link_id),
                    )
                    duplicate = True
                else:
                    cur = conn.execute(
                        "INSERT INTO links(src_id, dst_id, relation, notes, created_at, "
                        "case_name, source, confidence, claim_kind, confidence_rationale) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            src[0], dst[0], relation, notes, _now(), case_name,
                            source_name, ev_conf, claim_kind, notes,
                        ),
                    )
                    link_id = cur.lastrowid
                    duplicate = False
                ev_id = _insert_evidence_conn(
                    conn, case_name, observation_id=ev_obs,
                    claim=f"{src[2]} {relation} {dst[2]}",
                    claim_kind=claim_kind, confidence=ev_conf,
                    rationale=notes or "Relationship recorded without independent verification",
                    link_ids=(link_id,),
                )
                _audit_conn(
                    conn, "link.recorded", case_name=case_name,
                    tool_name="link_entities", target_type="link",
                    target_id=str(link_id),
                    outcome="duplicate" if duplicate else "created",
                    detail={"evidence_id": ev_id, "claim_kind": claim_kind},
                )
                if duplicate:
                    return utils.redact_secrets(
                        f"relationship already exists: #{src[0]} --{relation}--> "
                        f"#{dst[0]} (evidence={ev_id})"
                    )
                return utils.redact_secrets(
                    f"linked #{src[0]} [{src[1]}] {src[2]} "
                    f"--{relation}--> #{dst[0]} [{dst[1]}] {dst[2]} (evidence={ev_id})"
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
        content = evidence.sanitize_text("\n".join(lines))

        os.makedirs(REPORT_DIR, exist_ok=True)
        utils.secure_dir(REPORT_DIR, 0o700)
        path = os.path.join(
            REPORT_DIR, f"starling_{stamp.strftime('%Y%m%d_%H%M%S_%f')[:-3]}.md"
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            utils.secure_file(path, 0o600)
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


def _encode_json(value, *, compact=False):
    """Serialize *value* as valid, UTF-8-transport-safe JSON text."""
    kwargs = {"ensure_ascii": False}
    if compact:
        kwargs["separators"] = (",", ":")
    else:
        kwargs["indent"] = 2
    text = json.dumps(value, **kwargs)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates (possible in legacy rows) cannot cross stdio as raw
        # UTF-8; escaping keeps the document valid JSON and parseable.
        kwargs["ensure_ascii"] = True
        text = json.dumps(value, **kwargs)
    return text


def _export_graph_json(payload):
    """Return valid JSON for a graph, truncating structurally when too big.

    ``utils.finalize`` is deliberately not used here: its whitespace cleanup
    and mid-string truncation can corrupt JSON. Values are still sanitized
    (including configured-secret redaction) before serialization. Oversized
    output switches to a compact envelope listing retained nodes/edges and
    explicit totals/omissions, always within ``utils.MAX_CHARS``.
    """
    try:
        limit = int(getattr(utils, "MAX_CHARS", 3500))
    except (TypeError, ValueError):
        limit = 3500
    limit = max(2, limit)
    try:
        safe = evidence.sanitize_data(payload)
    except Exception as exc:  # noqa: BLE001 - fail closed as tool error text
        return utils.error(f"export_graph: {exc}")
    full = _encode_json(safe)
    if len(full) <= limit:
        return full

    nodes = list(safe.get("nodes") or [])
    edges = list(safe.get("edges") or [])
    base = {
        "case": safe.get("case", "default"),
        "format": "json",
        "truncated": True,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "omitted_nodes": len(nodes),
        "omitted_edges": len(edges),
        "nodes": [],
        "edges": [],
    }

    def envelope(selected_nodes, selected_edges):
        body = dict(base)
        body["nodes"] = selected_nodes
        body["edges"] = selected_edges
        body["omitted_nodes"] = len(nodes) - len(selected_nodes)
        body["omitted_edges"] = len(edges) - len(selected_edges)
        return _encode_json(body, compact=True)

    if len(envelope([], [])) > limit:
        for fallback in (
            {"case": base["case"], "format": "json", "truncated": True,
             "node_count": len(nodes), "edge_count": len(edges)},
            {"truncated": True},
            {},
        ):
            text = _encode_json(fallback, compact=True)
            if len(text) <= limit:
                return text
        return "{}"

    # Binary-search the largest node prefix that fits with no edges (adding a
    # node always grows output more than the omitted-node digits can shrink).
    lo, hi, best = 0, len(nodes), 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if len(envelope(nodes[:mid], [])) <= limit:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    while best < len(nodes) and len(envelope(nodes[:best + 1], [])) <= limit:
        best += 1
    while best > 0 and len(envelope(nodes[:best], [])) > limit:
        best -= 1
    selected_nodes = nodes[:best]
    selected_ids = {node.get("id") for node in selected_nodes}
    eligible_edges = [
        edge for edge in edges
        if edge.get("source_id") in selected_ids
        and edge.get("target_id") in selected_ids
    ]

    lo, hi, best_edge = 0, len(eligible_edges), 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if len(envelope(selected_nodes, eligible_edges[:mid])) <= limit:
            best_edge = mid
            lo = mid + 1
        else:
            hi = mid - 1
    while (best_edge < len(eligible_edges)
           and len(envelope(selected_nodes,
                            eligible_edges[:best_edge + 1])) <= limit):
        best_edge += 1
    while (best_edge > 0
           and len(envelope(selected_nodes,
                            eligible_edges[:best_edge])) > limit):
        best_edge -= 1
    result = envelope(selected_nodes, eligible_edges[:best_edge])
    if len(result) > limit:  # defensive; never slice a JSON document
        empty = envelope([], [])
        return empty if len(empty) <= limit else "{}"
    return result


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
        return _export_graph_json(payload)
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
