# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Phase 2A automatic sanitized observation capture regression tests."""

import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import types
import unittest
from datetime import datetime

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

os.environ.setdefault("STARLING_SSRF_RESOLVE", "0")

import cache  # noqa: E402
import capture  # noqa: E402
import correlation  # noqa: E402
import evidence  # noqa: E402
import server  # noqa: E402
import utils  # noqa: E402
from modules import domain_recon, ip_intel, web_osint  # noqa: E402

V1_CHECKSUM = "6527a8a8079681dfe538f9313771a4e6721c63b72bf87a3e64e9514708483afe"
V2_CHECKSUM = "0795580eccf867e3236c476afc28fa6d81b01a2e7b4fc3b7d6fb5559cb6327d1"
PROMOTABLE = ("success", "empty", "not_found")


def _make_current_v0(path):
    conn = sqlite3.connect(path)
    try:
        conn.executescript("""
CREATE TABLE entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual', confidence TEXT NOT NULL DEFAULT 'unknown',
    notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    case_name TEXT NOT NULL DEFAULT 'default', UNIQUE(case_name, type, value));
CREATE TABLE links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    UNIQUE(src_id, dst_id, relation));
INSERT INTO entities(id,type,value,source,confidence,notes,created_at,case_name)
VALUES(7,'domain','legacy.example','manual','unknown','','2026-01-01T00:00:00Z','default');
INSERT INTO entities(id,type,value,source,confidence,notes,created_at,case_name)
VALUES(8,'ip','8.8.8.8','manual','unknown','','2026-01-01T00:00:00Z','default');
INSERT INTO links(id,src_id,dst_id,relation,notes,created_at)
VALUES(5,7,8,'resolves-to','','2026-01-01T00:00:00Z');
""")
        conn.commit()
    finally:
        conn.close()


def _make_version_db(path, version):
    """Create a database with the real v1 or v2 schema, rows and checksums."""
    _make_current_v0(path)
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        evidence._apply_v1(conn)
        if version >= 2:
            evidence._apply_v2(conn)
        conn.execute("""
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    checksum   TEXT NOT NULL
)""")
        conn.execute(
            "INSERT INTO schema_migrations(version, name, applied_at, checksum) "
            "VALUES(1, 'baseline_entity_graph', '2026-01-01T00:00:00Z', ?)",
            (evidence._migration_checksum(1),))
        if version >= 2:
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at, checksum) "
                "VALUES(2, 'evidence_provenance_foundation', "
                "'2026-01-01T00:00:00Z', ?)",
                (evidence._migration_checksum(2),))
        conn.commit()
        conn.execute(f"PRAGMA user_version = {int(version)}")
    finally:
        conn.close()


def _all_db_bytes(path):
    data = bytearray()
    for suffix in ("", "-wal", "-shm"):
        full = path + suffix
        if os.path.exists(full):
            with open(full, "rb") as fh:
                data.extend(fh.read())
    return bytes(data)


def _parse_stamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


class CaptureBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="starling-p2a-")
        self.db_path = os.path.join(self.tmp, "entities.db")
        self.backup_dir = os.path.join(self.tmp, "backups")
        self._saved = (
            correlation.DB_PATH, correlation.REPORT_DIR, cache.DB_PATH,
            os.environ.get("STARLING_BACKUP_DIR"),
        )
        correlation.DB_PATH = self.db_path
        correlation.REPORT_DIR = os.path.join(self.tmp, "reports")
        cache.DB_PATH = os.path.join(self.tmp, "cache.db")
        os.environ["STARLING_BACKUP_DIR"] = self.backup_dir
        utils.reset_rate_limiter()
        capture.reset_diagnostics()

    def tearDown(self):
        old_db, old_reports, old_cache, old_backup = self._saved
        correlation.DB_PATH = old_db
        correlation.REPORT_DIR = old_reports
        cache.DB_PATH = old_cache
        if old_backup is None:
            os.environ.pop("STARLING_BACKUP_DIR", None)
        else:
            os.environ["STARLING_BACKUP_DIR"] = old_backup

    def _query(self, sql, params=()):
        conn = correlation._connect()
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def _raw_query(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def _observations(self):
        return self._query(
            "SELECT observation_id, case_name, tool_name, provider, source_key, "
            "origin, query, query_args_json, raw_output, source_url, outcome, "
            "observed_at, expires_at FROM observations ORDER BY rowid")

    def _tagged_spec(self, source_key="dns", outcome="success", complete=True,
                     reason_code="spec", raw_output=None, provider=None,
                     tool_name="dns_lookup", query="example.com",
                     query_args=None, observed_at="", expires_at=""):
        entry = capture.REGISTRY[tool_name]
        spec = {
            "case_name": "default",
            "tool_name": tool_name,
            "provider": provider or entry["providers"][source_key],
            "source_key": source_key,
            "origin": "tool",
            "query": query,
            "query_args": query_args or {},
            "raw_output": raw_output if raw_output is not None else "visible result",
            "outcome": outcome,
            "source_url": "",
            "observed_at": observed_at,
            "expires_at": expires_at,
        }
        return spec


class RegistryPolicyTests(CaptureBase):
    def test_registry_covers_catalog_and_disables_non_collectors(self):
        entry = capture.REGISTRY
        self.assertEqual(entry["username_variants"]["capture"], False)
        self.assertEqual(entry["domain_permutations"]["capture"], False)
        for disabled in (
            "add_entity", "link_entities", "list_entities",
            "get_investigation_graph", "generate_report", "suggest_pivots",
            "export_graph", "cache_stats", "starling_status",
        ):
            self.assertFalse(entry[disabled]["capture"], disabled)
            self.assertEqual(capture.capture_summary_for_tool(disabled)["capture"],
                             False)
        tools = {name: func for name, func, _desc in server.TOOLS}
        for name, func in tools.items():
            self.assertIn(name, entry)
            summary = capture.capture_summary_for_tool(name)
            self.assertTrue(summary["registered"])
            if summary["capture"]:
                self.assertTrue(summary["allowed_source_keys"], name)
                for provider in summary["providers"].values():
                    self.assertTrue(provider, name)
                allowed_fields = set(summary["query_fields"])
                self.assertTrue(allowed_fields, name)
                parameter_names = set(
                    __import__("inspect").signature(func).parameters)
                self.assertTrue(allowed_fields <= parameter_names,
                                (name, allowed_fields, parameter_names))
        for optional in ("virustotal_lookup", "hibp_lookup"):
            self.assertTrue(entry[optional]["capture"])

    def test_source_policy_v2_alias_groups_and_eligibility(self):
        self._query("PRAGMA user_version")
        rows = self._query(
            "SELECT source_key, independence_group, corroboration_eligible "
            "FROM source_policy WHERE policy_version = 2")
        policy = {key: (group, eligible) for key, group, eligible in rows}
        self.assertEqual(policy["username_enumeration"],
                         ("username_enumeration", 0))
        self.assertEqual(policy["username_probe"], ("username_probe", 0))
        for key in ("http_fingerprint", "http_page", "robots_txt"):
            self.assertEqual(policy[key], ("direct_http", 1))
        for key in ("shodan_internetdb", "shodan"):
            self.assertEqual(policy[key], ("shodan", 1))
        self.assertEqual(policy["sherlock"], ("username_enumeration", 0))
        self.assertEqual(policy["maigret"], ("username_enumeration", 0))
        self.assertEqual(policy["whois_lookup"], ("registration_data", 1))
        self.assertEqual(policy["rdap"], ("registration_data", 1))
        self.assertEqual(policy["crt.sh"], ("ct_logs", 1))
        self.assertEqual(policy["certspotter"], ("ct_logs", 1))
        self.assertEqual(policy["github"], ("github_public", 1))
        self.assertEqual(policy["github_osint"], ("github_public", 1))
        v1 = self._query(
            "SELECT COUNT(*) FROM source_policy WHERE policy_version = 1")[0][0]
        self.assertEqual(v1, len(evidence._POLICY_SEED))


class MigrationV3Tests(CaptureBase):
    def test_fresh_db_v3_no_backup_and_checksums(self):
        evidence.ensure_migrated(self.db_path)
        self.assertEqual(
            self._raw_query("PRAGMA user_version")[0][0], 3)
        self.assertEqual(evidence.get_backup_inventory(self.db_path)["backups"], [])
        rows = self._raw_query(
            "SELECT version, checksum FROM schema_migrations ORDER BY version")
        self.assertEqual([row[0] for row in rows], [1, 2, 3])
        self.assertEqual(rows[0][1], V1_CHECKSUM)
        self.assertEqual(rows[1][1], V2_CHECKSUM)
        self.assertEqual(rows[2][1], evidence._migration_checksum(3))
        self.assertEqual(evidence.SCHEMA_VERSION, 3)
        self.assertEqual(evidence.SOURCE_POLICY_VERSION, 2)
        obs = correlation.record_observation(
            "dns_lookup", query="example.com", raw_output="result",
            source_key="dns", provider="DNS resolver", outcome="incomplete")
        self.assertTrue(obs.startswith("obs_"), obs)
        self.assertEqual(
            self._query("SELECT outcome FROM observations WHERE observation_id=?",
                        (obs,))[0][0], "incomplete")

    def test_v0_database_migrates_to_v3_with_verified_backup(self):
        _make_current_v0(self.db_path)
        listed = correlation.list_entities()
        self.assertIn("legacy.example", listed)
        self.assertEqual(self._query("PRAGMA user_version")[0][0], 3)
        versions = [row[0] for row in self._query(
            "SELECT version FROM schema_migrations ORDER BY version")]
        self.assertEqual(versions, [1, 2, 3])
        inventory = evidence.get_backup_inventory(self.db_path)["backups"]
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["from_version"], 0)
        self.assertEqual(inventory[0]["status"], "migration_succeeded")
        self.assertTrue(os.path.exists(inventory[0]["path"]))

    def test_v1_database_migrates_to_v3_preserving_rows(self):
        _make_version_db(self.db_path, 1)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("UPDATE entities SET value='v1.example' WHERE id=7")
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(self._raw_query("PRAGMA user_version")[0][0], 1)
        evidence.ensure_migrated(self.db_path)
        self.assertEqual(self._query("PRAGMA user_version")[0][0], 3)
        self.assertEqual(self._query(
            "SELECT version FROM schema_migrations ORDER BY version"),
            [(1,), (2,), (3,)])
        self.assertEqual(self._query(
            "SELECT value FROM entities WHERE id=7")[0][0], "v1.example")
        self.assertEqual(self._query(
            "SELECT relation FROM links WHERE id=5")[0][0], "resolves-to")
        inventory = evidence.get_backup_inventory(self.db_path)["backups"]
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["from_version"], 1)
        self.assertEqual(inventory[0]["status"], "migration_succeeded")
        obs = correlation.record_observation(
            "dns_lookup", source_key="dns", raw_output="ok",
            outcome="incomplete")
        self.assertTrue(obs.startswith("obs_"), obs)
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM source_policy "
                        "WHERE policy_version=2")[0][0],
            len(evidence._POLICY_SEED_V2))

    def test_v2_database_migrates_to_v3_preserving_ids_evidence_and_triggers(self):
        _make_version_db(self.db_path, 2)
        obs = "obs_" + "a" * 32
        ev = "ev_" + "b" * 32
        digest = __import__("hashlib").sha256(b"v2 visible").hexdigest()
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "INSERT INTO observations(observation_id, case_name, tool_name, "
                "provider, source_key, origin, query, query_args_json, raw_output, "
                "output_sha256, output_truncated, source_url, outcome, "
                "sanitizer_version, observed_at, collected_at, expires_at, "
                "created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (obs, "default", "dns_lookup", "DNS resolver", "dns", "tool",
                 "v2.example", "{\"domain\":\"v2.example\"}", "v2 visible",
                 digest, 0, "", "success", evidence.SANITIZER_VERSION,
                 "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", None,
                 "2026-01-01T00:00:00Z"))
            conn.execute(
                "INSERT INTO evidence(evidence_id, case_name, observation_id, "
                "claim, claim_kind, confidence, confidence_rationale, "
                "supersedes_evidence_id, sanitizer_version, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (ev, "default", obs, "v2 evidence", "observation", "unknown",
                 "", None, evidence.SANITIZER_VERSION, "2026-01-01T00:00:00Z"))
            conn.execute(
                "INSERT INTO entity_evidence(entity_id, evidence_id, case_name) "
                "VALUES(7, ?, 'default')", (ev,))
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(self._raw_query("PRAGMA user_version")[0][0], 2)
        evidence.ensure_migrated(self.db_path)
        self.assertEqual(self._query("PRAGMA user_version")[0][0], 3)
        self.assertEqual(self._query(
            "SELECT version FROM schema_migrations ORDER BY version"),
            [(1,), (2,), (3,)])
        row = self._query(
            "SELECT observation_id, raw_output, outcome FROM observations "
            "WHERE observation_id=?", (obs,))
        self.assertEqual(row, [(obs, "v2 visible", "success")])
        self.assertEqual(self._query(
            "SELECT observation_id FROM evidence WHERE evidence_id=?", (ev,)),
            [(obs,)])
        self.assertEqual(self._query(
            "SELECT evidence_id FROM entity_evidence WHERE entity_id=7"), [(ev,)])
        self.assertEqual(self._query("PRAGMA foreign_key_check"), [])
        triggers = {r[0] for r in self._query(
            "SELECT name FROM sqlite_master WHERE type='trigger'")}
        for expected in (
            "observations_no_update", "observations_no_delete",
            "observations_asserted_origin_guard", "evidence_observation_guard",
            "evidence_assertion_guard",
            "evidence_assessments_corroboration_guard",
            "assessment_sources_guard",
        ):
            self.assertIn(expected, triggers)
        inventory = evidence.get_backup_inventory(self.db_path)["backups"]
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["from_version"], 2)
        self.assertEqual(inventory[0]["status"], "migration_succeeded")
        backup = inventory[0]["path"]
        bc = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
        try:
            self.assertEqual(bc.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(
                bc.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 1)
        finally:
            bc.close()
        # Historical rows are immutable after the rebuild too.
        conn = sqlite3.connect(self.db_path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE observations SET outcome='empty'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM observations")
        finally:
            conn.close()

    def test_v3_tampered_checksum_is_refused(self):
        evidence.ensure_migrated(self.db_path)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "UPDATE schema_migrations SET checksum='tampered' WHERE version=3")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(RuntimeError):
            evidence.ensure_migrated(self.db_path)


class CaptureOutcomeTests(CaptureBase):
    def test_six_outcomes_and_advisory_expiry(self):
        outcomes = ("success", "empty", "not_found",
                    "transient_error", "incomplete", "error")
        for outcome in outcomes:
            complete = outcome not in ("transient_error", "incomplete")
            text = f"visible {outcome}"
            tagged = capture.annotate(
                text, source_key="dns", outcome=outcome,
                complete=complete, reason_code=f"test_{outcome}")
            report = capture.observe_tool_result(
                "dns_lookup", tagged, str(tagged),
                {"domain": "example.com"})
            self.assertTrue(report.attempted, outcome)
            self.assertEqual(len(report.committed), 1, outcome)
            self.assertEqual(report.committed[0]["outcome"], outcome)
        rows = self._observations()
        self.assertEqual(len(rows), 6)
        self.assertEqual([row[10] for row in rows], list(outcomes))
        for row in rows:
            outcome = row[10]
            expires = _parse_stamp(row[12])
            observed = _parse_stamp(row[11])
            days = (expires - observed).days
            self.assertEqual(days, 90 if outcome in PROMOTABLE else 30, outcome)
            self.assertEqual(row[1], "default")
            self.assertEqual(row[5], "tool")
            self.assertEqual(row[3], "DNS resolver")
        for table in ("evidence", "evidence_assessments", "evidence_links",
                      "entity_evidence", "link_evidence"):
            count = self._query(f"SELECT COUNT(*) FROM {table}")[0][0]
            self.assertEqual(count, 0, table)
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM entities")[0][0], 0)

    def test_default_case_only_and_nonpromotable_cannot_promote(self):
        bad = capture.annotate(
            "visible", source_key="dns", outcome="success",
            reason_code="x")
        report = capture.observe_tool_result(
            "dns_lookup", bad, str(bad), {"domain": "example.com"})
        obs_id = report.committed[0]["observation_id"]
        self.assertEqual(self._query(
            "SELECT COUNT(*) FROM observations WHERE case_name<>'default'")[0][0],
            0)
        bad_spec = self._tagged_spec(outcome="success", source_key="dns")
        bad_spec["case_name"] = "case-x"
        result = correlation.capture_observations([bad_spec])
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "case_not_default")
        self.assertEqual(len(self._observations()), 1)

        correlation.add_entity("domain", "example.com")
        entity_evidence = self._query(
            "SELECT COUNT(*) FROM evidence")[0][0]
        nonpromotable_ids = []
        for outcome, complete in (
            ("incomplete", False), ("transient_error", False), ("error", True),
        ):
            tagged = capture.annotate(
                "visible", source_key="dns", outcome=outcome,
                complete=complete, reason_code="nonpromotable")
            r = capture.observe_tool_result(
                "dns_lookup", tagged, str(tagged), {"domain": "example.com"})
            oid = r.committed[0]["observation_id"]
            nonpromotable_ids.append(oid)
            promoted = correlation.record_evidence(
                f"claim {outcome}", claim_kind="observation",
                observation_id=oid, entity="domain:example.com")
            self.assertTrue(promoted.startswith("[error]"), promoted)
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM evidence")[0][0], entity_evidence)
        for oid in nonpromotable_ids:
            self.assertEqual(self._query(
                "SELECT COUNT(*) FROM evidence WHERE observation_id=?",
                (oid,))[0][0], 0)

        manual = correlation.record_observation(
            "dns_lookup", source_key="dns", raw_output="manual assertion",
            origin="manual", outcome="asserted")
        self.assertTrue(manual.startswith("obs_"), manual)
        # Automatic capture rejects asserted metadata and never creates evidence.
        asserted = capture.annotate(
            "visible", source_key="dns", outcome="asserted",
            reason_code="bad")
        failed = capture.observe_tool_result(
            "dns_lookup", asserted, str(asserted), {"domain": "example.com"})
        self.assertTrue(failed.failure_reason)
        self.assertEqual(failed.failure_reason, "invalid_outcome")
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM evidence_assessments")[0][0], 0)
        self.assertIsNotNone(obs_id)

    def test_metadata_validation_and_dispatch_errors_fail_closed(self):
        raw_secret = "SECRET_METADATA_VALUE_123"
        cases = [
            (capture.TaggedText("visible", ({"source_key": raw_secret,
                                             "outcome": "success"},)),
             "source_not_allowed"),
            (capture.TaggedText("visible", ({"source_key": "dns",
                                             "outcome": "success",
                                             "provider": raw_secret},)),
             "metadata_invalid"),
            (capture.TaggedText("visible", (
                {"source_key": "dns", "outcome": "success"},
                {"source_key": "dns", "outcome": "empty"})),
             "metadata_invalid"),
            (capture.annotate("visible", source_key="dns",
                              outcome="success", complete=False),
             "inconsistent_completeness"),
            (capture.annotate("visible", source_key="dns",
                              outcome="incomplete", complete=True),
             "inconsistent_completeness"),
            (capture.annotate("[error] dns failed", source_key="dns",
                              outcome="success"),
             "metadata_inconsistent"),
            (capture.annotate("visible", source_key="dns",
                              outcome="error"),
             ""),
        ]
        for tagged, reason in cases:
            report = capture.observe_tool_result(
                "dns_lookup", tagged, str(tagged), {"domain": raw_secret})
            if not reason:
                self.assertTrue(report.committed)
                continue
            self.assertFalse(report.committed)
            self.assertEqual(report.failure_reason, reason)
        duplicate = capture.annotate_entries("visible", [
            {"source_key": "shodan_internetdb", "outcome": "success",
             "raw_output": "a"},
            {"source_key": "shodan_internetdb", "outcome": "empty",
             "raw_output": "b"},
        ])
        dup_report = capture.observe_tool_result(
            "ip_ports", duplicate, "visible", {"ip": "8.8.8.8"})
        self.assertFalse(dup_report.committed)
        self.assertEqual(dup_report.failure_reason, "duplicate_source")
        diag = capture.diagnostics()
        self.assertGreaterEqual(diag["failures"], len(cases))
        self.assertIn("metadata", diag["failure_stages"])
        blob = json.dumps(diag)
        self.assertNotIn(raw_secret, blob)
        audit_blob = "\n".join(
            str(cell) for row in self._query(
                "SELECT * FROM audit_log WHERE action LIKE 'observation.%'")
            for cell in row)
        self.assertNotIn(raw_secret, audit_blob)
        self.assertIn("capture_failed", audit_blob)

    def test_provider_scoped_metadata_requires_raw_output_per_entry(self):
        good_entries = [
            {"source_key": "shodan_internetdb", "outcome": "success",
             "reason_code": "internetdb", "raw_output": "idb-only"},
            {"source_key": "shodan", "outcome": "empty",
             "reason_code": "full_none", "raw_output": "shodan-only"},
        ]
        text = "combined visible output"
        report = capture.observe_tool_result(
            "ip_ports", capture.annotate_entries(text, good_entries), text,
            {"ip": "8.8.8.8"})
        self.assertTrue(report.attempted)
        self.assertEqual(len(report.committed), 2)
        rows = self._observations()
        self.assertEqual([row[4] for row in rows],
                         ["shodan_internetdb", "shodan"])
        self.assertEqual([row[8] for row in rows],
                         ["idb-only", "shodan-only"])
        self.assertEqual({row[3] for row in rows},
                         {"Shodan InternetDB", "Shodan API"})
        missing_raw = [
            {"source_key": "shodan_internetdb", "outcome": "success"},
            {"source_key": "shodan", "outcome": "success",
             "raw_output": "shodan-only"},
        ]
        failed = capture.observe_tool_result(
            "ip_ports", capture.annotate_entries(text, missing_raw), text,
            {"ip": "1.1.1.1"})
        self.assertFalse(failed.committed)
        self.assertEqual(failed.failure_reason, "metadata_invalid")
        bad_key = [{"source_key": "dns", "outcome": "success",
                    "raw_output": "x"}]
        failed = capture.observe_tool_result(
            "ip_ports", capture.annotate_entries(text, bad_key), text,
            {"ip": "1.1.1.1"})
        self.assertEqual(failed.failure_reason, "source_not_allowed")
        self.assertEqual(len(self._observations()), 2)

    def test_fallback_classifiers_unknown_and_provider_scoped_fail_closed(self):
        def run(tool, text, args=None):
            return capture.observe_tool_result(tool, text, text, args or {})

        self.assertIsNone(capture.classify_text("nope", "anything"))
        report = run("dns_lookup", "unrecognized output", {"domain": "x.test"})
        self.assertFalse(report.committed)
        self.assertEqual(report.skipped_reason, "unknown_outcome")
        self.assertEqual(
            capture.classify_text("ip_ports", "[error] ip_ports 8.8.8.8: boom",
                                  capture.REGISTRY["ip_ports"]),
            None)
        self.assertEqual(
            capture.classify_text("dns_lookup", "[error] timed out",
                                  capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "transient_error")
        self.assertEqual(
            capture.classify_text("dns_lookup", "[error] HTTP 503",
                                  capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "transient_error")
        self.assertEqual(
            capture.classify_text("dns_lookup", "[error] bad argument",
                                  capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "error")
        self.assertEqual(
            capture.classify_text(
                "whois_lookup", "WHOIS example.com",
                capture.REGISTRY["whois_lookup"])[0],
            {"source_key": "whois_lookup", "outcome": "error",
             "complete": True, "reason_code": "whois_ambiguous_empty"})
        self.assertEqual(
            capture.classify_text(
                "email_security",
                "Email security for example.com\n- note: no SPF, DMARC or "
                "common-selector DKIM records",
                capture.REGISTRY["email_security"])[0]["outcome"],
            "error")
        self.assertEqual(
            capture.classify_text(
                "dns_lookup", "A example.com: 1 record(s)\n- 93.184.216.34",
                capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "success")
        self.assertEqual(
            capture.classify_text(
                "dns_lookup", "A example.com: nxdomain",
                capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "not_found")
        self.assertEqual(
            capture.classify_text(
                "dns_lookup", "A example.com: no records",
                capture.REGISTRY["dns_lookup"])[0]["outcome"],
            "empty")
        self.assertEqual(
            capture.classify_text(
                "username_search",
                "profiles for 'alice': 1 page(s) via http probe [cached]\n"
                "- note: 1 of 2 site(s) failed transiently; coverage incomplete",
                capture.REGISTRY["username_search"])[0]["outcome"],
            "incomplete")
        rows = self._observations()
        self.assertEqual(rows, [])

    def test_url_sanitizer_policies_and_rejections(self):
        self.assertEqual(
            capture.sanitize_url(
                "HTTPS://user:pass@Example.COM:8443/a/b?token=SECRET#frag",
                policy="origin"),
            "https://example.com:8443/")
        self.assertEqual(
            capture.sanitize_url("http://example.com:80/x?y=1", policy="origin"),
            "http://example.com/")
        self.assertEqual(
            capture.sanitize_url("https://[2001:0db8::1]:443/a", policy="origin"),
            "https://[2001:db8::1]/")
        for bad in (
            "ftp://example.com/x", "file:///etc/passwd", "javascript:alert(1)",
            "//example.com/path", "https://user@:443/",
            "https://example.com:99999/", "https://exa mple.com/",
            "https://example.com\\evil", "https://example.com/\x00",
        ):
            self.assertIsNone(capture.sanitize_url(bad), bad)
        self.assertEqual(
            capture.sanitize_url("https://example.com/docs/page",
                                 policy="safe_path"),
            "https://example.com/docs/page")
        high_entropy = "".join((
            "Zm9v", "YmFy", "YmF6", "cXV4", "MTIz", "NDU2", "Nzg5", "MDEy",
            "MzQ1"))
        for unsafe in (
            "/user/profile", "/api/session/x", "/files/@someone",
            "/0123456789abcdef0123456789abcdef",
            "/a/" + high_entropy,
            "/a/%40someone", "/a/..",
        ):
            self.assertEqual(
                capture.sanitize_url("https://example.com" + unsafe,
                                     policy="safe_path"),
                "https://example.com/", unsafe)
        self.assertIsNone(capture.sanitize_url(
            "https://example.com/a/b\\c", policy="safe_path"))
        self.assertEqual(
            capture.sanitize_url(
                "https://user:pw@Example.com:8443/other?q=1#x",
                policy="literal_path", literal_path="/robots.txt"),
            "https://example.com:8443/robots.txt")
        self.assertEqual(
            capture.sanitize_url("https://example.com/x",
                                 policy="literal_path",
                                 literal_path="/bad?path"),
            "https://example.com/")

    def test_url_query_args_and_source_url_are_minimized_and_redacted(self):
        text = "fingerprint visible token=URLSECRET"
        tagged = capture.annotate(
            text, source_key="http_fingerprint", outcome="success",
            reason_code="fp")
        report = capture.observe_tool_result(
            "http_fingerprint", tagged, utils.redact_secrets(text),
            {"url": "https://user:pw@Example.COM:8443/private?token=URLSECRET#f"})
        self.assertTrue(report.committed)
        row = self._observations()[0]
        args = json.loads(row[7])
        self.assertEqual(args["url"], "https://example.com:8443/")
        self.assertEqual(row[6], "https://example.com:8443/")
        self.assertEqual(row[9], "https://example.com:8443/")
        self.assertNotIn("URLSECRET", row[8])
        self.assertNotIn("user:pw", row[7])

        robots = capture.annotate(
            "robots", source_key="robots_txt", outcome="success",
            reason_code="rules")
        capture.observe_tool_result(
            "robots_txt", robots, "robots",
            {"url": "https://Example.com:8443/secret?token=ROBOTSECRET#frag"})
        row = self._observations()[-1]
        self.assertEqual(json.loads(row[7])["url"],
                         "https://example.com:8443/robots.txt")
        self.assertEqual(row[6], "https://example.com:8443/robots.txt")
        self.assertEqual(row[9], "https://example.com:8443/robots.txt")
        self.assertNotIn("ROBOTSECRET", str(row))

        bad_url = capture.annotate(
            "bad", source_key="http_fingerprint", outcome="error",
            reason_code="bad")
        report = capture.observe_tool_result(
            "http_fingerprint", bad_url, "bad",
            {"url": "javascript:alert(1)"})
        self.assertTrue(report.committed)
        row = self._observations()[-1]
        self.assertEqual(json.loads(row[7]), {})
        self.assertEqual(row[6], "")
        self.assertEqual(row[9], "")

    def test_capture_failure_is_atomic_typed_and_leaves_output_unchanged(self):
        entries = [
            {"source_key": "shodan_internetdb", "outcome": "success",
             "reason_code": "idb", "raw_output": "idb"},
            {"source_key": "shodan", "outcome": "success",
             "reason_code": "full", "raw_output": "full"},
        ]
        text = "visible combined"
        tagged = capture.annotate_entries(text, entries)
        original = correlation._insert_observation_conn
        calls = {"n": 0}

        def flaky(conn, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise sqlite3.OperationalError("disk full")
            return original(conn, *args, **kwargs)

        correlation._insert_observation_conn = flaky
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                report = capture.observe_tool_result(
                    "ip_ports", tagged, text, {"ip": "8.8.8.8"})
        finally:
            correlation._insert_observation_conn = original
        self.assertTrue(report.attempted)
        self.assertFalse(report.committed)
        self.assertEqual(report.failure_stage, "storage")
        self.assertEqual(report.failure_reason, "storage_failed")
        self.assertEqual(report.error_type, "OperationalError")
        self.assertEqual(calls["n"], 2)
        self.assertEqual(self._observations(), [])
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM audit_log "
                        "WHERE action='observation.captured'")[0][0], 0)
        self.assertIn("capture_failed", buf.getvalue())
        diag = capture.diagnostics()
        self.assertEqual(diag["failures"], 1)
        self.assertEqual(diag["failure_stages"].get("storage"), 1)
        self.assertEqual(diag["last_error_type"], "OperationalError")

        typed = correlation.capture_observations([
            self._tagged_spec(outcome="success", source_key="dns")])
        self.assertTrue(typed.ok)
        self.assertEqual(len(typed.observation_ids), 1)
        bad = correlation.capture_observations([{
            "case_name": "other", "tool_name": "dns_lookup",
            "source_key": "dns", "origin": "tool", "outcome": "success",
            "raw_output": "x"}])
        self.assertFalse(bad.ok)
        self.assertEqual(bad.error_stage, "validation")
        self.assertEqual(bad.reason, "case_not_default")

    def test_diagnostics_and_rate_limited_safe_stderr(self):
        buf = io.StringIO()
        secret = "SECRET_STDERR_VALUE"
        with contextlib.redirect_stderr(buf):
            for i in range(30):
                tagged = capture.TaggedText(
                    "visible", ({"source_key": secret,
                                 "outcome": "success"},))
                capture.observe_tool_result(
                    "dns_lookup", tagged, "visible", {"domain": f"x{i}.test"})
            capture.observe_tool_result(
                "dns_lookup", "unrecognized", "unrecognized",
                {"domain": "unknown.test"})
            capture.reset_diagnostics()
            ok = capture.annotate(
                "visible", source_key="dns", outcome="success",
                reason_code="ok")
            capture.observe_tool_result(
                "dns_lookup", ok, "visible", {"domain": "ok.test"})
        # reset_diagnostics inside the same buffer is intentional: emit one
        # fresh failure event after reset to verify safe fields.
        with contextlib.redirect_stderr(buf):
            for i in range(5):
                tagged = capture.TaggedText(
                    "visible", ({"source_key": secret,
                                 "outcome": "success"},))
                capture.observe_tool_result(
                    "dns_lookup", tagged, "visible", {"domain": f"y{i}.test"})
        diag = capture.diagnostics()
        self.assertEqual(diag["attempted"], 6)
        self.assertEqual(diag["persisted_calls"], 1)
        self.assertEqual(diag["persisted_observations"], 1)
        self.assertEqual(diag["failures"], 5)
        self.assertEqual(diag["failure_stages"].get("metadata"), 5)
        self.assertEqual(diag["last_reason_code"], "source_not_allowed")
        self.assertEqual(diag["last_error_type"], "MetadataError")
        self.assertGreaterEqual(diag["suppressed_stderr"], 4)
        self.assertEqual(diag["stderr_emitted"], 1)
        output = buf.getvalue()
        self.assertIn("event=capture_failed", output)
        self.assertIn("tool=dns_lookup", output)
        self.assertIn("stage=metadata", output)
        self.assertIn("reason=source_not_allowed", output)
        self.assertNotIn(secret, output)
        self.assertNotIn(secret, json.dumps(diag))

    def test_audit_records_observations_without_sensitive_raw_args(self):
        secret = "AUDIT_SECRET_QUERY_VALUE"
        text = "visible token=OUTPUTSECRET"
        tagged = capture.annotate(
            text, source_key="dns", outcome="success", reason_code="ok")
        capture.observe_tool_result(
            "dns_lookup", tagged, utils.redact_secrets(text),
            {"domain": secret, "record_type": "A"})
        rows = self._query(
            "SELECT action, detail_json FROM audit_log "
            "WHERE action IN ('observation.captured', 'observation.capture_failed')")
        self.assertTrue(rows)
        blob = "\n".join(str(cell) for row in rows for cell in row)
        self.assertIn("observation.captured", blob)
        self.assertNotIn("OUTPUTSECRET", blob)
        self.assertNotIn(secret, blob)


class ModuleIntegrationTests(CaptureBase):
    def test_dns_lookup_annotations_survive_dispatch_and_capture(self):
        class NXDomain(Exception):
            pass

        class NoAnswer(Exception):
            pass

        class NoNameservers(Exception):
            pass

        class FakeResolver:
            def resolve(self, name, rtype, lifetime=None):
                return [types.SimpleNamespace(address="93.184.216.34")]

        original = domain_recon.dns
        domain_recon.dns = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=FakeResolver, NXDOMAIN=NXDomain,
                NoAnswer=NoAnswer, NoNameservers=NoNameservers))
        try:
            result = server.dispatch_tool(
                "dns_lookup", {"domain": "example.com"})
        finally:
            domain_recon.dns = original
        self.assertEqual(result.text,
                         "A example.com: 1 record(s)\n- 93.184.216.34")
        self.assertFalse(result.is_error)
        row = self._observations()[0]
        self.assertEqual((row[2], row[4], row[10]),
                         ("dns_lookup", "dns", "success"))
        self.assertEqual(row[6], "example.com")
        self.assertEqual(json.loads(row[7]), {"domain": "example.com"})

    def test_web_tools_annotations_and_url_minimization(self):
        fetched = []

        def fake_fetch(url, max_bytes=400_000, max_redirects=5):
            fetched.append(url)
            resp = types.SimpleNamespace(
                url=url, status_code=200, headers={"server": "nginx"})
            if url.endswith("/robots.txt"):
                if "example.org" in url:
                    return (types.SimpleNamespace(
                        url=url, status_code=404, headers={}), "", [])
                body = "User-agent: *\nDisallow: /private\n"
                return resp, body, []
            return resp, "<html><title>Example</title></html>", []

        original = web_osint._fetch
        web_osint._fetch = fake_fetch
        try:
            fp = server.dispatch_tool(
                "http_fingerprint",
                {"url": "https://example.com/private/path?token=URLSECRET"})
            robots = server.dispatch_tool(
                "robots_txt",
                {"url": "https://example.com/secret?token=ROBOTSECRET"})
            missing = server.dispatch_tool(
                "robots_txt", {"url": "https://example.org/"})
        finally:
            web_osint._fetch = original
        self.assertFalse(fp.is_error)
        self.assertIn("HTTP fingerprint", fp.text)
        self.assertIn("[REDACTED]", fp.text)
        self.assertNotIn("URLSECRET", fp.text)
        self.assertIn("robots.txt https://example.com/robots.txt",
                      robots.text)
        self.assertIn("HTTP 404", missing.text)
        rows = self._observations()
        self.assertEqual(len(rows), 3)
        fp_row, robots_row, missing_row = rows
        self.assertEqual(fp_row[4], "http_fingerprint")
        self.assertEqual(fp_row[9], "https://example.com/")
        self.assertEqual(json.loads(fp_row[7])["url"], "https://example.com/")
        self.assertNotIn("URLSECRET", json.dumps(fp_row))
        self.assertEqual(robots_row[4], "robots_txt")
        self.assertEqual(robots_row[9], "https://example.com/robots.txt")
        self.assertEqual(json.loads(robots_row[7])["url"],
                         "https://example.com/robots.txt")
        self.assertNotIn("ROBOTSECRET", json.dumps(robots_row))
        self.assertEqual(missing_row[10], "not_found")
        self.assertEqual(missing_row[4], "robots_txt")

    def test_ip_ports_dual_provider_capture_and_secret_redaction(self):
        class FakeResponse:
            def __init__(self, status_code, payload=None, text=""):
                self.status_code = status_code
                self._payload = payload
                self.text = text
                self.headers = {}

            def json(self):
                if self._payload is None:
                    return json.loads(self.text)
                return self._payload

        class FakeClient:
            def __init__(self, responses):
                self.responses = list(responses)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url):
                if not self.responses:
                    raise AssertionError(f"unexpected request: {url}")
                return self.responses.pop(0)

        class FakeHttpx:
            def __init__(self, *responses):
                self.responses = list(responses)
                self.requests = []
                self.client = FakeClient(self.responses)

            def Client(self, **kwargs):
                return self.client

        key = "SHODANKEY" + "SECRET123"
        full_payload = {
            "ports": [80, 443], "hostnames": ["dns.google"], "os": "Linux",
            "org": "Google LLC", "isp": "Google", "asn": "AS15169",
            "last_update": "2026-01-01", "vulns": ["CVE-2026-0002"],
            "data": [{"port": 443, "transport": "tcp",
                      "product": "https", "version": "1.1"}],
        }
        internetdb = {
            "ports": [80], "hostnames": ["idb.google"], "cpes": [],
            "vulns": ["CVE-2026-0001"], "tags": [],
        }
        saved_env = os.environ.get("STARLING_SHODAN_KEY")
        os.environ["STARLING_SHODAN_KEY"] = key
        original_httpx = ip_intel.httpx
        ip_intel.httpx = FakeHttpx(
            FakeResponse(200, internetdb), FakeResponse(200, full_payload))
        utils.secrets.reload()
        try:
            result = server.dispatch_tool("ip_ports", {"ip": "8.8.8.8"})
        finally:
            ip_intel.httpx = original_httpx
            if saved_env is None:
                os.environ.pop("STARLING_SHODAN_KEY", None)
            else:
                os.environ["STARLING_SHODAN_KEY"] = saved_env
            utils.secrets.reload()
        self.assertFalse(result.is_error)
        self.assertIn("Shodan full record", result.text)
        self.assertNotIn(key, result.text)
        rows = self._observations()
        self.assertEqual(len(rows), 2)
        by_source = {row[4]: row for row in rows}
        self.assertEqual(set(by_source), {"shodan_internetdb", "shodan"})
        self.assertEqual(by_source["shodan_internetdb"][3],
                         "Shodan InternetDB")
        self.assertEqual(by_source["shodan"][3], "Shodan API")
        self.assertEqual(by_source["shodan_internetdb"][9],
                         "https://internetdb.shodan.io/")
        self.assertEqual(by_source["shodan"][9],
                         "https://api.shodan.io/")
        self.assertIn("CVE-2026-0001", by_source["shodan_internetdb"][8])
        self.assertNotIn("443/tcp https",
                         by_source["shodan_internetdb"][8])
        self.assertIn("443/tcp https", by_source["shodan"][8])
        self.assertNotIn("CVE-2026-0001", by_source["shodan"][8])
        all_bytes = _all_db_bytes(self.db_path)
        self.assertNotIn(key.encode(), all_bytes)
        self.assertNotIn(key.encode(), _all_db_bytes(cache.DB_PATH))
        policy_groups = {
            row[0]: row[1] for row in self._query(
                "SELECT source_key, independence_group FROM source_policy "
                "WHERE policy_version=2 AND source_key IN "
                "('shodan','shodan_internetdb')")
        }
        self.assertEqual(policy_groups,
                         {"shodan": "shodan", "shodan_internetdb": "shodan"})

    def test_ip_ports_dual_empty_partial_and_unattributable_failure(self):
        class FakeResponse:
            def __init__(self, status_code, payload=None):
                self.status_code = status_code
                self._payload = payload
                self.text = ""
                self.headers = {}

            def json(self):
                return self._payload

        class FakeClient:
            def __init__(self, responses):
                self.responses = list(responses)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url):
                if not self.responses:
                    raise AssertionError(f"unexpected request: {url}")
                item = self.responses.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

        class FakeHttpx:
            def __init__(self, *responses):
                self.responses = list(responses)
                self.requests = []
                self.client = FakeClient(self.responses)

            def Client(self, **kwargs):
                return self.client

        saved_env = os.environ.get("STARLING_SHODAN_KEY")
        original_httpx = ip_intel.httpx
        try:
            os.environ["STARLING_SHODAN_KEY"] = "SHODANKEY" + "SECRET456"
            utils.secrets.reload()
            # InternetDB 404 (empty) + full success => two observations.
            ip_intel.httpx = FakeHttpx(
                FakeResponse(404),
                FakeResponse(200, {"ports": [443], "hostnames": ["full.test"]}))
            result = server.dispatch_tool("ip_ports", {"ip": "1.1.1.1"})
            self.assertFalse(result.is_error)
            rows = self._observations()
            self.assertEqual([row[10] for row in rows], ["empty", "success"])
            self.assertEqual([row[4] for row in rows],
                             ["shodan_internetdb", "shodan"])
            # Both providers no data => two empty observations.
            os.environ["STARLING_SHODAN_KEY"] = ""
            utils.secrets.reload()
            cache.DB_PATH = os.path.join(self.tmp, "cache2.db")
            ip_intel.httpx = FakeHttpx(FakeResponse(404))
            result = server.dispatch_tool("ip_ports", {"ip": "4.4.4.4"})
            self.assertIn("no observations", result.text)
            rows = self._observations()
            self.assertEqual(rows[-1][10], "empty")
            self.assertEqual(rows[-1][4], "shodan_internetdb")
            # Unattributable provider failure yields no partial observation.
            cache.DB_PATH = os.path.join(self.tmp, "cache3.db")
            ip_intel.httpx = FakeHttpx(RuntimeError("upstream explode"))
            count_before = len(self._observations())
            result = server.dispatch_tool("ip_ports", {"ip": "9.9.9.9"})
            self.assertTrue(result.is_error)
            self.assertEqual(len(self._observations()), count_before)
        finally:
            ip_intel.httpx = original_httpx
            if saved_env is None:
                os.environ.pop("STARLING_SHODAN_KEY", None)
            else:
                os.environ["STARLING_SHODAN_KEY"] = saved_env
            utils.secrets.reload()


class DispatchIntegrationTests(CaptureBase):
    @contextlib.contextmanager
    def _replace_tool(self, name, func):
        index = next(i for i, item in enumerate(server.TOOLS) if item[0] == name)
        old = server.TOOLS[index]
        server.TOOLS[index] = (name, func, old[2])
        try:
            yield
        finally:
            server.TOOLS[index] = old

    def test_dispatch_preserves_text_error_structured_and_transport(self):
        def fake_success(ip: str = "") -> str:
            value = capture.annotate(
                f"visible {ip}", source_key="ip_geo", outcome="success",
                reason_code="synthetic")
            value.structured = {"ip": ip, "kind": "answer"}
            return value

        with self._replace_tool("ip_geo", fake_success):
            direct = server.dispatch_tool("ip_geo", {"ip": "8.8.8.8"})
            request = {
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "ip_geo", "arguments": {"ip": "8.8.8.8"}},
            }
            out = io.StringIO()
            server.serve_jsonrpc(
                stdin=io.StringIO(json.dumps(request) + "\n"), stdout=out)
            raw = json.loads(out.getvalue().splitlines()[0])["result"]
        self.assertEqual(direct.text, "visible 8.8.8.8")
        self.assertFalse(direct.is_error)
        self.assertEqual(direct.structured, {"ip": "8.8.8.8", "kind": "answer"})
        self.assertEqual(raw["content"][0]["text"], direct.text)
        self.assertFalse(raw["isError"])
        self.assertEqual(raw["structuredContent"], direct.structured)
        obs = self._observations()
        self.assertEqual(len(obs), 2)
        self.assertEqual([row[4] for row in obs], ["ip_geo", "ip_geo"])
        self.assertEqual([row[6] for row in obs], ["8.8.8.8", "8.8.8.8"])

        # Capture failure must not alter visible output, error flag or structure.
        original = capture.observe_tool_result

        def broken(*args, **kwargs):
            raise RuntimeError("capture unavailable")

        capture.observe_tool_result = broken
        try:
            with self._replace_tool("ip_geo", fake_success):
                fallback = server.dispatch_tool("ip_geo", {"ip": "8.8.8.8"})
        finally:
            capture.observe_tool_result = original
        self.assertEqual(fallback.text, direct.text)
        self.assertEqual(fallback.is_error, direct.is_error)
        self.assertEqual(fallback.structured, direct.structured)

        # Dispatch-level exceptions become error output and transient_error capture.
        def fake_timeout(ip: str = "") -> str:
            raise TimeoutError("upstream timeout")

        with self._replace_tool("ip_geo", fake_timeout):
            err = server.dispatch_tool("ip_geo", {"ip": "1.1.1.1"})
        self.assertTrue(err.is_error)
        self.assertIn("[error] ip_geo failed:", err.text)
        rows = self._observations()
        self.assertEqual(rows[-1][10], "transient_error")
        self.assertEqual(rows[-1][4], "ip_geo")
        self.assertEqual(rows[-1][6], "1.1.1.1")

        original_exc = capture.observe_tool_exception

        def broken_exc(*args, **kwargs):
            raise RuntimeError("capture unavailable")

        capture.observe_tool_exception = broken_exc
        try:
            with self._replace_tool("ip_geo", fake_timeout):
                err2 = server.dispatch_tool("ip_geo", {"ip": "1.1.1.1"})
        finally:
            capture.observe_tool_exception = original_exc
        self.assertEqual(err2.text, err.text)
        self.assertTrue(err2.is_error)

    def test_validation_unknown_and_disabled_calls_do_not_capture(self):
        before = len(self._observations())
        bad = server.dispatch_tool("ip_geo", {"ip": 123})
        unknown = server.dispatch_tool("no_such_tool", {})
        disabled = server.dispatch_tool("starling_status", {})
        self.assertTrue(bad.is_error)
        self.assertTrue(unknown.is_error)
        self.assertFalse(disabled.is_error)
        self.assertEqual(len(self._observations()), before)
        self.assertEqual(
            self._query("SELECT COUNT(*) FROM audit_log "
                        "WHERE action='observation.captured'")[0][0], 0)


if __name__ == "__main__":
    unittest.main()
