# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Phase 1A storage, migration, evidence and security regression tests."""

import hashlib
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

import correlation  # noqa: E402
import evidence  # noqa: E402
import utils  # noqa: E402


def _write_db(path, script):
    conn = sqlite3.connect(path)
    try:
        conn.executescript(script)
        conn.commit()
    finally:
        conn.close()


def _make_current_v0(path):
    _write_db(path, """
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
INSERT INTO entities(id,type,value,source,confidence,notes,created_at,case_name)
VALUES(9,'domain','case.example','manual','low','','2026-01-01T00:00:00Z','case-one');
INSERT INTO links(id,src_id,dst_id,relation,notes,created_at)
VALUES(5,7,8,'resolves-to','','2026-01-01T00:00:00Z');
""")


def _make_precase_v0(path):
    _write_db(path, """
CREATE TABLE entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual', confidence TEXT NOT NULL DEFAULT 'unknown',
    notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(type, value));
CREATE TABLE links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    relation TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    UNIQUE(src_id, dst_id, relation));
INSERT INTO entities(id,type,value,source,confidence,notes,created_at)
VALUES(7,'domain','legacy.example','manual','unknown','','2026-01-01T00:00:00Z');
INSERT INTO entities(id,type,value,source,confidence,notes,created_at)
VALUES(8,'ip','8.8.8.8','manual','unknown','','2026-01-01T00:00:00Z');
INSERT INTO links(src_id,dst_id,relation,notes,created_at)
VALUES(7,8,'resolves-to','','2026-01-01T00:00:00Z');
""")


def _all_db_bytes(path):
    chunks = []
    for suffix in ("", "-wal", "-shm"):
        full = path + suffix
        if os.path.exists(full):
            with open(full, "rb") as fh:
                chunks.append(fh.read())
    return b"\n".join(chunks)


def _scan_text_cells(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    found = []
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            for row in conn.execute(f"SELECT * FROM {table}"):
                for cell in row:
                    if isinstance(cell, str):
                        found.append(cell)
    finally:
        conn.close()
    return "\n".join(found)


def _migrate_worker(path):
    evidence.ensure_migrated(path)
    return True


class Phase1ABase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="starling-p1a-")
        self.db_path = os.path.join(self.tmp, "entities.db")
        self.report_dir = os.path.join(self.tmp, "reports")
        self.backup_dir = os.path.join(self.tmp, "backups")
        self._saved = (
            correlation.DB_PATH, correlation.REPORT_DIR,
            os.environ.get("STARLING_BACKUP_DIR"),
        )
        correlation.DB_PATH = self.db_path
        correlation.REPORT_DIR = self.report_dir
        os.environ["STARLING_BACKUP_DIR"] = self.backup_dir
        utils.reset_rate_limiter()

    def tearDown(self):
        old_db, old_reports, old_backup = self._saved
        correlation.DB_PATH = old_db
        correlation.REPORT_DIR = old_reports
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

    def _observation(self, source_key="dns", **kwargs):
        defaults = dict(
            tool_name="dns_lookup", query="example.com", raw_output="ok",
            source_key=source_key, provider=source_key, origin="tool",
            outcome="success",
        )
        defaults.update(kwargs)
        return correlation.record_observation(**defaults)


class MigrationTests(Phase1ABase):
    def test_fresh_database_reaches_version_three_with_full_schema(self):
        out = correlation.add_entity("domain", "example.com")
        self.assertIn("added entity", out)
        self.assertEqual(self._query("PRAGMA user_version")[0][0], 3)
        tables = {r[0] for r in self._query(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for expected in (
            "schema_migrations", "entities", "links", "investigations",
            "source_policy", "observations", "evidence", "entity_evidence",
            "link_evidence", "evidence_links", "evidence_assessments",
            "assessment_sources", "entity_aliases", "audit_log",
        ):
            self.assertIn(expected, tables)
        versions = [r[0] for r in self._query(
            "SELECT version FROM schema_migrations ORDER BY version")]
        self.assertEqual(versions, [1, 2, 3])

    def test_current_v0_migrates_preserving_ids_cases_and_links(self):
        _make_current_v0(self.db_path)
        listed = correlation.list_entities(case="case-one")
        self.assertIn("#9", listed)
        self.assertIn("case.example", listed)
        default = correlation.list_entities()
        self.assertIn("#7", default)
        self.assertIn("legacy.example", default)
        graph = correlation.get_investigation_graph()
        self.assertIn("resolves-to", graph)
        cases = {r[0] for r in self._query("SELECT case_name FROM investigations")}
        self.assertEqual(cases, {"default", "case-one"})
        row = self._query(
            "SELECT id, source, confidence, claim_kind FROM links WHERE id=5")[0]
        self.assertEqual(row, (5, "", "unknown", "unknown"))
        inv = evidence.get_backup_inventory(self.db_path)
        self.assertEqual(len(inv["backups"]), 1)
        entry = inv["backups"][0]
        self.assertEqual(entry["from_version"], 0)
        self.assertEqual(entry["sensitivity"], "pre_redaction_sensitive")
        self.assertEqual(entry["status"], "migration_succeeded")
        self.assertTrue(os.path.exists(entry["path"]))
        if os.name == "posix":
            self.assertEqual(os.stat(entry["path"]).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(self.backup_dir).st_mode & 0o777, 0o700)

    def test_precase_legacy_database_migrates_without_data_loss(self):
        _make_precase_v0(self.db_path)
        listed = correlation.list_entities()
        self.assertIn("#7", listed)
        self.assertIn("legacy.example", listed)
        self.assertIn("resolves-to", correlation.get_investigation_graph())
        self.assertEqual(
            self._query("SELECT id, case_name FROM entities WHERE id=7")[0],
            (7, "default"),
        )
        self.assertEqual(self._query("SELECT id FROM links")[0][0], 1)
        # The backup is the original pre-migration schema and remains readable.
        backup = evidence.get_backup_inventory(self.db_path)["backups"][0]["path"]
        bc = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
        try:
            self.assertEqual(bc.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(bc.execute("SELECT COUNT(*) FROM entities").fetchone()[0], 2)
        finally:
            bc.close()

    def test_future_schema_version_is_refused(self):
        _make_current_v0(self.db_path)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("PRAGMA user_version = 99")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(RuntimeError):
            correlation.list_entities()

    def test_checksum_tampering_is_refused(self):
        correlation.list_entities()
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("UPDATE schema_migrations SET checksum='tampered' WHERE version=2")
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(RuntimeError):
            correlation.list_entities()

    def test_interrupted_migration_rolls_back_and_marks_backup_failed(self):
        _make_current_v0(self.db_path)
        original = evidence._apply_v2
        calls = {"n": 0}

        def fail_after_start(conn):
            calls["n"] += 1
            conn.execute(
                "CREATE TABLE partial_should_rollback (id INTEGER)"
            )
            raise RuntimeError("injected migration interruption")

        evidence._apply_v2 = fail_after_start
        try:
            with self.assertRaises(RuntimeError):
                correlation.list_entities()
        finally:
            evidence._apply_v2 = original
        conn = sqlite3.connect(self.db_path)
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0], 3)
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn("partial_should_rollback", tables)
            self.assertNotIn("observations", tables)
        finally:
            conn.close()
        inv = evidence.get_backup_inventory(self.db_path)["backups"]
        self.assertEqual(inv[0]["status"], "migration_failed")
        # The failed-migration backup is itself recoverable and intact.
        backup = inv[0]["path"]
        bc = sqlite3.connect(f"file:{backup}?mode=ro", uri=True)
        try:
            self.assertEqual(bc.execute("SELECT COUNT(*) FROM entities").fetchone()[0], 3)
        finally:
            bc.close()

    def test_simultaneous_migration_attempts_create_one_backup(self):
        _make_current_v0(self.db_path)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: _migrate_worker(self.db_path), range(8)))
        self.assertTrue(all(results))
        self.assertEqual(self._query("PRAGMA user_version")[0][0], 3)
        inventory = evidence.get_backup_inventory(self.db_path)["backups"]
        self.assertEqual(len(inventory), 1)
        self.assertEqual(self._query("SELECT COUNT(*) FROM entities")[0][0], 3)

    def test_migration_captures_committed_wal_activity(self):
        _make_current_v0(self.db_path)
        wal = sqlite3.connect(self.db_path)
        try:
            wal.execute("PRAGMA journal_mode=WAL")
            wal.execute(
                "INSERT INTO entities(id,type,value,source,confidence,notes,"
                "created_at,case_name) VALUES(21,'domain','wal.example',"
                "'manual','unknown','','2026-02-01T00:00:00Z','default')"
            )
            wal.commit()
            self.assertTrue(os.path.exists(self.db_path + "-wal"))
            self.assertIn("wal.example", correlation.list_entities())
            backup = evidence.get_backup_inventory(self.db_path)["backups"][0]
            bc = sqlite3.connect(f"file:{backup['path']}?mode=ro", uri=True)
            try:
                self.assertEqual(
                    bc.execute("SELECT value FROM entities WHERE id=21").fetchone()[0],
                    "wal.example",
                )
            finally:
                bc.close()
        finally:
            wal.close()


class EvidenceModelTests(Phase1ABase):
    def test_collection_is_not_automatically_evidence(self):
        correlation.add_entity("domain", "example.com", case="intel")
        before = self._query(
            "SELECT COUNT(*) FROM evidence WHERE case_name='intel'")[0][0]
        obs = self._observation(
            source_key="dns", case="intel", query="example.com",
            outcome="success", raw_output="A 93.184.216.34",
        )
        self.assertTrue(obs.startswith("obs_"))
        after = self._query(
            "SELECT COUNT(*) FROM evidence WHERE case_name='intel'")[0][0]
        self.assertEqual(before, after)
        row = correlation.get_observation(obs, case="intel")
        self.assertEqual(row["origin"], "tool")
        self.assertEqual(row["outcome"], "success")

    def test_add_entity_creates_unverified_assertion_not_observed_finding(self):
        correlation.add_entity("domain", "assert.example", source="crt.sh",
                               confidence="high", notes="maybe shared hosting",
                               case="assert-case")
        rows = self._query(
            "SELECT claim_kind, confidence, observation_id FROM evidence "
            "WHERE case_name='assert-case'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "assertion")
        self.assertEqual(rows[0][1], "unknown")
        obs = self._query(
            "SELECT origin, outcome FROM observations WHERE observation_id=?",
            (rows[0][2],))[0]
        self.assertEqual(obs, ("manual", "asserted"))
        items = correlation.get_entity_evidence(
            "domain:assert.example", case="assert-case")
        self.assertEqual(items[0]["verification_status"], "unverified")

    def test_graph_writes_append_history_and_evidence(self):
        correlation.add_entity("domain", "history.example")
        correlation.add_entity("domain", "history.example", notes="second")
        self.assertEqual(self._query("SELECT COUNT(*) FROM entities")[0][0], 1)
        self.assertEqual(self._query("SELECT COUNT(*) FROM observations")[0][0], 2)
        self.assertEqual(self._query("SELECT COUNT(*) FROM evidence")[0][0], 2)
        correlation.add_entity("ip", "8.8.8.8")
        correlation.link_entities("domain:history.example", "ip:8.8.8.8",
                                  "resolves-to")
        correlation.link_entities("domain:history.example", "ip:8.8.8.8",
                                  "resolves-to", notes="re-observed")
        self.assertEqual(self._query("SELECT COUNT(*) FROM links")[0][0], 1)
        self.assertEqual(self._query("SELECT COUNT(*) FROM link_evidence")[0][0], 2)

    def test_transient_failure_cannot_support_observation_evidence(self):
        correlation.add_entity("domain", "transient.example")
        bad = self._observation(
            source_key="dns", query="transient.example", outcome="transient_error",
            raw_output="SERVFAIL",
        )
        out = correlation.record_evidence(
            "resolves", claim_kind="observation", observation_id=bad,
            entity="domain:transient.example",
        )
        self.assertTrue(out.startswith("[error]"), out)
        # The DB trigger also rejects a direct SQL bypass.
        conn = correlation._connect()
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO evidence(evidence_id, case_name, observation_id, "
                    "claim, claim_kind, confidence, confidence_rationale, "
                    "sanitizer_version, created_at) VALUES("
                    "'ev_bypass','default',?,'claim','observation','unknown','',?,?)",
                    (bad, evidence.SANITIZER_VERSION, correlation._now()),
                )
        finally:
            conn.close()

    def test_inference_requires_explicit_support(self):
        correlation.add_entity("domain", "inference.example")
        out = correlation.record_evidence(
            "same operator", claim_kind="inference",
            entity="domain:inference.example",
        )
        self.assertTrue(out.startswith("[error]"), out)

    def test_immutable_records_reject_update_and_delete(self):
        correlation.add_entity("domain", "immutable.example")
        obs_id = self._observation(source_key="dns")
        ev_id = correlation.record_evidence(
            "observed value", claim_kind="observation", observation_id=obs_id,
            entity="domain:immutable.example",
        )
        assessment_id = correlation.add_evidence_assessment(
            ev_id, "unverified", rationale="plain assertion")
        self.assertTrue(assessment_id.startswith("as_"))
        for sql, table in (
            ("UPDATE observations SET raw_output='changed'", "observations"),
            ("DELETE FROM observations", "observations"),
            ("UPDATE evidence SET claim='changed'", "evidence"),
            ("DELETE FROM evidence", "evidence"),
            ("UPDATE evidence_assessments SET status='verified'", "evidence_assessments"),
            ("DELETE FROM evidence_assessments", "evidence_assessments"),
            ("UPDATE audit_log SET action='changed'", "audit_log"),
            ("DELETE FROM audit_log", "audit_log"),
        ):
            conn = correlation._connect()
            try:
                with self.assertRaises(sqlite3.IntegrityError, msg=table):
                    conn.execute(sql)
            finally:
                conn.close()

    def test_corroboration_policy_uses_groups_not_provider_names(self):
        correlation.add_entity("domain", "corr.example")
        obs_crt = self._observation(source_key="crt.sh", provider="crt.sh")
        obs_cert = self._observation(source_key="certspotter", provider="certspotter")
        obs_dns = self._observation(source_key="dns", provider="DNS")
        obs_unknown = self._observation(source_key="mystery_provider",
                                        provider="Mystery Provider")
        ev_crt = correlation.record_evidence(
            "certificate observed", claim_kind="observation",
            observation_id=obs_crt, entity="domain:corr.example")
        ev_cert = correlation.record_evidence(
            "mirror observed", claim_kind="observation",
            observation_id=obs_cert, entity="domain:corr.example")
        ev_dns = correlation.record_evidence(
            "dns observed", claim_kind="observation",
            observation_id=obs_dns, entity="domain:corr.example")
        ev_unknown = correlation.record_evidence(
            "unknown observed", claim_kind="observation",
            observation_id=obs_unknown, entity="domain:corr.example")

        # A single source group cannot corroborate, even with two provider names.
        single = correlation.add_evidence_assessment(ev_crt, "corroborated")
        self.assertTrue(single.startswith("[error]"), single)
        ct_mirrors = correlation.record_evidence(
            "CT mirrors agree", claim_kind="inference",
            supporting_ids=[ev_crt, ev_cert], entity="domain:corr.example")
        self.assertTrue(ct_mirrors.startswith("ev_"))
        same_group = correlation.add_evidence_assessment(ct_mirrors, "corroborated")
        self.assertTrue(same_group.startswith("[error]"), same_group)

        # The database trigger also rejects a direct SQL bypass.
        conn = correlation._connect()
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO evidence_assessments(assessment_id, case_name, "
                    "evidence_id, status, rationale, policy_version, created_at) "
                    "VALUES('as_bypass','default',?,'corroborated','bypass',1,?)",
                    (ct_mirrors, correlation._now()),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO evidence_assessments(assessment_id, case_name, "
                    "evidence_id, status, rationale, policy_version, created_at) "
                    "VALUES('as_bypass2','default',?,'corroborated','bypass',1,?)",
                    (ev_crt, correlation._now()),
                )
        finally:
            conn.close()

        unknown_plus_dns = correlation.record_evidence(
            "unknown plus dns", claim_kind="inference",
            supporting_ids=[ev_unknown, ev_dns], entity="domain:corr.example")
        self.assertTrue(correlation.add_evidence_assessment(
            unknown_plus_dns, "corroborated").startswith("[error]"))

        mixed = correlation.record_evidence(
            "CT and DNS agree", claim_kind="inference",
            supporting_ids=[ev_crt, ev_dns], entity="domain:corr.example")
        assessment_id = correlation.add_evidence_assessment(
            mixed, "corroborated", rationale="distinct eligible source groups")
        self.assertTrue(assessment_id.startswith("as_"), assessment_id)
        sources = self._query(
            "SELECT independence_group FROM assessment_sources "
            "WHERE assessment_id=? ORDER BY independence_group", (assessment_id,))
        self.assertEqual([r[0] for r in sources], ["ct_logs", "dns"])
        conn = correlation._connect()
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO assessment_sources(assessment_id, "
                    "supporting_evidence_id, independence_group, case_name) "
                    "VALUES(?,?,?,?)",
                    (assessment_id, ev_dns, "manual", "default"),
                )
        finally:
            conn.close()


class SecurityAndIsolationTests(Phase1ABase):
    SECRET = "PHASE1A_PLANTED_SECRET_9f7c3a"

    def _with_secret(self):
        old = os.environ.get("STARLING_SHODAN_KEY")
        os.environ["STARLING_SHODAN_KEY"] = self.SECRET
        self.addCleanup(lambda: os.environ.__setitem__("STARLING_SHODAN_KEY", old)
                        if old is not None else os.environ.pop("STARLING_SHODAN_KEY", None))

    def test_secrets_never_persist_in_live_db_or_outputs(self):
        self._with_secret()
        token = "TOKEN" + "VALUE123"
        cookie_value = "COOKIE" + "VALUE456"
        pass_value = "PASSWORD" + "VALUE789"
        correlation.add_entity(
            "domain", "secret.example", source=f"key {self.SECRET}",
            notes=f"Authorization: Bearer {token}; Cookie: sessionid={cookie_value}",
        )
        obs = self._observation(
            source_key="dns", query=f"api?token={token}&x=1",
            query_args={
                "Authorization": f"Bearer {token}",
                "Cookie": f"sessionid={cookie_value}",
                "password": pass_value,
                "safe": "kept",
            },
            raw_output=(
                f"Authorization: Bearer {token}\n"
                f"Cookie: sessionid={cookie_value}\n"
                f"password={pass_value} api_key={self.SECRET}"
            ),
            outcome="success",
        )
        self.assertTrue(obs.startswith("obs_"), obs)
        row = correlation.get_observation(obs)
        self.assertEqual(row["query_args_json"].count("[REDACTED]"), 3)
        self.assertIn("kept", row["query_args_json"])
        report = correlation.generate_report("Secret Report")
        self.assertIn("Report written:", report)
        report_path = report.splitlines()[0].split(": ", 1)[1]
        with open(report_path, encoding="utf-8") as fh:
            report_text = fh.read()
        all_text = _scan_text_cells(self.db_path) + "\n" + report_text
        for needle in (self.SECRET, token, cookie_value, pass_value):
            self.assertNotIn(needle, all_text)
            self.assertNotIn(needle.encode(), _all_db_bytes(self.db_path))
        if os.name == "posix":
            self.assertEqual(os.stat(report_path).st_mode & 0o777, 0o600)

    def test_observation_hash_is_over_sanitized_stored_content(self):
        self._with_secret()
        obs = self._observation(
            source_key="dns", raw_output=f"token={self.SECRET} public-result")
        row = correlation.get_observation(obs)
        self.assertNotIn(self.SECRET, row["raw_output"])
        self.assertEqual(
            row["output_sha256"],
            hashlib.sha256(row["raw_output"].encode("utf-8")).hexdigest(),
        )

    def test_pre_migration_secret_is_redacted_live_but_backup_is_marked_sensitive(self):
        self._with_secret()
        token = "TOKEN" + "VALUE123"
        _make_current_v0(self.db_path)
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "UPDATE entities SET notes=? WHERE id=7",
                (f"legacy Authorization: Bearer {token} {self.SECRET}",),
            )
            conn.commit()
        finally:
            conn.close()
        correlation.list_entities()
        live = _scan_text_cells(self.db_path)
        self.assertNotIn(self.SECRET, live)
        self.assertNotIn(token, live)
        inventory = evidence.get_backup_inventory(self.db_path)
        backup_path = inventory["backups"][0]["path"]
        with open(backup_path, "rb") as fh:
            self.assertIn(self.SECRET.encode(), fh.read())
        self.assertEqual(inventory["backups"][0]["sensitivity"],
                         "pre_redaction_sensitive")

    def test_sanitization_failure_is_fail_closed(self):
        original = evidence._sanitize_text_impl

        def fail(value, max_length=None):
            if "TRIGGER_FAIL" in str(value):
                raise RuntimeError("injected sanitizer failure")
            return original(value, max_length=max_length)

        evidence._sanitize_text_impl = fail
        try:
            out = correlation.record_observation(
                "dns_lookup", query="TRIGGER_FAIL", raw_output="safe")
            self.assertTrue(out.startswith("[error]"), out)
            self.assertEqual(self._query("SELECT COUNT(*) FROM observations")[0][0], 0)
            added = correlation.add_entity("domain", "TRIGGER_FAIL.example")
            self.assertTrue(added.startswith("[error]"), added)
            self.assertEqual(self._query("SELECT COUNT(*) FROM entities")[0][0], 0)
        finally:
            evidence._sanitize_text_impl = original

    def test_investigation_isolation_enforced_by_db_and_service(self):
        correlation.add_entity("domain", "alpha.example", case="case-a")
        correlation.add_entity("domain", "beta.example", case="case-b")
        obs_a = self._observation(source_key="dns", case="case-a")
        ev_a = correlation.record_evidence(
            "alpha observed", claim_kind="observation", observation_id=obs_a,
            entity="domain:alpha.example", case="case-a")
        obs_b = self._observation(source_key="dns", case="case-b")
        ev_b = correlation.record_evidence(
            "beta observed", claim_kind="observation", observation_id=obs_b,
            entity="domain:beta.example", case="case-b")
        cross = correlation.record_evidence(
            "cross case", claim_kind="inference", supporting_ids=[ev_a],
            entity="domain:beta.example", case="case-b")
        self.assertTrue(cross.startswith("[error]"), cross)
        ids = {r[0]: r[1] for r in self._query("SELECT id, case_name FROM entities")}
        a_id = next(k for k, v in ids.items() if v == "case-a")
        b_id = next(k for k, v in ids.items() if v == "case-b")
        conn = correlation._connect()
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO links(src_id,dst_id,relation,notes,created_at,case_name) "
                    "VALUES(?,?,'cross','',?,?)",
                    (a_id, b_id, correlation._now(), "case-a"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO entity_evidence(entity_id, evidence_id, case_name) "
                    "VALUES(?,?,?)", (b_id, ev_a, "case-b"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO evidence_links(derived_id, supporting_id, relation, case_name) "
                    "VALUES(?,?,?,?)", (ev_b, ev_a, "supports", "case-b"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO evidence(evidence_id, case_name, observation_id, "
                    "claim, claim_kind, confidence, confidence_rationale, "
                    "sanitizer_version, created_at) VALUES("
                    "'ev_wrong_case','case-b',?,'claim','observation','unknown','',?,?)",
                    (obs_a, evidence.SANITIZER_VERSION, correlation._now()),
                )
        finally:
            conn.close()

    def test_concurrent_observation_writes_are_all_retained(self):
        correlation.add_entity("domain", "concurrent.example")
        count = 30

        def write(i):
            return self._observation(
                source_key="dns", query=f"q{i}.example",
                raw_output=f"result-{i}", case="concurrent-case")

        with ThreadPoolExecutor(max_workers=10) as pool:
            ids = list(pool.map(write, range(count)))
        self.assertTrue(all(str(item).startswith("obs_") for item in ids))
        self.assertEqual(len(set(ids)), count)
        rows = self._query(
            "SELECT COUNT(*) FROM observations WHERE case_name='concurrent-case'")
        self.assertEqual(rows[0][0], count)

    def test_backup_retention_never_deletes_only_recoverable_or_failed(self):
        _make_current_v0(self.db_path)
        correlation.list_entities()
        inventory = evidence.get_backup_inventory(self.db_path)
        original = inventory["backups"][0]
        # An old single backup is still the only recovery point: never removed.
        self.assertEqual(
            evidence.prune_backups(
                now_epoch=time.time() + 365 * 86400,
                retention_days=1, max_keep=1, db_path=self.db_path,
            ),
            [],
        )
        self.assertTrue(os.path.exists(original["path"]))
        # Create two surplus backups and age them beyond retention.
        extra1 = evidence._create_backup(self.db_path, 2, 2)
        extra2 = evidence._create_backup(self.db_path, 2, 2)
        with evidence._inventory_guard(self.backup_dir):
            inv = evidence._load_inventory_locked(self.backup_dir)
            for entry in inv["backups"]:
                if entry["id"] != extra2["id"]:
                    entry["created_epoch"] = time.time() - 30 * 86400
            evidence._write_inventory_locked(self.backup_dir, inv)
        removed = evidence.prune_backups(
            now_epoch=time.time(), retention_days=7, max_keep=1,
            db_path=self.db_path,
        )
        self.assertEqual(sorted(removed), sorted([original["id"], extra1["id"]]))
        self.assertFalse(os.path.exists(original["path"]))
        self.assertFalse(os.path.exists(extra1["path"]))
        self.assertTrue(os.path.exists(extra2["path"]))
        statuses = {e["id"]: e["retention_status"] for e in
                    evidence.get_backup_inventory(self.db_path)["backups"]}
        self.assertEqual(statuses[original["id"]], "purged_best_effort")
        self.assertIn(statuses[extra2["id"]], ("retained_recent", "retained"))


if __name__ == "__main__":
    unittest.main()
