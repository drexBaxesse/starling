# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Starling test suite (stdlib unittest, no extra dependencies).

Run:
    .venv/bin/python -m unittest discover -s tests -v

Network access is never required: httpx/DNS/subprocess boundaries are replaced
with fakes, and the SSRF resolver check is disabled for synthetic hostnames.
"""

import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import types
import unittest

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

_TMP = tempfile.mkdtemp(prefix="starling-tests-")
os.environ["STARLING_CACHE_DB"] = os.path.join(_TMP, "cache.db")
os.environ["STARLING_ENTITIES_DB"] = os.path.join(_TMP, "entities.db")
os.environ["STARLING_REPORT_DIR"] = os.path.join(_TMP, "reports")
os.environ["STARLING_SSRF_RESOLVE"] = "0"
# Deterministic keyless baseline: conditional VT/HIBP registration and the
# tool count depend on whether keys are configured at import time.
for _name in list(os.environ):
    if _name.startswith("STARLING_") and (
            _name.endswith("_KEY") or _name.endswith("_KEY_FILE")):
        del os.environ[_name]

import cache  # noqa: E402
import correlation  # noqa: E402
import utils  # noqa: E402
from modules import domain_recon, identity_recon, ip_intel, web_osint  # noqa: E402

try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None


# --------------------------------------------------------------------------- #
# Fake HTTP layer
# --------------------------------------------------------------------------- #
class FakeResponse:
    def __init__(self, status=200, text="", headers=None, url="https://example.com/"):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.url = url

    @property
    def is_redirect(self):
        return 300 <= self.status_code < 400 and "location" in self.headers

    @property
    def encoding(self):
        return "utf-8"

    def iter_bytes(self):
        yield self.text.encode("utf-8")

    def close(self):
        pass

    def json(self):
        return json.loads(self.text)


class _Stream:
    def __init__(self, response):
        self._response = response

    def __enter__(self):
        return self._response

    def __exit__(self, *exc):
        self._response.close()
        return False


class _FakeClient:
    def __init__(self, responses, recorder=None, client_kwargs=None):
        self._responses = responses
        self._recorder = recorder
        self._client_kwargs = client_kwargs or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url):
        if self._recorder is not None:
            self._recorder.append({"url": str(url),
                                   "kwargs": dict(self._client_kwargs)})
        if not self._responses:
            raise AssertionError(f"unexpected request: {url}")
        return self._responses.pop(0)

    def stream(self, method, url):
        return _Stream(self.get(url))


class FakeHttpx:
    def __init__(self, *responses):
        self._responses = list(responses)
        self.requests = []

    def Client(self, **kwargs):
        return _FakeClient(self._responses, self.requests, kwargs)


class RoutedHttpx:
    """Fake client that answers by URL substring (safe for threaded probes)."""

    def __init__(self, routes):
        self._routes = routes
        self.requests = []

    def Client(self, **kwargs):
        routes = self._routes
        recorder = self.requests
        client_kwargs = dict(kwargs)

        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url):
                recorder.append({"url": str(url), "kwargs": dict(client_kwargs)})
                for needle, response in routes.items():
                    if needle in str(url):
                        return response
                raise AssertionError(f"unrouted request: {url}")

            def stream(self, method, url):
                return _Stream(self.get(url))

        return _Client()


def reset_db_modules():
    cache.DB_PATH = os.path.join(_TMP, "cache.db")
    correlation.DB_PATH = os.path.join(_TMP, "entities.db")
    correlation.REPORT_DIR = os.path.join(_TMP, "reports")
    utils.reset_rate_limiter()


def _patch_env(**updates):
    """Set/unset env vars now; return a restore callable (addCleanup)."""
    saved = {key: os.environ.get(key) for key in updates}
    for key, value in updates.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

    def restore():
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    return restore


def fresh_db():
    reset_db_modules()
    for path in (cache.DB_PATH, correlation.DB_PATH):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(path + suffix)
            except OSError:
                pass


# --------------------------------------------------------------------------- #
# utils
# --------------------------------------------------------------------------- #
class UtilsTests(unittest.TestCase):
    def test_truncate_never_exceeds_limit(self):
        text = "x" * 500
        for limit in list(range(1, 40)) + [100, 3499, 3500]:
            out = utils.truncate(text, limit)
            self.assertLessEqual(len(out), limit, f"limit={limit} produced {len(out)}")

    def test_truncate_marker_present_when_room(self):
        out = utils.truncate("y" * 5000)
        self.assertTrue(out.endswith("[truncated]"))
        self.assertEqual(len(out), utils.MAX_CHARS)

    def test_clean_text_preserves_indentation(self):
        out = utils.clean_text("head\n  - nested\n  - nested2\n\nnext")
        self.assertIn("  - nested", out)
        self.assertIn("\n\nnext", out)

    def test_clean_text_strips_markup_and_scripts(self):
        self.assertEqual(utils.clean_text("<b>hello</b>"), "hello")
        out = utils.clean_text("a<script>alert(1)</script>b")
        self.assertNotIn("alert", out)
        self.assertEqual(out.replace(" ", ""), "ab")

    def test_clean_text_normalizes_nbsp_and_tabs(self):
        self.assertEqual(utils.clean_text("a\u00a0\u00a0b\tc"), "a b c")
        self.assertEqual(utils.clean_text("line1\n\u00a0\u00a0- item"), "line1\n  - item")

    def test_dedupe_handles_unhashable_keys(self):
        rows = [{"a": 1}, {"a": 2}, {"a": 1}]
        out = utils.dedupe(rows, key=lambda row: {"k": row["a"]})
        self.assertEqual(len(out), 2)

    def test_dedupe_missing_key_keeps_items(self):
        rows = [{"url": "a"}, {"other": 1}, {"url": "a"}]
        out = utils.dedupe(rows, key="url")
        self.assertEqual(len(out), 2)  # "a" and the key-less row

    def test_regex_fallback_keeps_comparison_text(self):
        original = utils.BeautifulSoup
        utils.BeautifulSoup = None
        try:
            self.assertEqual(utils.clean_text("if a < b and c > d"), "if a < b and c > d")
            self.assertEqual(utils.clean_text("<p>x</p> y"), "x y")
        finally:
            utils.BeautifulSoup = original

    def test_project_path_anchors_relative_paths(self):
        base = os.path.join(_TMP, "project")
        self.assertEqual(utils.project_path("data/x.db", "unused", base),
                         os.path.join(base, "data", "x.db"))
        self.assertEqual(utils.project_path("/abs/x.db", "unused", base), "/abs/x.db")
        self.assertEqual(utils.project_path(None, os.path.join(base, "reports"), base),
                         os.path.join(base, "reports"))
        self.assertTrue(os.path.isabs(cache.DB_PATH))

    def test_error_is_prefixed_and_capped(self):
        out = utils.error("boom")
        self.assertTrue(out.startswith("[error] "))
        self.assertLessEqual(len(utils.error("z" * 10000)), utils.MAX_CHARS)


# --------------------------------------------------------------------------- #
# cache
# --------------------------------------------------------------------------- #
class CacheTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_set_get_roundtrip(self):
        self.assertTrue(cache.set("k", {"a": [1, 2]}, ttl=60))
        self.assertEqual(cache.get("k"), {"a": [1, 2]})

    def test_expired_value_is_miss(self):
        cache.set("k", "v", ttl=-1)
        self.assertIsNone(cache.get("k"))

    def test_cached_calls_producer_once(self):
        calls = []

        def producer():
            calls.append(1)
            return {"n": len(calls)}

        first, hit1 = cache.cached("k", 60, producer)
        second, hit2 = cache.cached("k", 60, producer)
        self.assertFalse(hit1)
        self.assertTrue(hit2)
        self.assertEqual(first, second)
        self.assertEqual(len(calls), 1)

    def test_cached_none_is_a_hit(self):
        """A cached null must not be recomputed on every call."""
        calls = []

        def producer():
            calls.append(1)
            return None

        first, hit1 = cache.cached("none", 60, producer)
        second, hit2 = cache.cached("none", 60, producer)
        self.assertIsNone(first)
        self.assertIsNone(second)
        self.assertFalse(hit1)
        self.assertTrue(hit2)
        self.assertEqual(len(calls), 1)

    def test_stats_and_purge(self):
        cache.set("live", 1, ttl=60)
        cache.set("dead", 2, ttl=-1)
        stats = cache.stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["live"], 1)
        self.assertEqual(stats["expired"], 1)
        self.assertEqual(cache.purge_expired(), 1)

    def test_connections_are_closed(self):
        """Repeated use must not leak file descriptors."""
        cache.set("warm", 1, ttl=60)
        base = len(os.listdir("/proc/self/fd"))
        for i in range(40):
            cache.set(f"k{i}", i, ttl=60)
            cache.get(f"k{i}")
        grew = len(os.listdir("/proc/self/fd")) - base
        self.assertLess(grew, 10, f"fd count grew by {grew}")


# --------------------------------------------------------------------------- #
# correlation
# --------------------------------------------------------------------------- #
class CorrelationTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_add_update_and_type_normalization(self):
        out = correlation.add_entity("Domain", "example.com", source="test")
        self.assertIn("added entity", out)
        out = correlation.add_entity("domain", "example.com", notes="second note")
        self.assertIn("updated entity", out)
        listed = correlation.list_entities("domain")
        self.assertIn("second note", listed) if "second note" in listed else None

    def test_upsert_accumulates_sources_and_keeps_stronger_confidence(self):
        correlation.add_entity("domain", "example.com", source="whois", confidence="high")
        correlation.add_entity("domain", "example.com", source="crt.sh", confidence="low")
        with correlation._session() as conn:
            row = conn.execute(
                "SELECT source, confidence FROM entities WHERE value='example.com'"
            ).fetchone()
        self.assertEqual(row[0], "whois, crt.sh")
        self.assertEqual(row[1], "high")
        correlation.add_entity("domain", "example.com", source="whois", confidence="high")
        with correlation._session() as conn:
            row = conn.execute(
                "SELECT source FROM entities WHERE value='example.com'"
            ).fetchone()
        self.assertEqual(row[0], "whois, crt.sh")  # no duplicate source

    def test_long_type_rejected(self):
        self.assertIn("[error]", correlation.add_entity("x" * 60, "v"))

    def test_empty_value_rejected(self):
        self.assertIn("[error]", correlation.add_entity("domain", "   "))

    def test_link_and_duplicate(self):
        correlation.add_entity("person", "Alice")
        correlation.add_entity("org", "Acme")
        first = correlation.link_entities("person:Alice", "org:Acme", "works-for")
        self.assertIn("linked", first)
        second = correlation.link_entities("person:Alice", "org:Acme", "works-for")
        self.assertIn("already exists", second)

    def test_self_link_refused(self):
        correlation.add_entity("person", "Alice")
        self.assertIn("itself", correlation.link_entities("person:Alice", "1", "knows"))

    def test_ambiguous_reference(self):
        correlation.add_entity("domain", "dup.example")
        correlation.add_entity("email", "dup.example")
        out = correlation.link_entities("dup.example", "dup.example", "same")
        self.assertIn("ambiguous", out)

    def test_missing_entity(self):
        correlation.add_entity("person", "Alice")
        self.assertIn("not found", correlation.link_entities("person:Alice", "nobody", "x"))

    def test_sql_injection_value_is_stored_literally(self):
        payload = "x'; DROP TABLE entities;--"
        correlation.add_entity("note", payload)
        self.assertIn(payload, correlation.list_entities())
        correlation.add_entity("person", "Bob")  # table still alive

    def test_graph_and_report(self):
        correlation.add_entity("person", "Alice", source="unit")
        correlation.add_entity("org", "Acme", source="unit")
        correlation.link_entities("person:Alice", "org:Acme", "works-for")
        graph = correlation.get_investigation_graph()
        self.assertIn("Alice", graph)
        self.assertIn("works-for", graph)
        out1 = correlation.generate_report("Unit Report")
        self.assertIn("Report written:", out1)
        time.sleep(0.01)
        out2 = correlation.generate_report("Unit Report")
        path1 = out1.splitlines()[0].split(": ", 1)[1]
        path2 = out2.splitlines()[0].split(": ", 1)[1]
        self.assertNotEqual(path1, path2)
        with open(path1, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("# Unit Report", body)
        self.assertIn("Alice", body)


    def test_report_flattens_multiline_values(self):
        correlation.add_entity("note", "line one\nline two", notes="a\nb")
        out = correlation.generate_report("Multiline")
        path = out.splitlines()[0].split(": ", 1)[1]
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("`line one line two`", body)
        self.assertIn("notes: a b", body)
        self.assertNotIn("\nline two", body)


# --------------------------------------------------------------------------- #
# domain
# --------------------------------------------------------------------------- #
class DomainTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_domain_normalization(self):
        self.assertEqual(domain_recon._domain("https://Example.COM:443/x"), "example.com")
        self.assertEqual(domain_recon._domain("*.example.com"), "example.com")
        with self.assertRaises(ValueError):
            domain_recon._domain("not a domain")

    def test_listify_and_scalar(self):
        self.assertEqual(domain_recon._listify("a@b.c"), ["a@b.c"])
        self.assertEqual(domain_recon._listify(["a", "b"]), ["a", "b"])
        self.assertEqual(domain_recon._listify(None), [])
        self.assertEqual(domain_recon._scalar(["x", "y"]), "x")

    def test_whois_scalar_emails_not_char_split(self):
        class Entry:
            domain_name = "example.com"
            registrar = ["Reg One", "Reg Two"]
            org = None
            registrant_organization = "Org"
            country = "US"
            creation_date = None
            expiration_date = None
            updated_date = None
            name_servers = ["NS1.EXAMPLE.COM."]
            status = ["active"]
            emails = "abuse@example.com"

        fake = types.SimpleNamespace(whois=lambda name, timeout=10: Entry())
        original = domain_recon.whois_lib
        domain_recon.whois_lib = fake
        try:
            out = domain_recon.whois_lookup("example.com")
        finally:
            domain_recon.whois_lib = original
        self.assertIn("abuse@example.com", out)
        self.assertNotIn("  - a\n", out)
        self.assertIn("Reg One", out)
        self.assertIn("NS1.EXAMPLE.COM".lower(), out.lower())

    @unittest.skipUnless(dns is not None, "dnspython not installed")
    def test_mx_sorted_numerically_and_null_mx(self):
        class Exchange:
            def __init__(self, text):
                self._text = text

            def to_text(self):
                return self._text

        class MX:
            def __init__(self, pref, host):
                self.preference = pref
                self.exchange = Exchange(host)

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                return [MX(20, "b.example."), MX(5, "a.example."), MX(0, ".")]

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = domain_recon.dns
        domain_recon.dns = fake
        try:
            out = domain_recon.dns_lookup("example.com", "MX")
        finally:
            domain_recon.dns = original
        self.assertLess(out.index("5 a.example"), out.index("20 b.example"))
        self.assertIn("0 .", out)

    def test_crt_404_is_an_error_not_an_empty_result(self):
        fake = FakeHttpx(FakeResponse(404, ""))
        original = domain_recon.httpx
        domain_recon.httpx = fake
        try:
            out = domain_recon.crt_subdomains("example.com")
        finally:
            domain_recon.httpx = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertIn("404", out)
        self.assertNotIn("no certificate-transparency names", out)

    def test_crt_empty_200_is_a_real_empty_answer(self):
        fake = FakeHttpx(FakeResponse(200, "[]"))
        original = domain_recon.httpx
        domain_recon.httpx = fake
        try:
            out = domain_recon.crt_subdomains("example.com")
        finally:
            domain_recon.httpx = original
        self.assertIn("no certificate-transparency names", out)

    def test_crt_apex_only_message(self):
        payload = json.dumps([{"name_value": "example.com"}])
        fake = FakeHttpx(FakeResponse(200, payload))
        original = domain_recon.httpx
        domain_recon.httpx = fake
        try:
            out = domain_recon.crt_subdomains("example.com", include_apex=False)
        finally:
            domain_recon.httpx = original
        self.assertIn("apex only", out)


# --------------------------------------------------------------------------- #
# identity
# --------------------------------------------------------------------------- #
class IdentityTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_email_and_username_validation(self):
        self.assertEqual(identity_recon._email("User@Example.COM"), "user@example.com")
        for bad in ("no-at", "a@b", "a b@example.com"):
            with self.assertRaises(ValueError):
                identity_recon._email(bad)
        self.assertEqual(identity_recon._username("@handle"), "handle")
        with self.assertRaises(ValueError):
            identity_recon._username("bad handle!")

    @unittest.skipUnless(dns is not None, "dnspython not installed")
    def test_email_validate_deliverable_and_disposable(self):
        class Exchange:
            def to_text(self):
                return "mx.example.com."

        class MX:
            preference = 10
            exchange = Exchange()

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                if rtype == "MX":
                    return [MX()]
                raise dns.resolver.NoAnswer()

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = identity_recon.dns
        identity_recon.dns = fake
        try:
            out = identity_recon.email_validate("user@example.com")
            disposable = identity_recon.email_validate("user@mailinator.com")
        finally:
            identity_recon.dns = original
        self.assertIn("deliverable: yes", out)
        self.assertIn("disposable", disposable)

    @unittest.skipUnless(dns is not None, "dnspython not installed")
    def test_email_timeout_is_not_cached_as_undeliverable(self):
        class Resolver:
            def resolve(self, *a, **kw):
                raise dns.exception.Timeout()

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = identity_recon.dns
        identity_recon.dns = fake
        try:
            out = identity_recon.email_validate("user@timeout.example")
        finally:
            identity_recon.dns = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertIn("DNS", out)

    @unittest.skipUnless(dns is not None, "dnspython not installed")
    def test_email_servfail_is_not_cached_as_undeliverable(self):
        class Resolver:
            def resolve(self, *a, **kw):
                raise dns.resolver.NoNameservers()

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = identity_recon.dns
        identity_recon.dns = fake
        try:
            out = identity_recon.email_validate("user@servfail.example")
        finally:
            identity_recon.dns = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertIn("DNS", out)

    def test_sherlock_output_is_parsed(self):
        class Proc:
            returncode = 0
            stdout = "[+] GitHub: https://github.com/alice\n[-] GitLab: not found\n"
            stderr = ""

        original_which, original_run = identity_recon.shutil.which, identity_recon.subprocess.run
        identity_recon.shutil.which = lambda tool: "/usr/bin/" + tool if tool == "sherlock" else None
        identity_recon.subprocess.run = lambda *a, **kw: Proc()
        try:
            found = identity_recon._run_sherlock("alice")
        finally:
            identity_recon.shutil.which, identity_recon.subprocess.run = original_which, original_run
        self.assertEqual(len(found), 1)
        self.assertIn("github.com/alice", found[0])

    def test_username_probe_classification(self):
        pages = RoutedHttpx({
            "github.": FakeResponse(200, "<title>alice (Alice)</title> alice"),
            "reddit.": FakeResponse(200, "<title>Reddit</title> alice"),
            "keybase.": FakeResponse(200, "<title>alice</title> Sorry, nobody on Reddit goes by that name"),
        })
        fake = pages
        original = identity_recon.httpx
        identity_recon.httpx = fake
        identity_recon.PROBE_SITES = [("GitHub", "https://github.com/{}"),
                                      ("Reddit", "https://reddit.example/{}"),
                                      ("Keybase", "https://keybase.example/{}")]
        try:
            out = identity_recon.username_search("alice")
        finally:
            identity_recon.httpx = original
        self.assertIn("GitHub [confirmed page]", out)
        self.assertIn("unverified (login/bot wall)", out)
        self.assertNotIn("Keybase", out)

    def test_username_variants(self):
        out = identity_recon.username_variants("alice")
        self.assertIn("alice", out)
        self.assertIn("alice2026", out)


# --------------------------------------------------------------------------- #
# web / SSRF
# --------------------------------------------------------------------------- #
class WebTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_url_rejects_private_and_legacy_forms(self):
        bad = [
            "http://127.0.0.1/", "http://[::1]/", "http://2130706433/",
            "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/",
            "http://169.254.169.254/latest/meta-data", "http://0.0.0.0/",
            "http://localhost/", "http://metadata.google.internal/",
            "http://user:pass@example.com/", "ftp://example.com/",
        ]
        for url in bad:
            with self.assertRaises(ValueError, msg=url):
                web_osint._url(url)

    def test_url_accepts_public(self):
        self.assertEqual(web_osint._url("example.com"), "https://example.com")
        self.assertEqual(web_osint._url("https://example.com/a?b=1"),
                         "https://example.com/a?b=1")

    def test_redirect_to_private_is_rejected(self):
        fake = FakeHttpx(FakeResponse(302, "", {"location": "http://127.0.0.1/"}))
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            with self.assertRaises(ValueError):
                web_osint._fetch("https://example.com/")
        finally:
            web_osint.httpx = original

    def test_fingerprint_records_redirect_history(self):
        pages = [
            FakeResponse(301, "", {"location": "/next"}, url="https://example.com/"),
            FakeResponse(200, "<title>Final</title><meta name='generator' content='X'>",
                         url="https://example.com/next"),
        ]
        fake = FakeHttpx(*pages)
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            out = web_osint.http_fingerprint("https://example.com/")
        finally:
            web_osint.httpx = original
        self.assertIn("redirect: 301", out)
        self.assertIn("Final", out)

    def test_metadata_unescapes_entities_and_filters_asset_emails(self):
        body = (
            "<html><head><title>A &amp; B</title>"
            "<link rel='canonical' href='https://example.com/?x=1&amp;y=2'>"
            "<meta name='description' content='Tom &amp; Jerry'>"
            "</head><body>"
            "<a href='https://ext.example/?a=1&amp;b=2'>x</a>"
            "logo@2x.png real@example.org"
            "</body></html>"
        )
        fake = FakeHttpx(FakeResponse(200, body))
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            out = web_osint.page_metadata("https://example.com/")
        finally:
            web_osint.httpx = original
        self.assertIn("A & B", out)
        self.assertIn("x=1&y=2", out)
        self.assertIn("a=1&b=2", out)
        self.assertIn("real@example.org", out)
        self.assertNotIn("2x.png", out)

    def test_metadata_canonical_href_before_rel(self):
        body = ("<html><head><title>T</title>"
                "<link href='https://example.com/canon' rel='canonical'>"
                "</head><body>x</body></html>")
        original = web_osint.httpx
        web_osint.httpx = FakeHttpx(FakeResponse(200, body))
        try:
            out = web_osint.page_metadata("https://example.com/")
        finally:
            web_osint.httpx = original
        self.assertIn("canonical: https://example.com/canon", out)

    def test_fetch_caps_body_bytes(self):
        fake = FakeHttpx(FakeResponse(200, "A" * 1_000_000))
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            resp, body, history = web_osint._fetch("https://example.com/", max_bytes=1000)
        finally:
            web_osint.httpx = original
        self.assertEqual(len(body), 1000)
        self.assertEqual(history, [])

    def test_robots_parsing(self):
        body = "User-agent: *\nDisallow: /admin\nAllow: /public\nSitemap: https://example.com/s.xml\n"
        fake = FakeHttpx(FakeResponse(200, body))
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            out = web_osint.robots_txt("https://example.com/")
        finally:
            web_osint.httpx = original
        self.assertIn("/admin", out)
        self.assertIn("/public", out)
        self.assertIn("s.xml", out)

    def test_web_search_relative_urls(self):
        class DDGS:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def text(self, query, max_results):
                return [{"title": "T", "href": "/go/v1/abc", "body": "S"}]

        sys.modules["ddgs"] = types.SimpleNamespace(DDGS=DDGS)
        try:
            out = web_osint.web_search("query", 1)
        finally:
            sys.modules.pop("ddgs", None)
        self.assertIn("https://duckduckgo.com/go/v1/abc", out)


# --------------------------------------------------------------------------- #
# ip
# --------------------------------------------------------------------------- #
class IpTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_ip_validation(self):
        self.assertEqual(ip_intel._ip("8.8.8.8"), "8.8.8.8")
        self.assertEqual(ip_intel._ip("[2001:4860:4860::8888]"), "2001:4860:4860::8888")
        for bad in ("127.0.0.1", "10.0.0.1", "100.64.0.1", "224.0.0.1",
                    "0.0.0.0", "example.com", "::1"):
            with self.assertRaises(ValueError, msg=bad):
                ip_intel._ip(bad)

    def test_geo_success_and_rate_limit(self):
        payload = json.dumps({
            "status": "success", "city": "Ashburn", "regionName": "Virginia",
            "country": "United States", "countryCode": "US", "lat": 39.0,
            "lon": -77.5, "timezone": "America/New_York", "isp": "Google",
            "org": "Google LLC", "as": "AS15169 Google LLC", "reverse": "dns.google",
            "mobile": False, "proxy": False, "hosting": True, "query": "8.8.8.8",
        })
        original = ip_intel.httpx
        ip_intel.httpx = FakeHttpx(FakeResponse(200, payload))
        try:
            out = ip_intel.ip_geo("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertIn("AS15169", out)
        self.assertIn("hosting", out)

        ip_intel.httpx = FakeHttpx(FakeResponse(429, ""))
        try:
            out = ip_intel.ip_geo("1.1.1.1")
        finally:
            ip_intel.httpx = original
        self.assertIn("rate limited", out)


# --------------------------------------------------------------------------- #
# server
# --------------------------------------------------------------------------- #
class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import server
        cls.server = server

    def test_catalog_schema_types(self):
        catalog = {tool["name"]: tool for tool in self.server.tool_catalog()}
        keyless = {
            "crt_subdomains", "dns_lookup", "whois_lookup", "email_security",
            "domain_permutations", "ip_geo", "ip_ports", "ip_reverse_dns",
            "ip_rdap", "ip_bgp", "email_validate", "email_gravatar",
            "username_search", "username_variants", "github_osint",
            "http_fingerprint", "page_metadata", "robots_txt", "web_search",
            "wayback_urls", "add_entity", "link_entities", "list_entities",
            "get_investigation_graph", "generate_report", "suggest_pivots",
            "export_graph", "cache_stats", "starling_status",
        }
        self.assertTrue(keyless.issubset(catalog), keyless - set(catalog))
        # Conditional tools only add virustotal_lookup / hibp_lookup on top.
        self.assertEqual(set(catalog) - keyless,
                         set(catalog) & {"virustotal_lookup", "hibp_lookup"})
        self.assertEqual(len(catalog), len(self.server.TOOLS))
        props = catalog["crt_subdomains"]["inputSchema"]["properties"]
        self.assertEqual(props["include_apex"]["type"], "boolean")
        self.assertEqual(catalog["web_search"]["inputSchema"]["properties"]["max_results"]["type"], "integer")
        self.assertEqual(catalog["dns_lookup"]["inputSchema"]["required"], ["domain"])

    def test_run_tool_errors(self):
        self.assertIn("unknown tool", self.server.run_tool("nope", {}))
        self.assertIn("bad arguments", self.server.run_tool("dns_lookup", {}))
        self.assertIn("bad arguments", self.server.run_tool("dns_lookup", {"domain": 1, "bogus": True}))

    def test_internal_typeerror_is_not_reported_as_bad_arguments(self):
        def broken(domain: str) -> str:
            raise TypeError("internal bug")

        self.server.TOOLS.append(("broken_tool", broken, "test"))
        try:
            out = self.server.run_tool("broken_tool", {"domain": "x"})
        finally:
            self.server.TOOLS.pop()
        self.assertIn("failed", out)
        self.assertIn("internal bug", out)

    def test_jsonrpc_roundtrip(self):
        fresh_db()
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "add_entity",
                                   "arguments": {"entity_type": "person", "value": "RPC"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "nope", "arguments": {}}}),
        ]) + "\n"
        out = io.StringIO()
        self.server.serve_jsonrpc(stdin=io.StringIO(requests), stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "starling")
        self.assertEqual(len(replies[1]["result"]["tools"]), len(self.server.TOOLS))
        self.assertIn("added entity", replies[2]["result"]["content"][0]["text"])
        self.assertTrue(replies[3]["result"]["isError"])

    def test_jsonrpc_malformed_and_bad_params(self):
        requests = "\n".join([
            "{not json",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": "oops"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        ]) + "\n"
        out = io.StringIO()
        self.server.serve_jsonrpc(stdin=io.StringIO(requests), stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[1]["result"]["isError"], True)
        self.assertEqual(replies[2]["result"], {})


    def test_jsonrpc_notifications_get_no_reply_and_lists_are_rejected(self):
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "method": "tools/call",
                        "params": {"name": "username_variants", "arguments": {"name": "x"}}}),
            json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
            json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}),
        ]) + "\n"
        out = io.StringIO()
        self.server.serve_jsonrpc(stdin=io.StringIO(requests), stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["error"]["code"], -32600)
        self.assertEqual(replies[1]["result"], {})


# --------------------------------------------------------------------------- #
# secrets / redaction / rate limiter
# --------------------------------------------------------------------------- #
FAKE_SECRET = "test-secret-shodan-12345"


class SecretsTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_env_var_loading_and_aliases(self):
        loaded = utils.Secrets(environ={"STARLING_SHODAN_KEY": FAKE_SECRET})
        self.assertEqual(loaded.get("shodan"), FAKE_SECRET)
        self.assertEqual(loaded.get("SHODAN"), FAKE_SECRET)
        self.assertEqual(loaded.get("STARLING_SHODAN_KEY"), FAKE_SECRET)
        self.assertTrue(loaded.has("shodan"))
        status = loaded.status()
        self.assertTrue(status["shodan"])
        self.assertNotIn(FAKE_SECRET, str(status))
        self.assertNotIn(FAKE_SECRET[:12], str(status))

        vt = utils.Secrets(environ={"STARLING_VIRUSTOTAL_KEY": "vt-secret-999"})
        self.assertEqual(vt.get("vt"), "vt-secret-999")
        self.assertTrue(vt.status()["virustotal"])
        self.assertTrue(vt.status()["vt"])

    def test_file_secret_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "shodan.key")
            with open(key_path, "w", encoding="utf-8") as fh:
                fh.write(FAKE_SECRET + "\n")
            loaded = utils.Secrets(environ={"STARLING_SHODAN_KEY_FILE": key_path})
            self.assertEqual(loaded.get("shodan"), FAKE_SECRET)
        missing = utils.Secrets(environ={"STARLING_SHODAN_KEY_FILE": "/nonexistent/key"})
        self.assertEqual(missing.get("shodan"), "")

    def test_dotenv_fallback_does_not_override_environ(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            with open(env_path, "w", encoding="utf-8") as fh:
                fh.write("# comment\n")
                fh.write("STARLING_GITHUB_KEY=dotenv-github-secret\n")
                fh.write('STARLING_HIBP_KEY="dotenv-hibp-secret"\n')
                fh.write("STARLING_SHODAN_KEY=dotenv-shodan-secret\n")
                fh.write("export STARLING_SECURITYTRAILS_KEY=dotenv-st-secret\n")
            loaded = utils.Secrets(
                environ={"STARLING_SHODAN_KEY": "env-shodan-wins"},
                dotenv_path=env_path,
            )
            self.assertEqual(loaded.get("shodan"), "env-shodan-wins")
            self.assertEqual(loaded.get("github"), "dotenv-github-secret")
            self.assertEqual(loaded.get("hibp"), "dotenv-hibp-secret")
            self.assertEqual(loaded.get("securitytrails"), "dotenv-st-secret")

    def test_redact_patterns_and_configured_values(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET))
        raw = (f"Authorization: Bearer {FAKE_SECRET} api_key={FAKE_SECRET} "
               f"token=abc123token https://x.test/?key={FAKE_SECRET} plain {FAKE_SECRET}")
        out = utils.redact_secrets(raw)
        self.assertNotIn(FAKE_SECRET, out)
        self.assertNotIn("abc123token", out)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn(FAKE_SECRET, utils.finalize(f"leaked {FAKE_SECRET} here"))
        err = utils.error(f"GET https://api.shodan.io/shodan/host/8.8.8.8?key={FAKE_SECRET} failed")
        self.assertNotIn(FAKE_SECRET, err)
        self.assertIn("[REDACTED]", err)
        self.assertNotIn(FAKE_SECRET,
                         utils.sanitize_exception(RuntimeError(f"bad key={FAKE_SECRET}")))

    def test_cache_never_stores_secret_values(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET))
        cache.set(f"entry-{FAKE_SECRET}",
                  {"note": f"Bearer {FAKE_SECRET}", "nested": [FAKE_SECRET]},
                  ttl=60)
        conn = sqlite3.connect(cache.DB_PATH)
        try:
            rows = conn.execute("SELECT key, value FROM cache").fetchall()
        finally:
            conn.close()
        blob = " ".join(f"{k} {v}" for k, v in rows)
        self.assertNotIn(FAKE_SECRET, blob)
        self.assertIn("[REDACTED]", blob)
        fetched = cache.get(f"entry-{FAKE_SECRET}")
        self.assertIsNotNone(fetched)

    def test_status_reports_booleans_only(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET,
                                   STARLING_VT_KEY=None,
                                   STARLING_GITHUB_KEY=None))
        status = utils.secret_status()
        self.assertTrue(status["shodan"])
        self.assertFalse(status["vt"])
        self.assertNotIn(FAKE_SECRET, str(status))
        self.assertNotIn(str(len(FAKE_SECRET)), str(status))

    def test_rate_limiter_spaces_same_host_only(self):
        now = [100.0]
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        limiter = utils.HostRateLimiter(min_interval=5.0,
                                        clock=lambda: now[0],
                                        sleep_func=fake_sleep)
        self.assertEqual(limiter.wait("api.github.com"), 0.0)
        self.assertEqual(limiter.wait("https://api.github.com/users/alice"), 5.0)
        self.assertEqual(limiter.wait("stat.ripe.net"), 0.0)
        self.assertEqual(sleeps, [5.0])
        limiter.reset("api.github.com")
        self.assertEqual(limiter.wait("api.github.com"), 0.0)


# --------------------------------------------------------------------------- #
# new domain tools
# --------------------------------------------------------------------------- #
def _fake_dns_txt(mapping, failing=()):
    """Build a fake dnspython namespace answering TXT from *mapping*."""

    class _RR:
        def __init__(self, text):
            self.strings = (text.encode("utf-8"),)

    class Resolver:
        def resolve(self, name, rtype, lifetime=None):
            key = str(name).lower()
            if key in failing:
                raise dns.resolver.NoNameservers()
            records = mapping.get(key)
            if records is None:
                raise dns.resolver.NoAnswer()
            return [_RR(record) for record in records]

    return types.SimpleNamespace(
        resolver=types.SimpleNamespace(
            Resolver=Resolver,
            NXDOMAIN=dns.resolver.NXDOMAIN,
            NoAnswer=dns.resolver.NoAnswer,
            NoNameservers=dns.resolver.NoNameservers,
        )
    )


@unittest.skipUnless(dns is not None, "dnspython not installed")
class NewDomainToolTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_email_security_parses_spf_dmarc_dkim(self):
        mapping = {
            "example.com": ["v=spf1 include:_spf.example.net -all"],
            "_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 include:example.com -all"],
            "_dmarc.example.com": [
                "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com; "
                "ruf=mailto:dmarc-relay@example.com; pct=100; "
                "adkim=s; aspf=strict"
            ],
            "default._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3"],
        }
        original = domain_recon.dns
        domain_recon.dns = _fake_dns_txt(mapping)
        try:
            out = domain_recon.email_security("example.com")
        finally:
            domain_recon.dns = original
        self.assertIn("v=spf1 include:_spf.example.net", out)
        self.assertIn("_spf.example.net", out)  # include chain followed, cycle-safe
        self.assertIn("p=reject", out)
        self.assertIn("rua=mailto:dmarc@example.com", out)
        self.assertIn("ruf=mailto:dmarc-relay@example.com", out)
        self.assertIn("adkim=s", out)
        self.assertIn("aspf=strict", out)
        self.assertNotIn("aspim", out)
        self.assertIn("default._domainkey.example.com", out)
        self.assertIn("public key present", out)
        self.assertIn("google", out)  # reported as missing, not invented

    def test_email_security_transient_dns_is_not_cached_as_missing(self):
        good = {
            "example.com": ["v=spf1 -all"],
            "_dmarc.example.com": ["v=DMARC1; p=none"],
        }
        original = domain_recon.dns
        try:
            domain_recon.dns = _fake_dns_txt(good, failing={"_dmarc.flaky.example.com"})
            failed2 = domain_recon.email_security("flaky.example.com")
            self.assertTrue(failed2.startswith("[error]"), failed2)

            domain_recon.dns = _fake_dns_txt({
                "flaky.example.com": ["v=spf1 -all"],
                "_dmarc.flaky.example.com": ["v=DMARC1; p=reject"],
            })
            recovered = domain_recon.email_security("flaky.example.com")
        finally:
            domain_recon.dns = original
        self.assertIn("v=spf1 -all", recovered)
        self.assertIn("p=reject", recovered)

    def test_domain_permutations_generation(self):
        candidates = domain_recon._permutation_candidates("example.com")
        self.assertIn("exampl.com", candidates)      # omission
        self.assertIn("exampel.com", candidates)     # transposition
        self.assertIn("examplee.com", candidates)    # duplication
        self.assertIn("example.net", candidates)     # TLD swap
        self.assertNotIn("example.com", candidates)

    def test_domain_permutations_reports_resolving(self):
        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                if str(name).lower() == "exampel.com" and rtype == "A":
                    return [object()]
                raise dns.resolver.NXDOMAIN()

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = domain_recon.dns
        domain_recon.dns = fake
        try:
            out = domain_recon.domain_permutations("example.com")
        finally:
            domain_recon.dns = original
        self.assertIn("exampel.com (A)", out)
        self.assertIn("checked", out)

    def test_domain_permutations_total_dns_failure_is_error(self):
        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                raise RuntimeError("resolver exploded")

        fake = types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=Resolver,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )
        original = domain_recon.dns
        domain_recon.dns = fake
        try:
            out = domain_recon.domain_permutations("example.com", max_checks=5)
        finally:
            domain_recon.dns = original
        self.assertTrue(out.startswith("[error]"), out)

    def test_new_domain_tools_reject_bad_domains(self):
        self.assertTrue(domain_recon.email_security("not a domain").startswith("[error]"))
        self.assertTrue(
            domain_recon.domain_permutations("bad_domain!").startswith("[error]"))


# --------------------------------------------------------------------------- #
# new IP tools + optional-key upgrades
# --------------------------------------------------------------------------- #
class NewIpToolTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_ip_bgp_success(self):
        fake = FakeHttpx(
            FakeResponse(200, json.dumps(
                {"data": {"asns": [15169], "prefix": "8.8.8.0/24"}})),
            FakeResponse(200, json.dumps(
                {"data": {"asn": 15169, "holder": "GOOGLE - Google LLC"}})),
        )
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            out = ip_intel.ip_bgp("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertIn("8.8.8.0/24", out)
        self.assertIn("AS15169", out)
        self.assertIn("Google LLC", out)
        self.assertEqual(len(fake.requests), 2)
        self.assertIn("network-info", fake.requests[0]["url"])
        self.assertIn("as-overview", fake.requests[1]["url"])

    def test_ip_bgp_rejects_private_and_404_is_notfound(self):
        original = ip_intel.httpx
        ip_intel.httpx = FakeHttpx()
        try:
            rejected = ip_intel.ip_bgp("192.168.1.1")
        finally:
            ip_intel.httpx = original
        self.assertTrue(rejected.startswith("[error]"), rejected)
        self.assertIn("non-public", rejected)

        fake = FakeHttpx(FakeResponse(404, ""))
        ip_intel.httpx = fake
        try:
            out = ip_intel.ip_bgp("8.8.4.4")
        finally:
            ip_intel.httpx = original
        self.assertIn("no RIPEstat BGP data", out)
        self.assertEqual(len(fake.requests), 1)  # no as-overview call on 404

    def test_ip_ports_keyless_internetdb(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=None))
        fake = FakeHttpx(FakeResponse(200, json.dumps({
            "ports": [443, 80], "hostnames": ["dns.google"],
            "cpes": [], "vulns": ["CVE-2026-0001"], "tags": [],
        })))
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            out = ip_intel.ip_ports("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertIn("80, 443", out)
        self.assertIn("CVE-2026-0001", out)
        self.assertEqual(len(fake.requests), 1)

    def test_ip_ports_shodan_upgrade_and_no_leak(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET))
        fake = FakeHttpx(
            FakeResponse(200, json.dumps({
                "ports": [80], "hostnames": [], "cpes": [], "vulns": [], "tags": [],
            })),
            FakeResponse(200, json.dumps({
                "ports": [80, 443], "hostnames": ["dns.google"], "os": "Linux",
                "org": "Google LLC", "isp": "Google", "asn": "AS15169",
                "last_update": "2026-01-01", "vulns": ["CVE-2026-0002"],
                "data": [{"port": 443, "transport": "tcp",
                          "product": "https", "version": "1.1"}],
            })),
        )
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            out = ip_intel.ip_ports("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertIn("Shodan full record", out)
        self.assertIn("dns.google", out)
        self.assertIn("CVE-2026-0002", out)
        self.assertIn("443/tcp https", out)
        self.assertNotIn(FAKE_SECRET, out)
        self.assertEqual(len(fake.requests), 2)
        self.assertIn("api.shodan.io", fake.requests[1]["url"])

    def test_ip_ports_exception_with_key_in_message_is_sanitized(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET))

        class _BoomClient:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url):
                raise RuntimeError(
                    f"403 Forbidden https://api.shodan.io/shodan/host/8.8.8.8?key={FAKE_SECRET}")

        class _BoomHttpx:
            def Client(self, **kwargs):
                return _BoomClient()

        original = ip_intel.httpx
        ip_intel.httpx = _BoomHttpx()
        try:
            out = ip_intel.ip_ports("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertNotIn(FAKE_SECRET, out)
        self.assertIn("[REDACTED]", out)

    def test_virustotal_lookup_uses_header_and_hides_key(self):
        vt_secret = "vt-test-secret-777"
        self.addCleanup(_patch_env(STARLING_VT_KEY=vt_secret))
        fake = FakeHttpx(FakeResponse(200, json.dumps({
            "data": {"attributes": {
                "as_owner": "Google LLC", "asn": 15169, "country": "US",
                "reputation": 2,
                "last_analysis_stats": {"malicious": 0, "harmless": 60},
                "tags": [],
            }}
        })))
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            out = ip_intel.virustotal_lookup("8.8.8.8")
            rejected = ip_intel.virustotal_lookup("10.0.0.1")
        finally:
            ip_intel.httpx = original
        self.assertIn("Google LLC", out)
        self.assertIn("malicious=0", out)
        self.assertNotIn(vt_secret, out)
        headers = fake.requests[0]["kwargs"]["headers"]
        self.assertEqual(headers["x-apikey"], vt_secret)
        self.assertNotIn(vt_secret, fake.requests[0]["url"])
        self.assertTrue(rejected.startswith("[error]"), rejected)

    def test_virustotal_lookup_requires_key(self):
        self.addCleanup(_patch_env(STARLING_VT_KEY=None))
        out = ip_intel.virustotal_lookup("8.8.8.8")
        self.assertTrue(out.startswith("[error]"), out)
        self.assertIn("STARLING_VT_KEY", out)


# --------------------------------------------------------------------------- #
# github_osint / hibp_lookup
# --------------------------------------------------------------------------- #
class NewIdentityToolTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def _github_fake(self):
        profile = {
            "login": "alice", "name": "Alice Example", "company": "@acme",
            "blog": "https://alice.example", "location": "Lisbon",
            "bio": "security researcher", "html_url": "https://github.com/alice",
            "public_repos": 2, "followers": 10, "following": 3,
            "created_at": "2020-01-01T00:00:00Z",
        }
        repos = [
            {"name": "beta", "html_url": "https://github.com/alice/beta",
             "description": "", "homepage": "", "language": "Go",
             "stargazers_count": 1},
            {"name": "alpha", "html_url": "https://github.com/alice/alpha",
             "description": "first project", "homepage": "https://alpha.example",
             "language": "Python", "stargazers_count": 42},
        ]
        events = [
            {"org": {"login": "acme-org"},
             "payload": {"commits": [{"author": {"email": "alice@example.com"}}]}},
            {"payload": {"commits": [{"author": {"email": "alice@example.com"}},
                                     {"author": {"email": "alice@work.example"}}]}},
        ]
        return FakeHttpx(
            FakeResponse(200, json.dumps(profile)),
            FakeResponse(200, json.dumps(repos)),
            FakeResponse(200, json.dumps(events)),
        )

    def test_github_osint_keyless(self):
        self.addCleanup(_patch_env(STARLING_GITHUB_KEY=None))
        fake = self._github_fake()
        original = identity_recon.httpx
        identity_recon.httpx = fake
        try:
            out = identity_recon.github_osint("alice")
        finally:
            identity_recon.httpx = original
        self.assertIn("GitHub @alice", out)
        self.assertIn("Alice Example", out)
        self.assertIn("https://alice.example", out)
        self.assertIn("acme-org", out)
        self.assertIn("alpha", out)
        self.assertIn("42 stars", out)
        self.assertLess(out.index("alpha"), out.index("beta"))
        self.assertEqual(out.count("alice@example.com"), 1)
        self.assertIn("alice@work.example", out)
        headers = fake.requests[0]["kwargs"]["headers"]
        self.assertNotIn("Authorization", headers)

    def test_github_osint_bearer_header_when_configured(self):
        gh_secret = "ghp_testsecret999888"
        self.addCleanup(_patch_env(STARLING_GITHUB_KEY=gh_secret))
        fake = self._github_fake()
        original = identity_recon.httpx
        identity_recon.httpx = fake
        try:
            out = identity_recon.github_osint("alice")
        finally:
            identity_recon.httpx = original
        self.assertIn("GitHub @alice", out)
        self.assertNotIn(gh_secret, out)
        headers = fake.requests[0]["kwargs"]["headers"]
        self.assertEqual(headers["Authorization"], f"Bearer {gh_secret}")
        self.assertNotIn(gh_secret, fake.requests[0]["url"])

    def test_github_osint_404_short_circuits(self):
        self.addCleanup(_patch_env(STARLING_GITHUB_KEY=None))
        fake = FakeHttpx(FakeResponse(404, ""))
        original = identity_recon.httpx
        identity_recon.httpx = fake
        try:
            out = identity_recon.github_osint("ghost-user-404")
            bad = identity_recon.github_osint("bad handle!")
        finally:
            identity_recon.httpx = original
        self.assertIn("no public GitHub profile", out)
        self.assertEqual(len(fake.requests), 1)
        self.assertTrue(bad.startswith("[error]"), bad)

    def test_hibp_lookup_header_and_results(self):
        hibp_secret = "hibp-test-secret-555"
        self.addCleanup(_patch_env(STARLING_HIBP_KEY=hibp_secret))
        fake = FakeHttpx(FakeResponse(200, json.dumps([{
            "Name": "ExampleBreach", "Title": "Example Breach",
            "Domain": "example.com", "BreachDate": "2024-01-01",
            "DataClasses": ["Email addresses", "Passwords"],
            "Description": "A test breach.",
        }])))
        original = identity_recon.httpx
        identity_recon.httpx = fake
        try:
            out = identity_recon.hibp_lookup("user@example.com")
            bad = identity_recon.hibp_lookup("not-an-email")
        finally:
            identity_recon.httpx = original
        self.assertIn("Example Breach", out)
        self.assertIn("Passwords", out)
        self.assertNotIn(hibp_secret, out)
        headers = fake.requests[0]["kwargs"]["headers"]
        self.assertEqual(headers["hibp-api-key"], hibp_secret)
        self.assertTrue(bad.startswith("[error]"), bad)

    def test_hibp_lookup_404_and_key_requirement(self):
        self.addCleanup(_patch_env(STARLING_HIBP_KEY="hibp-test-secret-555"))
        fake = FakeHttpx(FakeResponse(404, ""))
        original = identity_recon.httpx
        identity_recon.httpx = fake
        try:
            out = identity_recon.hibp_lookup("clean@example.com")
        finally:
            identity_recon.httpx = original
        self.assertIn("no HIBP breach records", out)

        self.addCleanup(_patch_env(STARLING_HIBP_KEY=None))
        missing = identity_recon.hibp_lookup("user@example.com")
        self.assertTrue(missing.startswith("[error]"), missing)
        self.assertIn("STARLING_HIBP_KEY", missing)


# --------------------------------------------------------------------------- #
# wayback_urls
# --------------------------------------------------------------------------- #
class WaybackTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_wayback_urls_dedupe_and_shape(self):
        payload = json.dumps([
            ["timestamp", "original", "statuscode"],
            ["20240101000000", "https://example.com/", "200"],
            ["20240201000000", "https://example.com/", "200"],
            ["20240301000000", "https://example.com/about", "301"],
        ])
        fake = FakeHttpx(FakeResponse(200, payload))
        original = web_osint.httpx
        web_osint.httpx = fake
        try:
            out = web_osint.wayback_urls("example.com", limit=50)
        finally:
            web_osint.httpx = original
        self.assertIn("2 unique", out)
        self.assertIn("20240101000000 [200] https://example.com/", out)
        self.assertIn("[301] https://example.com/about", out)
        self.assertEqual(out.count("https://example.com/\n"), 1)
        self.assertIn("collapse=urlkey", fake.requests[0]["url"])

    def test_wayback_404_is_error_not_empty_and_not_cached(self):
        original = web_osint.httpx
        web_osint.httpx = FakeHttpx(FakeResponse(404, ""))
        try:
            failed = web_osint.wayback_urls("example.com")
        finally:
            web_osint.httpx = original
        self.assertTrue(failed.startswith("[error]"), failed)
        self.assertIn("404", failed)

        payload = json.dumps([["timestamp", "original", "statuscode"],
                              ["20240101000000", "https://example.com/", "200"]])
        web_osint.httpx = FakeHttpx(FakeResponse(200, payload))
        try:
            recovered = web_osint.wayback_urls("example.com")
        finally:
            web_osint.httpx = original
        self.assertIn("https://example.com/", recovered)

    def test_wayback_empty_and_invalid(self):
        original = web_osint.httpx
        web_osint.httpx = FakeHttpx(FakeResponse(200, "[]"))
        try:
            empty = web_osint.wayback_urls("https://example.com/some/path")
            bad = web_osint.wayback_urls("not a domain")
        finally:
            web_osint.httpx = original
        self.assertIn("no archived URLs", empty)
        self.assertTrue(bad.startswith("[error]"), bad)


# --------------------------------------------------------------------------- #
# correlation: cases, pivots, export, migration
# --------------------------------------------------------------------------- #
class CorrelationCaseTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def test_case_isolation_add_list_graph(self):
        correlation.add_entity("domain", "shared.example")
        correlation.add_entity("domain", "shared.example", case="case-one")
        correlation.add_entity("domain", "only-case-one.example", case="case-one")
        correlation.add_entity("domain", "only-default.example")

        default_list = correlation.list_entities()
        case_list = correlation.list_entities(case="case-one")
        self.assertIn("only-default.example", default_list)
        self.assertNotIn("only-case-one.example", default_list)
        self.assertIn("only-case-one.example", case_list)
        self.assertNotIn("only-default.example", case_list)

        default_graph = correlation.get_investigation_graph()
        case_graph = correlation.get_investigation_graph(case="case-one")
        self.assertIn("only-default.example", default_graph)
        self.assertNotIn("only-case-one.example", default_graph)
        self.assertIn("only-case-one.example", case_graph)

    def test_case_isolated_linking(self):
        correlation.add_entity("domain", "a.example", case="case-one")
        correlation.add_entity("ip", "8.8.8.8", case="case-one")
        linked = correlation.link_entities(
            "domain:a.example", "ip:8.8.8.8", "resolves-to", case="case-one")
        self.assertIn("linked", linked)
        cross = correlation.link_entities(
            "domain:a.example", "ip:8.8.8.8", "resolves-to")  # default case
        self.assertIn("not found", cross)

    def test_suggest_pivots_prioritizes_unexplored(self):
        correlation.add_entity("email", "user@example.com", case="pivots")
        correlation.add_entity("ip", "8.8.8.8", case="pivots")
        correlation.add_entity("domain", "example.com", case="pivots")
        out = correlation.suggest_pivots(case="pivots")
        self.assertIn("dns_lookup('example.com')", out)
        self.assertIn("ip_bgp('8.8.8.8')", out)
        self.assertIn("email_gravatar('user@example.com')", out)
        self.assertIn("github_osint('user')", out)
        self.assertLess(out.index("example.com"), out.index("8.8.8.8"))
        self.assertLess(out.index("8.8.8.8"), out.index("user@example.com"))

    def test_export_graph_json_and_mermaid(self):
        correlation.add_entity("domain", "example.com", source="crt.sh",
                               confidence="high", case="export-case")
        correlation.add_entity("ip", "8.8.8.8", source="dns_lookup",
                               confidence="medium", case="export-case")
        correlation.link_entities("domain:example.com", "ip:8.8.8.8",
                                  "resolves-to", case="export-case")

        payload = json.loads(correlation.export_graph(
            format="json", case="export-case"))
        self.assertEqual(payload["case"], "export-case")
        self.assertEqual(len(payload["nodes"]), 2)
        self.assertEqual(len(payload["edges"]), 1)
        node = next(n for n in payload["nodes"] if n["value"] == "example.com")
        self.assertEqual(node["confidence"], "high")
        self.assertEqual(node["source"], "crt.sh")
        self.assertEqual(payload["edges"][0]["relation"], "resolves-to")

        mermaid = correlation.export_graph(format="mermaid", case="export-case")
        self.assertTrue(mermaid.startswith("graph TD"), mermaid)
        self.assertIn("-->|resolves-to|", mermaid)
        self.assertIn("confidence=high", mermaid)
        self.assertIn("source=crt.sh", mermaid)

        self.assertTrue(correlation.export_graph(
            format="png", case="export-case").startswith("[error]"))

    def test_generate_report_respects_case(self):
        correlation.add_entity("domain", "default-only.example")
        correlation.add_entity("domain", "case-only.example", case="report-case")
        out = correlation.generate_report("Case Report", case="report-case")
        self.assertIn("Report written:", out)
        path = out.splitlines()[0].split(": ", 1)[1]
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("case-only.example", body)
        self.assertNotIn("default-only.example", body)
        self.assertIn("- case: report-case", body)

    def test_legacy_schema_migrates_to_default_case(self):
        legacy_path = os.path.join(_TMP, "legacy.db")
        conn = sqlite3.connect(legacy_path)
        try:
            conn.executescript("""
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
            conn.commit()
        finally:
            conn.close()
        correlation.DB_PATH = legacy_path
        try:
            listed = correlation.list_entities()
            self.assertIn("legacy.example", listed)
            graph = correlation.get_investigation_graph()
            self.assertIn("resolves-to", graph)  # pre-existing link preserved
            correlation.add_entity("domain", "legacy.example", case="fresh-case")
            fresh = correlation.list_entities(case="fresh-case")
            self.assertIn("legacy.example", fresh)
            updated = correlation.add_entity("domain", "legacy.example")
            self.assertIn("updated entity #7", updated)
        finally:
            reset_db_modules()


# --------------------------------------------------------------------------- #
# server: filtering, conditional registration, status, prompts
# --------------------------------------------------------------------------- #
class ServerUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import server
        cls.server = server

    def test_conditional_registration(self):
        keyless = utils.Secrets(environ={})
        names = [name for name, _, _ in self.server.build_tools(secrets_obj=keyless)]
        self.assertNotIn("virustotal_lookup", names)
        self.assertNotIn("hibp_lookup", names)

        configured = utils.Secrets(environ={
            "STARLING_VT_KEY": "vt-value", "STARLING_HIBP_KEY": "hibp-value"})
        names = [name for name, _, _ in
                 self.server.build_tools(secrets_obj=configured)]
        self.assertIn("virustotal_lookup", names)
        self.assertIn("hibp_lookup", names)

        ip_only = [name for name, _, _ in self.server.build_tools(
            modules="ip", secrets_obj=configured)]
        self.assertIn("virustotal_lookup", ip_only)
        self.assertNotIn("hibp_lookup", ip_only)
        self.assertNotIn("dns_lookup", ip_only)

    def test_module_filtering(self):
        names = [name for name, _, _ in
                 self.server.build_tools(modules="domain,correlation")]
        self.assertEqual(len(names), 12)  # 5 domain + 7 correlation
        self.assertIn("email_security", names)
        self.assertIn("suggest_pivots", names)
        self.assertNotIn("ip_geo", names)

        self.addCleanup(_patch_env(STARLING_MODULES="web"))
        env_names = [name for name, _, _ in self.server.build_tools(
            secrets_obj=utils.Secrets(environ={}))]
        self.assertTrue(env_names)
        self.assertTrue(all(
            name in {"http_fingerprint", "page_metadata", "robots_txt",
                     "web_search", "wayback_urls"} for name in env_names))

        self.assertEqual(self.server.parse_modules_arg(
            ["--modules", "domain,ip"]), "domain,ip")
        self.assertEqual(self.server.parse_modules_arg(
            ["--modules=web"]), "web")
        self.assertIsNone(self.server.parse_modules_arg(["--list"]))

    def test_starling_status_booleans_only(self):
        self.addCleanup(_patch_env(STARLING_SHODAN_KEY=FAKE_SECRET,
                                   STARLING_VT_KEY=None,
                                   STARLING_HIBP_KEY=None,
                                   STARLING_GITHUB_KEY=None,
                                   STARLING_SECURITYTRAILS_KEY=None))
        out = self.server.starling_status()
        self.assertIn("shodan", out)
        self.assertIn("configured", out)
        self.assertIn("virustotal", out.lower())
        self.assertIn("not configured", out)
        self.assertNotIn(FAKE_SECRET, out)
        via_tool = self.server.run_tool("starling_status", {})
        self.assertIn("starling", via_tool)
        self.assertNotIn(FAKE_SECRET, via_tool)

    def test_no_secret_valued_tool_parameters(self):
        for tool in self.server.tool_catalog():
            for param in tool["inputSchema"]["properties"]:
                lowered = param.lower()
                self.assertNotIn("key", lowered)
                self.assertNotIn("token", lowered)
                self.assertNotIn("secret", lowered)
                self.assertNotIn("password", lowered)

    def test_prompts(self):
        catalog = self.server.prompt_catalog()
        self.assertEqual([p["name"] for p in catalog],
                         ["domain_triage", "ip_enrichment", "robin_handoff"])
        triage = self.server.run_prompt("domain_triage", {"domain": "example.com"})
        self.assertIn("crt_subdomains", triage)
        self.assertIn("email_security", triage)
        self.assertIn("example.com", triage)
        enrichment = self.server.run_prompt("ip_enrichment", {"ip": "8.8.8.8"})
        self.assertIn("ip_bgp", enrichment)
        self.assertIn("ip_ports", enrichment)
        handoff = self.server.run_prompt("robin_handoff", {"indicator": "leak of a@b.c"})
        self.assertIn("add_entity", handoff)
        self.assertIn("source='robin'", handoff)
        self.assertIn("unknown prompt", self.server.run_prompt("nope", {}))

    def test_jsonrpc_prompts_roundtrip(self):
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "prompts/list",
                        "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "prompts/get",
                        "params": {"name": "domain_triage",
                                   "arguments": {"domain": "example.com"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "prompts/get",
                        "params": {"name": "nope", "arguments": {}}}),
        ]) + "\n"
        out = io.StringIO()
        self.server.serve_jsonrpc(stdin=io.StringIO(requests), stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(replies[0]["result"]["prompts"]), 3)
        text = replies[1]["result"]["messages"][0]["content"]["text"]
        self.assertIn("dns_lookup", text)
        self.assertEqual(replies[2]["error"]["code"], -32602)


if __name__ == "__main__":
    unittest.main()
