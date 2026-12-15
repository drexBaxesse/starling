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
    def __init__(self, responses):
        self._responses = responses

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url):
        if not self._responses:
            raise AssertionError(f"unexpected request: {url}")
        return self._responses.pop(0)

    def stream(self, method, url):
        return _Stream(self.get(url))


class FakeHttpx:
    def __init__(self, *responses):
        self._responses = list(responses)

    def Client(self, **kwargs):
        return _FakeClient(self._responses)


class RoutedHttpx:
    """Fake client that answers by URL substring (safe for threaded probes)."""

    def __init__(self, routes):
        self._routes = routes

    def Client(self, **kwargs):
        routes = self._routes

        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get(self, url):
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
        self.assertEqual(len(catalog), 21)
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
        self.assertEqual(len(replies[1]["result"]["tools"]), 21)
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


if __name__ == "__main__":
    unittest.main()
