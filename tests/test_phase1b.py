# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Phase 1B/1C regression tests (stages added incrementally)."""

import json
import os
import sys
import tempfile
import types
import unittest

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)

import cache  # noqa: E402
import utils  # noqa: E402
from modules import domain_recon, identity_recon, ip_intel, web_osint  # noqa: E402

try:
    import dns.exception
    import dns.resolver
except ImportError:  # pragma: no cover
    dns = None


class FakeResponse:
    def __init__(self, status_code=200, body="", json_data=None, url="https://example.com/"):
        self.status_code = status_code
        self._body = body
        self._json = json_data
        self.url = url
        self.headers = {}
        self.encoding = "utf-8"

    @property
    def text(self):
        return self._body

    def json(self):
        if self._json is not None:
            return self._json
        return json.loads(self._body)

    def iter_bytes(self):
        yield self._body.encode("utf-8") if isinstance(self._body, str) else self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeClient:
    def __init__(self, handler):
        self._handler = handler
        self.requests = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url):
        self.requests.append(str(url))
        result = self._handler(str(url))
        if isinstance(result, BaseException):
            raise result
        return result

    def stream(self, method, url):
        response = self.get(url)
        return response


class FakeHttpx:
    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def Client(self, **kwargs):
        client = FakeClient(self.handler)
        client.requests = self.requests
        return client


@unittest.skipUnless(dns is not None, "dnspython not installed")
class NegativeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="starling-p1b-neg-")
        self._old_cache_path = cache.DB_PATH
        cache.DB_PATH = os.path.join(self.tmp, "cache.db")
        utils.reset_rate_limiter()

    def tearDown(self):
        cache.DB_PATH = self._old_cache_path

    def _dns(self, resolver_cls):
        return types.SimpleNamespace(
            resolver=types.SimpleNamespace(
                Resolver=resolver_cls,
                NXDOMAIN=dns.resolver.NXDOMAIN,
                NoAnswer=dns.resolver.NoAnswer,
                NoNameservers=dns.resolver.NoNameservers,
            )
        )

    def test_dns_servfail_is_not_cached_as_negative(self):
        calls = []

        class Resolver:
            def __init__(self):
                pass

            def resolve(self, name, rtype, lifetime=None):
                calls.append((name, rtype))
                if len(calls) == 1:
                    raise dns.resolver.NoNameservers()
                answer = types.SimpleNamespace(address="93.184.216.34")
                return [answer]

        original = domain_recon.dns
        domain_recon.dns = self._dns(Resolver)
        try:
            first = domain_recon.dns_lookup("servfail.example", "A")
            second = domain_recon.dns_lookup("servfail.example", "A")
        finally:
            domain_recon.dns = original
        self.assertTrue(first.startswith("[error]"), first)
        self.assertNotIn("nonameservers", first)
        self.assertIn("93.184.216.34", second)
        self.assertNotIn("[cached]", second)
        self.assertEqual(cache.stats()["total"], 1)
        self.assertEqual(len(calls), 2)

    def test_dns_timeout_is_transient_and_not_cached(self):
        calls = []

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                calls.append(name)
                if len(calls) == 1:
                    raise dns.exception.Timeout()
                return [types.SimpleNamespace(address="93.184.216.34")]

        original = domain_recon.dns
        domain_recon.dns = self._dns(Resolver)
        try:
            first = domain_recon.dns_lookup("timeout.example", "A")
            second = domain_recon.dns_lookup("timeout.example", "A")
        finally:
            domain_recon.dns = original
        self.assertTrue(first.startswith("[error]"), first)
        self.assertIn("93.184.216.34", second)
        self.assertEqual(len(calls), 2)

    def test_dns_nxdomain_is_definitive_and_cached(self):
        calls = []

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                calls.append(name)
                raise dns.resolver.NXDOMAIN()

        original = domain_recon.dns
        domain_recon.dns = self._dns(Resolver)
        try:
            first = domain_recon.dns_lookup("missing.example", "A")
            second = domain_recon.dns_lookup("missing.example", "A")
        finally:
            domain_recon.dns = original
        self.assertIn("nxdomain", first)
        self.assertIn("[cached]", second)
        self.assertEqual(len(calls), 1)

    def test_ip_geo_failure_is_not_cached_and_retries(self):
        payload = {
            "status": "success", "city": "Ashburn", "regionName": "Virginia",
            "country": "United States", "countryCode": "US", "lat": 39.0,
            "lon": -77.5, "timezone": "America/New_York", "isp": "Google",
            "org": "Google LLC", "as": "AS15169 Google LLC", "reverse": "",
            "mobile": False, "proxy": False, "hosting": True, "query": "8.8.8.8",
        }
        responses = [
            FakeResponse(200, json_data={"status": "fail", "message": "reserved range"}),
            FakeResponse(200, json_data=payload),
        ]

        def handler(_url):
            return responses.pop(0)

        fake = FakeHttpx(handler)
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            first = ip_intel.ip_geo("8.8.8.8")
            self.assertTrue(first.startswith("[error]"), first)
            self.assertIn("reserved range", first)
            self.assertEqual(cache.stats()["total"], 0)
            second = ip_intel.ip_geo("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertIn("AS15169", second)
        self.assertNotIn("[cached]", second)
        self.assertEqual(len(fake.requests), 2)

    def test_ip_geo_http_404_is_error_not_cached_negative(self):
        fake = FakeHttpx(lambda _url: FakeResponse(404, body="not found"))
        original = ip_intel.httpx
        ip_intel.httpx = fake
        try:
            out = ip_intel.ip_geo("8.8.8.8")
        finally:
            ip_intel.httpx = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertNotIn("no geolocation data", out)
        self.assertEqual(cache.stats()["total"], 0)

    def test_username_probe_transient_failure_is_not_cached_negative(self):
        sites = [("Alpha", "https://alpha.example/{}"),
                 ("Beta", "https://beta.example/{}")]
        original_sites = identity_recon.PROBE_SITES
        original_httpx = identity_recon.httpx
        first_fake = FakeHttpx(
            lambda url: TimeoutError("probe timed out")
            if "alpha" in url else FakeResponse(404, body="missing")
        )
        second_fake = FakeHttpx(
            lambda url: FakeResponse(
                200, body="<title>alice (Alice)</title> alice",
                url="https://alpha.example/alice",
            )
            if "alpha" in url else FakeResponse(404, body="missing")
        )
        try:
            identity_recon.PROBE_SITES = sites
            identity_recon.httpx = first_fake
            failed = identity_recon.username_search("alice")
            self.assertTrue(failed.startswith("[error]"), failed)
            self.assertIn("incomplete", failed)
            self.assertEqual(cache.stats()["total"], 0)
            identity_recon.httpx = second_fake
            recovered = identity_recon.username_search("alice")
        finally:
            identity_recon.PROBE_SITES = original_sites
            identity_recon.httpx = original_httpx
        self.assertIn("Alpha [confirmed page]", recovered)
        self.assertNotIn("[cached]", recovered)

    def test_username_definitive_404s_are_cacheable_negative(self):
        sites = [("Alpha", "https://alpha.example/{}"),
                 ("Beta", "https://beta.example/{}")]
        original_sites = identity_recon.PROBE_SITES
        original_httpx = identity_recon.httpx
        fake = FakeHttpx(lambda _url: FakeResponse(404, body="missing"))
        try:
            identity_recon.PROBE_SITES = sites
            identity_recon.httpx = fake
            first = identity_recon.username_search("nobody")
            second = identity_recon.username_search("nobody")
        finally:
            identity_recon.PROBE_SITES = original_sites
            identity_recon.httpx = original_httpx
        self.assertIn("no profile found", first)
        self.assertIn("[cached]", second)
        self.assertEqual(len(fake.requests), 2)

    def test_robots_5xx_is_not_cached_as_missing(self):
        original_httpx = web_osint.httpx
        failures = [FakeResponse(503, body="unavailable")]
        first_fake = FakeHttpx(lambda _url: failures.pop(0))
        second_fake = FakeHttpx(lambda _url: FakeResponse(404, body="missing"))
        try:
            web_osint.httpx = first_fake
            failed = web_osint.robots_txt("https://example.com")
            self.assertTrue(failed.startswith("[error]"), failed)
            self.assertEqual(cache.stats()["total"], 0)
            web_osint.httpx = second_fake
            missing = web_osint.robots_txt("https://example.com")
            cached = web_osint.robots_txt("https://example.com")
        finally:
            web_osint.httpx = original_httpx
        self.assertIn("HTTP 404", missing)
        self.assertIn("HTTP 404", cached)
        self.assertEqual(len(second_fake.requests), 1)

    def test_partial_permutation_dns_failure_is_not_cached_as_empty(self):
        calls = {"n": 0}

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                calls["n"] += 1
                if calls["n"] <= 1:
                    raise dns.exception.Timeout()
                raise dns.resolver.NXDOMAIN()

        original = domain_recon.dns
        domain_recon.dns = self._dns(Resolver)
        try:
            out = domain_recon.domain_permutations("example.com", max_checks=2)
        finally:
            domain_recon.dns = original
        self.assertTrue(out.startswith("[error]"), out)
        self.assertEqual(cache.stats()["total"], 0)


if __name__ == "__main__":
    unittest.main()
