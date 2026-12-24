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

    def test_domain_permutations_emits_one_transient_note(self):
        first_name = []

        class Resolver:
            def resolve(self, name, rtype, lifetime=None):
                if not first_name:
                    first_name.append(name)
                if name == first_name[0]:
                    return [types.SimpleNamespace(address="93.184.216.34")]
                raise dns.exception.Timeout()

        original = domain_recon.dns
        domain_recon.dns = self._dns(Resolver)
        try:
            out = domain_recon.domain_permutations("example.com", max_checks=2)
        finally:
            domain_recon.dns = original
        self.assertIn("could not be checked", out)
        self.assertEqual(out.count("note:"), 1, out)

    def test_username_partial_failure_disclosed_when_hit_exists(self):
        sites = [("Alpha", "https://alpha.example/{}"),
                 ("Beta", "https://beta.example/{}")]
        original_sites = identity_recon.PROBE_SITES
        original_httpx = identity_recon.httpx
        fake = FakeHttpx(
            lambda url: TimeoutError("probe timed out")
            if "alpha" in url else FakeResponse(
                200, body="<title>bob (Bob)</title> bob",
                url="https://beta.example/bob")
        )
        try:
            identity_recon.PROBE_SITES = sites
            identity_recon.httpx = fake
            first = identity_recon.username_search("bob")
            second = identity_recon.username_search("bob")
        finally:
            identity_recon.PROBE_SITES = original_sites
            identity_recon.httpx = original_httpx
        self.assertFalse(first.startswith("[error]"), first)
        self.assertIn("Beta [confirmed page]", first)
        self.assertIn("1 of 2 site(s) failed transiently", first)
        self.assertIn("coverage incomplete", first)
        self.assertIn("[cached]", second)
        self.assertIn("coverage incomplete", second)
        self.assertEqual(len(fake.requests), 2)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------- #
# Stage 2: hardened outbound HTTP (netguard)
# --------------------------------------------------------------------------- #
import http.server  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402
from contextlib import contextmanager  # noqa: E402

import httpcore  # noqa: E402
import netguard  # noqa: E402


def _addr(family, ip, port=443):
    host = (ip, port) if family == socket.AF_INET else (ip, port, 0, 0)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, host)


class _LocalServer:
    """Tiny loopback HTTP server for exercising the real socket path."""

    def __init__(self):
        self.requests = []
        self._server = None
        self._thread = None

    def __enter__(self):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                return

            def _record(self):
                outer.requests.append({
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "host": self.headers.get("Host"),
                })

            def _send(self, status, body=b"ok", headers=None):
                self.send_response(status)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                if "Content-Length" not in (headers or {}):
                    self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_GET(self):
                self._record()
                port = outer._server.server_address[1]
                if self.path == "/ok":
                    self._send(200, b"hello-pinned")
                elif self.path.startswith("/same"):
                    self._send(302, b"", {"Location": "/final"})
                elif self.path.startswith("/cross"):
                    self._send(302, b"", {
                        "Location": f"http://127.0.0.1:{port}/final"})
                elif self.path.startswith("/private"):
                    self._send(302, b"", {
                        "Location": "http://169.254.169.254/latest/meta-data"})
                elif self.path.startswith("/cred"):
                    self._send(302, b"", {
                        "Location": f"http://user:pass@127.0.0.1:{port}/final"})
                elif self.path.startswith("/loop"):
                    self._send(302, b"", {"Location": "/loop"})
                elif self.path.startswith("/to-evil"):
                    self._send(302, b"", {"Location": "http://evil.test/x"})
                elif self.path.startswith("/big-cl"):
                    self.send_response(200)
                    self.send_header("Content-Length", "10000000")
                    self.end_headers()
                elif self.path.startswith("/big-stream"):
                    self.send_response(200)
                    self.send_header("Content-Length", "5000")
                    self.end_headers()
                    try:
                        self.wfile.write(b"A" * 5000)
                    except OSError:
                        pass
                else:
                    self._send(200, b"final:" + self.path.encode())

        class QuietServer(http.server.ThreadingHTTPServer):
            def handle_error(self, _request, _client_address):
                return

        self._server = QuietServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        return False

    @property
    def port(self):
        return self._server.server_address[1]


@contextmanager
def _allow_loopback_only():
    """Test-only validator shim allowing 127.0.0.1 for the local server."""
    original = netguard.nonpublic_reason

    def shim(addr):
        if str(addr) == "127.0.0.1":
            return ""
        return original(addr)

    netguard.nonpublic_reason = shim
    try:
        yield
    finally:
        netguard.nonpublic_reason = original


class NetGuardTests(unittest.TestCase):
    def _resolver(self, ip="127.0.0.1", family=socket.AF_INET):
        calls = []

        def resolve(host, port):
            calls.append((host, port))
            return [_addr(family, ip, port)]

        resolve.calls = calls
        return resolve

    def _client(self, resolver, *, follow=True, max_bytes=100_000, max_redirects=5,
                headers=None):
        backend = netguard.PinnedBackend(resolver=resolver)
        transport = netguard.PinnedTransport(backend=backend)
        return netguard.HardenedClient(
            transport=transport, follow_redirects=follow, timeout=2,
            max_bytes=max_bytes, max_redirects=max_redirects, headers=headers)

    def test_validate_url_rejects_private_credentials_and_bad_schemes(self):
        for url in (
            "http://127.0.0.1/", "http://[::1]/", "http://10.0.0.1/",
            "http://100.64.0.1/", "http://169.254.169.254/",
            "http://0.0.0.0/", "http://[fc00::1]/", "http://[fe80::1]/",
            "http://[64:ff9b::7f00:1]/", "http://[::ffff:127.0.0.1]/",
            "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/",
            "http://127.1/", "http://localhost/", "http://foo.internal/",
            "http://metadata.google.internal/", "http://user:pass@example.com/",
            "ftp://example.com/", "file:///etc/passwd", "http://example.com:99999/",
        ):
            with self.assertRaises(netguard.URLRejectedError, msg=url):
                netguard.validate_url(url)
        self.assertEqual(netguard.validate_url("https://example.com/a?b=1"),
                         "https://example.com/a?b=1")

    def test_all_resolved_addresses_validated_ipv4_ipv6_and_mixed(self):
        connected = []

        def connector(family, socktype, proto, sockaddr, *_args):
            connected.append(sockaddr)
            return object()

        # IPv4 public accepted and pinned to that address.
        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [_addr(socket.AF_INET, "93.184.216.34", p)],
            connector=connector)
        backend.connect_tcp("pinned.test", 80)
        self.assertEqual(connected[-1], ("93.184.216.34", 80))

        # IPv6 public accepted and pinned to that address.
        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [
                _addr(socket.AF_INET6, "2606:4700:4700::1111", p)],
            connector=connector)
        backend.connect_tcp("v6.test", 443)
        self.assertEqual(connected[-1][0], "2606:4700:4700::1111")

        # Mixed public + private must reject before any connection attempt.
        before = len(connected)
        for private in ("10.0.0.7", "127.0.0.1", "169.254.169.254", "100.64.1.1"):
            backend = netguard.PinnedBackend(
                resolver=lambda h, p, priv=private: [
                    _addr(socket.AF_INET, "93.184.216.34", p),
                    _addr(socket.AF_INET, priv, p),
                ],
                connector=connector)
            with self.assertRaises(netguard.BlockedAddressError, msg=private):
                backend.connect_tcp("mixed.test", 80)
        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [
                _addr(socket.AF_INET6, "2606:4700:4700::1111", p),
                _addr(socket.AF_INET6, "fc00::1", p),
            ], connector=connector)
        with self.assertRaises(netguard.BlockedAddressError):
            backend.connect_tcp("mixed6.test", 443)
        self.assertEqual(len(connected), before)

    def test_dns_rebinding_resolves_once_and_connects_to_validated_ip(self):
        calls = []

        def resolver(host, port):
            calls.append(host)
            if len(calls) == 1:
                return [_addr(socket.AF_INET, "93.184.216.34", port)]
            # A second lookup would return a private rebound address.
            return [_addr(socket.AF_INET, "127.0.0.1", port)]

        connected = []

        def connector(family, socktype, proto, sockaddr, *_args):
            connected.append(sockaddr)
            return object()

        backend = netguard.PinnedBackend(resolver=resolver, connector=connector)
        backend.connect_tcp("rebind.test", 80)
        self.assertEqual(calls, ["rebind.test"])
        self.assertEqual(connected, [("93.184.216.34", 80)])

    def test_connection_failures_try_only_validated_addresses_then_raise(self):
        attempts = []

        def connector(family, socktype, proto, sockaddr, *_args):
            attempts.append(sockaddr)
            raise ConnectionRefusedError("refused")

        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [
                _addr(socket.AF_INET, "93.184.216.34", p),
                _addr(socket.AF_INET, "93.184.216.35", p),
            ], connector=connector)
        with self.assertRaises(httpcore.ConnectError):
            backend.connect_tcp("down.test", 80)
        self.assertEqual(attempts, [("93.184.216.34", 80), ("93.184.216.35", 80)])

    def test_resolved_private_and_dns_failure_never_open_socket(self):
        connected = []

        def connector(*args):
            connected.append(args)
            return object()

        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [_addr(socket.AF_INET, "10.1.2.3", p)],
            connector=connector)
        with self.assertRaises(netguard.BlockedAddressError):
            backend.connect_tcp("internal.test", 80)

        def broken(_h, _p):
            raise socket.gaierror("temporary failure")

        backend = netguard.PinnedBackend(resolver=broken, connector=connector)
        with self.assertRaises(httpcore.ConnectError):
            backend.connect_tcp("broken.test", 80)

        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [], connector=connector)
        with self.assertRaises(httpcore.ConnectError):
            backend.connect_tcp("empty.test", 80)
        self.assertEqual(connected, [])

    def test_dns_resolution_failure_maps_to_url_rejected_error(self):
        def broken(_h, _p):
            raise socket.gaierror("temporary failure")

        backend = netguard.PinnedBackend(resolver=broken, connector=None)
        with self.assertRaises(netguard.URLRejectedError):
            backend.connect_tcp("broken.test", 80)
        self.assertTrue(issubclass(
            netguard.DNSResolutionError, netguard.URLRejectedError))
        self.assertTrue(issubclass(
            netguard.DNSResolutionError, httpcore.ConnectError))
        with self._client(broken) as client:
            with self.assertRaises(netguard.URLRejectedError):
                client.get("http://broken.test/")
        with self._client(lambda _h, _p: []) as client:
            with self.assertRaises(netguard.URLRejectedError):
                client.get("http://empty.test/")

    def test_web_osint_url_uses_netguard_policy(self):
        saved = os.environ.get("STARLING_SSRF_RESOLVE")
        os.environ["STARLING_SSRF_RESOLVE"] = "0"
        try:
            for url in (
                "http://foo.localhost/", "http://foo.home.arpa/",
                "http://metadata/", "http://example.com:99999/",
                "http://user:pass@example.com/", "http://2130706433/",
            ):
                with self.assertRaises(ValueError, msg=url):
                    web_osint._url(url)
            self.assertEqual(web_osint._url("example.com"),
                             "https://example.com")
            self.assertEqual(web_osint._url("https://example.com/a?b=1"),
                             "https://example.com/a?b=1")
        finally:
            if saved is None:
                os.environ.pop("STARLING_SSRF_RESOLVE", None)
            else:
                os.environ["STARLING_SSRF_RESOLVE"] = saved

    def test_real_pinned_connection_preserves_host_header_and_ignores_proxy_env(self):
        saved = {k: os.environ.get(k) for k in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy")}
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:1"
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:1"
        os.environ["ALL_PROXY"] = "http://127.0.0.1:1"
        try:
            with _LocalServer() as server, _allow_loopback_only():
                resolver = self._resolver()
                with self._client(resolver) as client:
                    response = client.get(f"http://pinned.test:{server.port}/ok")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.text, "hello-pinned")
                self.assertEqual(resolver.calls, [("pinned.test", server.port)])
                self.assertEqual(server.requests[0]["host"], f"pinned.test:{server.port}")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_redirects_revalidate_and_strip_credentials_cross_origin(self):
        with _LocalServer() as server, _allow_loopback_only():
            base = f"http://pinned.test:{server.port}"
            headers = {
                "User-Agent": "starling-test", "Accept": "application/json",
                "Authorization": "Bearer test-secret-token-value",
                "Cookie": "session=secret-cookie",
                "x-apikey": "secret-vt-key",
                "hibp-api-key": "secret-hibp-key",
                "X-Custom": "keep-me",
            }
            # Same-origin redirect keeps credentials.
            with self._client(self._resolver(), headers=headers) as client:
                response = client.get(base + "/same")
            self.assertEqual(response.status_code, 200)
            final_same = [r for r in server.requests if r["path"] == "/final"][-1]
            self.assertEqual(final_same["headers"]["authorization"],
                             "Bearer test-secret-token-value")
            self.assertEqual(final_same["headers"]["x-apikey"], "secret-vt-key")
            self.assertEqual(final_same["headers"]["x-custom"], "keep-me")

            # Cross-origin redirect strips every credential header.
            server.requests.clear()
            with self._client(self._resolver(), headers=headers) as client:
                response = client.get(base + "/cross")
            self.assertEqual(response.status_code, 200)
            final_cross = [r for r in server.requests if r["path"] == "/final"][-1]
            for name in ("authorization", "cookie", "x-apikey", "hibp-api-key"):
                self.assertNotIn(name, final_cross["headers"])
            self.assertEqual(final_cross["headers"]["x-custom"], "keep-me")
            self.assertEqual(final_cross["headers"]["user-agent"], "starling-test")

            # Redirects to metadata/loopback-like literals are refused.
            with self._client(self._resolver()) as client:
                with self.assertRaises(netguard.URLRejectedError):
                    client.get(base + "/private")
                with self.assertRaises(netguard.URLRejectedError):
                    client.get(base + "/cred")
                with self.assertRaises(netguard.NetGuardError):
                    client.get(base + "/loop")

            # A redirect hostname resolving to a private address is refused.
            def redirect_private_resolver(host, port):
                if host == "evil.test":
                    return [_addr(socket.AF_INET, "10.9.8.7", port)]
                return [_addr(socket.AF_INET, "127.0.0.1", port)]

            with self._client(redirect_private_resolver) as client:
                with self.assertRaises(netguard.URLRejectedError):
                    client.get(base + "/to-evil")

    def test_streaming_and_content_length_caps(self):
        with _LocalServer() as server, _allow_loopback_only():
            base = f"http://pinned.test:{server.port}"
            with self._client(self._resolver(), max_bytes=1000) as client:
                with self.assertRaises(netguard.ResponseTooLarge):
                    client.get(base + "/big-cl")
                with self.assertRaises(netguard.ResponseTooLarge):
                    client.get(base + "/big-stream")
                # Streaming callers that stop at the cap (web fetch) get exactly cap bytes.
                collected = bytearray()
                with client.stream("GET", base + "/big-stream") as response:
                    for chunk in response.iter_bytes():
                        collected.extend(chunk)
                        if len(collected) >= 1000:
                            break
                self.assertEqual(len(collected), 1000)
                # A caller that keeps consuming sees a loud failure.
                with client.stream("GET", base + "/big-stream") as response:
                    with self.assertRaises(netguard.ResponseTooLarge):
                        for _chunk in response.iter_bytes():
                            pass

    def test_provider_clients_default_to_hardened_client(self):
        with domain_recon._client(timeout=1) as client:
            self.assertIsInstance(client, netguard.HardenedClient)
        with ip_intel._client(timeout=1) as client:
            self.assertIsInstance(client, netguard.HardenedClient)
        with web_osint._client(timeout=1) as client:
            self.assertIsInstance(client, netguard.HardenedClient)
        with identity_recon._github_client() as client:
            self.assertIsInstance(client, netguard.HardenedClient)

    def test_tls_uses_original_hostname_as_sni_and_host_header(self):
        captured = {}

        class FakeStream:
            def __init__(self):
                self._response = (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                    b"Connection: close\r\n\r\nok")
                self._pos = 0

            def write(self, buffer, timeout=None):
                if buffer:
                    captured.setdefault("writes", []).append(bytes(buffer))
                return len(buffer)

            def read(self, max_bytes, timeout=None):
                if self._pos >= len(self._response):
                    return b""
                chunk = self._response[self._pos:self._pos + max_bytes]
                self._pos += len(chunk)
                return chunk

            def start_tls(self, ssl_context, server_hostname=None, timeout=None):
                captured["sni"] = server_hostname
                return self

            def get_extra_info(self, info):
                return None

            def close(self):
                return None

        def connector(family, socktype, proto, sockaddr, *_args):
            captured["connected"] = sockaddr
            return FakeStream()

        backend = netguard.PinnedBackend(
            resolver=lambda h, p: [_addr(socket.AF_INET, "93.184.216.34", p)],
            connector=connector)
        transport = netguard.PinnedTransport(backend=backend)
        with netguard.HardenedClient(transport=transport, follow_redirects=True) as client:
            response = client.get("https://pinned.test/check")
        self.assertEqual(response.text, "ok")
        self.assertEqual(captured["sni"], "pinned.test")
        self.assertEqual(captured["connected"], ("93.184.216.34", 443))
        request_bytes = b"".join(captured.get("writes", []))
        self.assertIn(b"host: pinned.test", request_bytes.lower())


# --------------------------------------------------------------------------- #
# Stage 3: unified MCP dispatch and sanitized audit logging
# --------------------------------------------------------------------------- #
DISPATCH_SECRET = "dispatch-dummy-secret-7841"


def _dispatch_probe(note: str = "") -> str:
    return f"probe output token={note} literal {DISPATCH_SECRET}"


def _dispatch_broken(note: str = "") -> str:
    raise RuntimeError(f"probe failed key={note} {DISPATCH_SECRET}")


def _dispatch_prompt(note: str = "") -> str:
    return f"prompt output {note} literal {DISPATCH_SECRET}"


class DispatchAuditTests(unittest.TestCase):
    def setUp(self):
        import asyncio  # noqa: F401 - imported for clarity/use below
        import correlation
        import server

        self.server = server
        self.correlation = correlation
        self.tmp = tempfile.mkdtemp(prefix="starling-p1b-dispatch-")
        self._old_db = correlation.DB_PATH
        correlation.DB_PATH = os.path.join(self.tmp, "entities.db")
        self.addCleanup(self._restore_db)
        self._saved_env = {
            key: os.environ.get(key) for key in (
                "STARLING_SHODAN_KEY", "STARLING_VT_KEY",
                "STARLING_HIBP_KEY", "STARLING_GITHUB_KEY",
                "STARLING_SECURITYTRAILS_KEY")
        }
        self.addCleanup(self._restore_env)
        for key in self._saved_env:
            os.environ.pop(key, None)
        os.environ["STARLING_SHODAN_KEY"] = DISPATCH_SECRET
        self.server.TOOLS.append(("dispatch_probe", _dispatch_probe, "test probe"))
        self.server.TOOLS.append(("dispatch_broken", _dispatch_broken, "test error probe"))
        self.server.PROMPTS.append(("dispatch_prompt", _dispatch_prompt, "test prompt"))
        self.addCleanup(self._remove_temp_catalog_entries)

    def _restore_db(self):
        self.correlation.DB_PATH = self._old_db

    def _restore_env(self):
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _remove_temp_catalog_entries(self):
        self.server.TOOLS[:] = [
            entry for entry in self.server.TOOLS
            if entry[0] not in ("dispatch_probe", "dispatch_broken")]
        self.server.PROMPTS[:] = [
            entry for entry in self.server.PROMPTS
            if entry[0] != "dispatch_prompt"]

    def _raw_call(self, name, arguments):
        request = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        out = __import__("io").StringIO()
        self.server.serve_jsonrpc(
            stdin=__import__("io").StringIO(json.dumps(request) + "\n"),
            stdout=out)
        return json.loads(out.getvalue().splitlines()[0])["result"]

    def _raw_prompt(self, name, arguments):
        request = {
            "jsonrpc": "2.0", "id": 1, "method": "prompts/get",
            "params": {"name": name, "arguments": arguments},
        }
        out = __import__("io").StringIO()
        self.server.serve_jsonrpc(
            stdin=__import__("io").StringIO(json.dumps(request) + "\n"),
            stdout=out)
        return json.loads(out.getvalue().splitlines()[0])

    def _sdk(self, register_prompts=False):
        mcp = self.server._make_mcp_server()
        self.server._register_sdk_tools(mcp)
        if register_prompts:
            self.server._register_sdk_prompts(mcp)
        return mcp

    def _sdk_tool(self, name, arguments):
        import asyncio
        result = asyncio.run(self._sdk().call_tool(name, arguments))
        text = "".join(
            getattr(block, "text", "") or "" for block in (result.content or []))
        return {"result": result, "text": text, "isError": bool(result.isError)}

    def _audit_rows(self, action=None):
        conn = self.correlation._connect()
        try:
            rows = conn.execute(
                "SELECT action, tool_name, target_type, target_id, outcome, "
                "detail_json FROM audit_log ORDER BY rowid").fetchall()
        finally:
            conn.close()
        if action is not None:
            rows = [row for row in rows if row[0] == action]
        return rows

    def test_sdk_and_raw_jsonrpc_dispatch_validation_and_redaction_match(self):
        mcp = self._sdk()
        import asyncio
        sdk_tools = asyncio.run(mcp.list_tools())
        catalog = {tool["name"]: tool["inputSchema"]
                   for tool in self.server.tool_catalog()}
        self.assertEqual(
            {tool.name: tool.inputSchema for tool in sdk_tools}, catalog)

        cases = [
            ("dispatch_probe", {"note": DISPATCH_SECRET}, False),
            ("dispatch_broken", {"note": DISPATCH_SECRET}, True),
            ("dns_lookup", {}, True),
            ("dns_lookup", {"domain": 123}, True),
            ("dns_lookup", {"domain": "example.com", "api_key": DISPATCH_SECRET}, True),
            (f"unknown_{DISPATCH_SECRET}", {"note": DISPATCH_SECRET}, True),
        ]
        for name, arguments, expect_error in cases:
            with self.subTest(tool=name, arguments=arguments):
                raw = self._raw_call(name, arguments)
                sdk = self._sdk_tool(name, arguments)
                raw_text = raw["content"][0]["text"]
                self.assertEqual(bool(raw["isError"]), expect_error)
                self.assertEqual(sdk["isError"], expect_error)
                self.assertEqual(sdk["text"], raw_text)
                self.assertNotIn(DISPATCH_SECRET, raw_text)
                self.assertNotIn(DISPATCH_SECRET, json.dumps(raw, default=str))
                if name == "dispatch_probe":
                    self.assertIn("[REDACTED]", raw_text)
                elif name == "dns_lookup" and arguments.get("domain") == 123:
                    self.assertIn("must be a string", raw_text)
                elif name == "dns_lookup" and arguments.get("api_key"):
                    self.assertIn("bad arguments", raw_text)
                    self.assertIn("unexpected argument", raw_text)
                elif name == "dispatch_broken":
                    self.assertIn("failed", raw_text)
                elif name.startswith("unknown_"):
                    self.assertIn("unknown tool", raw_text)

        rows = self._audit_rows("tool.call")
        self.assertEqual(len(rows), len(cases) * 2)
        blob = "\n".join(" ".join(str(cell) for cell in row) for row in rows)
        self.assertNotIn(DISPATCH_SECRET, blob)
        for action, tool_name, target_type, target_id, outcome, detail_json in rows:
            self.assertEqual(action, "tool.call")
            self.assertEqual(target_type, "tool")
            detail = json.loads(detail_json)
            self.assertIn(detail["transport"], ("sdk", "jsonrpc"))
            self.assertIn(outcome, ("success", "error"))
            self.assertNotIn("note", detail)  # values are never logged
            if tool_name == "<unknown>":
                self.assertEqual(target_id, "<unknown>")
            else:
                self.assertIn(tool_name, (
                    "dispatch_probe", "dispatch_broken", "dns_lookup"))
        self.assertEqual(
            {json.loads(row[5])["transport"] for row in rows},
            {"sdk", "jsonrpc"})
        self.assertEqual({row[4] for row in rows}, {"success", "error"})

    def test_prompt_dispatch_redacts_and_matches_across_transports(self):
        import asyncio
        mcp = self._sdk(register_prompts=True)
        raw_ok = self._raw_prompt("dispatch_prompt", {"note": DISPATCH_SECRET})
        sdk_ok = asyncio.run(mcp.get_prompt(
            "dispatch_prompt", {"note": DISPATCH_SECRET}))
        raw_text = raw_ok["result"]["messages"][0]["content"]["text"]
        sdk_text = sdk_ok.messages[0].content.text
        self.assertEqual(raw_text, sdk_text)
        self.assertIn("[REDACTED]", raw_text)
        self.assertNotIn(DISPATCH_SECRET, raw_text)

        raw_bad = self._raw_prompt("dispatch_prompt", {"note": 123})
        sdk_bad = asyncio.run(mcp.get_prompt("dispatch_prompt", {"note": 123}))
        bad_raw_text = raw_bad["result"]["messages"][0]["content"]["text"]
        bad_sdk_text = sdk_bad.messages[0].content.text
        self.assertEqual(bad_raw_text, bad_sdk_text)
        self.assertIn("bad arguments", bad_raw_text)
        self.assertNotIn(DISPATCH_SECRET, bad_raw_text)

        unknown = self._raw_prompt(f"unknown_{DISPATCH_SECRET}", {})
        self.assertEqual(unknown["error"]["code"], -32602)
        self.assertNotIn(DISPATCH_SECRET, json.dumps(unknown))

        rows = self._audit_rows("prompt.get")
        self.assertTrue(rows)
        unknown_rows = [row for row in rows if row[1] == "<unknown>"]
        self.assertEqual(len(unknown_rows), 1)
        self.assertEqual(json.loads(unknown_rows[0][5])["reason"],
                         "unknown_prompt")
        blob = "\n".join(" ".join(str(cell) for cell in row) for row in rows)
        self.assertNotIn(DISPATCH_SECRET, blob)
        self.assertEqual(
            {json.loads(row[5])["transport"] for row in rows},
            {"sdk", "jsonrpc"})

    def test_securitytrails_not_reported_but_legacy_secret_still_redacted(self):
        legacy = "legacy-securitytrails-secret-773"
        os.environ["STARLING_SECURITYTRAILS_KEY"] = legacy
        status = self.server.starling_status()
        self.assertNotIn("securitytrails", status.lower())
        self.assertNotIn(legacy, status)
        self.assertEqual(utils.secrets.get("securitytrails"), legacy)
        self.assertNotIn("securitytrails", utils.secrets.status())
        redacted = utils.finalize(f"legacy value {legacy} remains scrubbed")
        self.assertNotIn(legacy, redacted)
        self.assertIn("[REDACTED]", redacted)
        self.assertNotIn(legacy, utils.fmt_json({"legacy": legacy}))

    def test_audit_failure_never_breaks_dispatch_and_audit_redacts_values(self):
        original = self.correlation.audit_event

        def broken_audit(*args, **kwargs):
            raise RuntimeError(f"audit unavailable {DISPATCH_SECRET}")

        self.correlation.audit_event = broken_audit
        try:
            out = self.server.run_tool("starling_status", {})
        finally:
            self.correlation.audit_event = original
        self.assertIn("starling", out)
        self.assertFalse(out.startswith("[error]"))
        self.assertNotIn(DISPATCH_SECRET, out)
        # Failed audit writes are swallowed and must not create a tool row.
        self.assertEqual(self._audit_rows("tool.call"), [])

        ok = self.correlation.audit_event(
            "audit.test", tool_name="x", target_type="test",
            target_id="x", outcome="success",
            detail={"note": DISPATCH_SECRET,
                    "header": "Authorization: Bearer abc123token"})
        self.assertTrue(ok)
        rows = self._audit_rows("audit.test")
        self.assertEqual(len(rows), 1)
        blob = " ".join(str(cell) for cell in rows[0])
        self.assertNotIn(DISPATCH_SECRET, blob)
        self.assertNotIn("abc123token", blob)
        self.assertIn("[REDACTED]", blob)


# --------------------------------------------------------------------------- #
# Stage 4: bounded structured JSON export
# --------------------------------------------------------------------------- #
class JsonExportTests(unittest.TestCase):
    def setUp(self):
        import correlation
        self.correlation = correlation
        self.tmp = tempfile.mkdtemp(prefix="starling-p1b-json-")
        self._old_db = correlation.DB_PATH
        self._old_max = utils.MAX_CHARS
        correlation.DB_PATH = os.path.join(self.tmp, "entities.db")
        self.addCleanup(self._restore)

    def _restore(self):
        self.correlation.DB_PATH = self._old_db
        utils.MAX_CHARS = self._old_max

    def test_json_export_preserves_unicode_escapes_and_quotes(self):
        value = 'münchen.例子.テスト-"quoted"\\slash'
        added = self.correlation.add_entity(
            "domain", value, source="crt.sh", confidence="high",
            case="json-case")
        self.assertIn("added entity", added)
        self.correlation.add_entity(
            "ip", "8.8.8.8", source="dns_lookup", confidence="medium",
            case="json-case")
        self.correlation.link_entities(
            f"domain:{value}", "ip:8.8.8.8", "resolves-to", case="json-case")

        raw = self.correlation.export_graph(format="json", case="json-case")
        self.assertNotIn("... [truncated]", raw)
        self.assertIn("例子", raw)  # ensure_ascii=False keeps readable Unicode
        payload = json.loads(raw)
        self.assertNotIn("truncated", payload)
        self.assertEqual(payload["case"], "json-case")
        self.assertEqual(len(payload["nodes"]), 2)
        self.assertEqual(len(payload["edges"]), 1)
        self.assertIn(value, [node["value"] for node in payload["nodes"]])
        self.assertEqual(payload["edges"][0]["relation"], "resolves-to")

    def test_oversized_json_is_valid_bounded_envelope_at_any_limit(self):
        case = "big-json-case"
        nodes_total = 24
        for i in range(nodes_total):
            added = self.correlation.add_entity(
                "domain", f"node-{i:02d}-例子.example", source="probe",
                confidence="high", case=case)
            self.assertIn("added entity", added)
        edges_total = 0
        for i in range(nodes_total - 1):
            linked = self.correlation.link_entities(
                f"domain:node-{i:02d}-例子.example",
                f"domain:node-{i + 1:02d}-例子.example",
                f"rel-{i:02d}", case=case)
            self.assertIn("linked", linked)
            edges_total += 1

        utils.MAX_CHARS = 1_000_000
        full_raw = self.correlation.export_graph(format="json", case=case)
        full_payload = json.loads(full_raw)
        self.assertEqual(len(full_payload["nodes"]), nodes_total)
        self.assertEqual(len(full_payload["edges"]), edges_total)
        self.assertGreater(len(full_raw), 1000)

        for limit in (2, 3, 10, 60, 200, 600, 1100, len(full_raw) - 1):
            utils.MAX_CHARS = limit
            raw = self.correlation.export_graph(format="json", case=case)
            with self.subTest(limit=limit):
                self.assertLessEqual(len(raw), limit)
                self.assertNotIn("... [truncated]", raw)
                payload = json.loads(raw)  # must never be mid-document JSON
                if raw == "{}":
                    continue
                if "node_count" not in payload:
                    self.assertTrue(payload.get("truncated"))
                    continue
                self.assertEqual(payload["case"], case)
                if limit < len(full_raw):
                    self.assertTrue(payload.get("truncated"))
                    self.assertEqual(payload["node_count"], nodes_total)
                    self.assertEqual(payload["edge_count"], edges_total)
                    selected_ids = {n["id"] for n in payload["nodes"]}
                    self.assertEqual(
                        len(payload["nodes"]) + payload["omitted_nodes"],
                        nodes_total)
                    self.assertEqual(
                        len(payload["edges"]) + payload["omitted_edges"],
                        edges_total)
                    for edge in payload["edges"]:
                        self.assertIn(edge["source_id"], selected_ids)
                        self.assertIn(edge["target_id"], selected_ids)
                    # Selected nodes are an ordered prefix of the graph.
                    all_ids = [node["id"] for node in full_payload["nodes"]]
                    self.assertEqual(selected_ids, set(all_ids[:len(selected_ids)]))

    def test_json_truncation_can_keep_all_nodes_and_some_edges(self):
        case = "edge-heavy"
        self.correlation.add_entity("domain", "alpha.example", case=case)
        self.correlation.add_entity("domain", "omega.example", case=case)
        edges_total = 30
        for i in range(edges_total):
            relation = f"rel-{i:02d}-" + ("r" * 40)
            linked = self.correlation.link_entities(
                "domain:alpha.example", "domain:omega.example",
                relation, case=case)
            self.assertIn("linked", linked)
        utils.MAX_CHARS = 1_000_000
        full_raw = self.correlation.export_graph(format="json", case=case)
        utils.MAX_CHARS = max(500, len(full_raw) // 2)
        raw = self.correlation.export_graph(format="json", case=case)
        self.assertLessEqual(len(raw), utils.MAX_CHARS)
        payload = json.loads(raw)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["node_count"], 2)
        self.assertEqual(payload["omitted_nodes"], 0)
        self.assertEqual(len(payload["nodes"]), 2)
        self.assertEqual(payload["edge_count"], edges_total)
        self.assertGreater(payload["omitted_edges"], 0)
        self.assertGreater(len(payload["edges"]), 0)
        self.assertEqual(
            len(payload["edges"]) + payload["omitted_edges"], edges_total)


    def test_utils_fmt_json_is_always_valid_and_bounded(self):
        value = {
            "name": "例子 \"quoted\"",
            "items": [f"item-{i}" for i in range(40)],
        }
        pretty = utils.fmt_json(value, limit=10000)
        self.assertEqual(json.loads(pretty), value)
        for limit in (2, 5, 40, 120, 400):
            raw = utils.fmt_json(value, limit=limit)
            self.assertLessEqual(len(raw), limit)
            parsed = json.loads(raw)  # never mid-document JSON
            if limit >= 120:
                self.assertTrue(parsed.get("truncated"))
                self.assertIsInstance(parsed.get("preview"), str)
        # Secret values are scrubbed even in the preview envelope.
        old = os.environ.get("STARLING_SHODAN_KEY")
        self.addCleanup(
            lambda: os.environ.pop("STARLING_SHODAN_KEY", None)
            if old is None else os.environ.__setitem__(
                "STARLING_SHODAN_KEY", old))
        os.environ["STARLING_SHODAN_KEY"] = "fmt-json-secret-991"
        raw = utils.fmt_json({"v": "fmt-json-secret-991" + "x" * 300}, limit=100)
        self.assertNotIn("fmt-json-secret-991", raw)
        self.assertIn("[REDACTED]", raw)
        self.assertEqual(len(raw), 100)
        json.loads(raw)  # still valid even when the secret was truncated
        sensitive = json.loads(utils.fmt_json(
            {"connection": {"api_key": "arbitrary-hidden-value"}}, limit=10000))
        self.assertEqual(sensitive["connection"]["api_key"], "[REDACTED]")


class WorkflowHardeningTests(unittest.TestCase):
    """Guard Stage 6 CI supply-chain and gating invariants offline."""

    def _workflow(self, name):
        path = os.path.join(PROJECT, ".github", "workflows", name)
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_all_workflow_actions_are_pinned_to_full_commit_shas(self):
        import re
        use_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^#\s]+)(.*)$")
        for name in ("ci.yml", "security-scan.yml"):
            text = self._workflow(name)
            uses = [m for m in (use_re.match(line) for line in text.splitlines()) if m]
            self.assertGreaterEqual(len(uses), 1, name)
            for match in uses:
                ref = match.group(1)
                action, sep, version = ref.partition("@")
                self.assertTrue(sep and action and version, f"{name}: unpinned {ref}")
                self.assertRegex(
                    version, r"^[0-9a-f]{40}$",
                    f"{name}: {action} is not pinned to a full commit SHA")
                self.assertIn("#", match.group(2),
                              f"{name}: pinned action lacks version comment")

    def test_security_checks_cannot_silently_pass_and_ci_runs_gates(self):
        scan = self._workflow("security-scan.yml")
        self.assertNotIn("continue-on-error", scan)
        self.assertIn("scripts/security_check.py --strict", scan)
        ci = self._workflow("ci.yml")
        self.assertIn("pip-audit --strict -r requirements.txt", ci)
        self.assertIn("scripts/verify_clients.py --require-sdk", ci)
        self.assertIn("scripts/verify_clients.py --raw", ci)
        self.assertIn("unittest discover -s tests", ci)
        self.assertIn("ruff check .", ci)
        self.assertIn("mypy", ci)

    def test_strict_security_check_uses_exact_approved_baseline(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "starling_security_check_test",
            os.path.join(PROJECT, "scripts", "security_check.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        baseline_path = os.path.join(
            PROJECT, "scripts", "security_check_baseline.json")
        entries = module.load_baseline(baseline_path)
        self.assertEqual(len(entries), 2)
        self.assertEqual(
            {(e["category"], e["path"], e["line"]) for e in entries},
            {("subprocess-review", "modules/identity_recon.py", 241),
             ("subprocess-review", "scripts/verify_clients.py", 189)})
        for entry in entries:
            self.assertTrue(entry["justification"])

        out_dir = tempfile.mkdtemp(prefix="starling-seccheck-")
        code = module.main(["--root", PROJECT, "--out-dir", out_dir, "--strict"])
        self.assertEqual(code, 0)
        with open(os.path.join(out_dir, "security-report.json"),
                  encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["failures"], 0)
        self.assertEqual(report["warnings"], 0)
        self.assertEqual(report["baselined_warnings"], 2)
        self.assertEqual(report["baseline"]["matched"], 2)
        self.assertEqual(report["baseline"]["unused"], 0)

        # Only an exact approved WARN matches; a shifted line or FAIL never does.
        shifted = module.Finding(
            "WARN", entries[0]["category"], entries[0]["path"],
            entries[0]["line"] + 50, entries[0]["message"])
        active, baselined, unused = module.apply_baseline([shifted], entries)
        self.assertEqual(active, [shifted])
        self.assertEqual(baselined, [])
        self.assertEqual(len(unused), 2)
        failing = module.Finding(
            "FAIL", entries[0]["category"], entries[0]["path"],
            entries[0]["line"], entries[0]["message"])
        active, baselined, _unused = module.apply_baseline([failing], entries)
        self.assertEqual(active, [failing])
        self.assertEqual(baselined, [])

        # A new/unapproved WARN or stale baseline entry must fail --strict.
        partial = os.path.join(out_dir, "partial-baseline.json")
        with open(partial, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "approved_findings": [{
                "category": entries[0]["category"], "path": entries[0]["path"],
                "line": entries[0]["line"], "message": entries[0]["message"],
                "justification": entries[0]["justification"],
            }]}, fh)
        partial_out = os.path.join(out_dir, "partial")
        self.assertEqual(module.main([
            "--root", PROJECT, "--out-dir", partial_out,
            "--baseline", partial, "--strict"]), 1)
        with open(os.path.join(partial_out, "security-report.json"),
                  encoding="utf-8") as fh:
            partial_report = json.load(fh)
        self.assertEqual(partial_report["warnings"], 1)
        self.assertEqual(partial_report["baselined_warnings"], 1)

        stale = os.path.join(out_dir, "stale-baseline.json")
        stale_entries = list(entries) + [{
            "category": "subprocess-review", "path": "scripts/stale.py",
            "line": 1,
            "message": "subprocess invocation — stale approved entry",
            "justification": "regression fixture",
        }]
        with open(stale, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "approved_findings": stale_entries}, fh)
        stale_out = os.path.join(out_dir, "stale")
        self.assertEqual(module.main([
            "--root", PROJECT, "--out-dir", stale_out,
            "--baseline", stale, "--strict"]), 1)
        with open(os.path.join(stale_out, "security-report.json"),
                  encoding="utf-8") as fh:
            stale_report = json.load(fh)
        self.assertEqual(stale_report["warnings"], 1)
        self.assertEqual(stale_report["baseline"]["unused"], 1)

    def test_static_security_fallback_checks_only_tool_catalog(self):
        import importlib.util
        from pathlib import Path
        spec = importlib.util.spec_from_file_location(
            "starling_security_check_static_test",
            os.path.join(PROJECT, "scripts", "security_check.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        entries = module._static_tool_catalog(Path(PROJECT))
        by_name = {name: params for name, _rel, _line, params in entries}
        self.assertIn("starling_status", by_name)
        self.assertIn("dns_lookup", by_name)
        self.assertNotIn("build_tools", by_name)
        self.assertNotIn("_secret_configured", by_name)
        self.assertEqual(
            [name for name, _rel, _line, params in entries
             if module._secret_like_params(params)], [])

        with tempfile.TemporaryDirectory(prefix="starling-sec-static-") as tmp:
            os.makedirs(os.path.join(tmp, "modules"))
            with open(os.path.join(tmp, "server.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import missing_dependency\n"
                    "from modules import tools\n"
                    "def build_tools(secrets_obj=None):\n"
                    "    return [('safe_tool', tools.safe_tool, 'ok'),\n"
                    "            ('bad_tool', tools.bad_tool, 'bad')]\n")
            tools_path = os.path.join(tmp, "modules", "tools.py")
            with open(tools_path, "w", encoding="utf-8") as fh:
                fh.write(
                    "def safe_tool(domain):\n"
                    "    return domain\n"
                    "def bad_tool(api_key):\n"
                    "    return api_key\n")
            fixture = {name: params for name, _rel, _line, params
                       in module._static_tool_catalog(Path(tmp))}
            saved_server = sys.modules.pop("server", None)
            try:
                fallback_findings = []
                module._scan_tool_schemas(Path(tmp), fallback_findings)
            finally:
                if saved_server is not None:
                    sys.modules["server"] = saved_server
        self.assertEqual(fixture["safe_tool"], ["domain"])
        self.assertEqual(
            module._secret_like_params(fixture["bad_tool"]), ["api_key"])
        self.assertEqual(len(fallback_findings), 1)
        finding = fallback_findings[0]
        self.assertEqual(finding.severity, "FAIL")
        self.assertEqual(finding.category, "mcp-schema")
        self.assertEqual(finding.path, "modules/tools.py")
        self.assertIn("tool bad_tool accepts secret-like parameter(s): "
                      "['api_key']", finding.message)
        self.assertNotIn("safe_tool", finding.message)
