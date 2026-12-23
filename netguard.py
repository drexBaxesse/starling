# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Hardened outbound HTTP for Starling's public-source providers.

The helpers here exist to make the network boundary explicit:

* every URL is validated (http/https only, no embedded credentials, no
  localhost/metadata/private literals or legacy numeric forms);
* every resolved address is validated before any socket is opened, and the
  connection is pinned to the validated address (TLS SNI and certificate
  verification still use the original hostname, and the Host header is
  unchanged);
* redirects are followed manually, bounded, re-validated at every hop and
  sensitive request headers are dropped after a cross-origin redirect;
* response bodies are capped while streaming (never buffered unbounded);
* environment proxies / .netrc are ignored so a proxy cannot bypass the
  validated connection path.

``new_client(httpx_module, ...)`` exists for one narrow compatibility reason:
the offline unit suite injects fake ``httpx`` modules into provider modules
(``module.httpx = FakeHttpx(...)``). Only an object that is *not* the real
``httpx`` module takes that test-only path; real provider calls always receive
a :class:`HardenedClient`.
"""

import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
from httpcore._backends.sync import SyncStream
from httpx._transports.default import ResponseStream, map_httpcore_exceptions

DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_BLOCKED_HOSTS = {
    "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
    "metadata", "metadata.google.internal", "instance-data",
}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_SENSITIVE_HEADER_MARKERS = (
    "authorization", "proxy-authorization", "cookie", "token", "secret",
    "api-key", "apikey", "auth",
)


class NetGuardError(ValueError):
    """Base class for refusals and policy failures."""


class URLRejectedError(NetGuardError):
    """A URL or resolved address failed outbound validation."""


class ResponseTooLarge(NetGuardError):
    """An upstream response exceeded its configured byte cap."""


class BlockedAddressError(httpcore.ConnectError, URLRejectedError):
    """A resolved or literal address is not public unicast."""


class DNSResolutionError(httpcore.ConnectError, URLRejectedError):
    """A hostname could not be resolved to a validated connection target."""


_BACKEND_BASE = httpcore.NetworkBackend
_TRANSPORT_BASE = httpx.BaseTransport


def _clean_host(host):
    text = str(host or "").strip().lower().rstrip(".")
    return "".join(ch for ch in text if ch.isalnum() or ch in ".:-_[]")[:120]


def nonpublic_reason(addr):
    """Return a refusal reason when *addr* is not public unicast."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return f"refusing IPv4-mapped IPv6 address {addr}"
        if addr in ipaddress.ip_network("64:ff9b::/96"):
            return f"refusing NAT64 address {addr}"
    if addr.is_unspecified:
        return f"refusing to fetch unspecified address {addr}"
    if addr.is_loopback:
        return f"refusing to fetch loopback address {addr}"
    if addr.is_link_local:
        return f"refusing to fetch link-local address {addr}"
    if addr.is_multicast:
        return f"refusing to fetch multicast address {addr}"
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return f"refusing to fetch carrier-grade NAT address {addr}"
    if (addr.is_private or addr.is_reserved or not addr.is_global):
        return f"refusing to fetch non-public address {addr}"
    return ""


def _literal_addresses(host):
    candidates = []
    try:
        candidates.append(ipaddress.ip_address(host))
    except ValueError:
        try:  # legacy forms: 2130706433, 0x7f000001, 0177.0.0.1, 127.1
            candidates.append(ipaddress.ip_address(socket.inet_aton(host)))
        except OSError:
            pass
    return candidates


def validate_url(value):
    """Validate an absolute http(s) URL, rejecting credentials and private hosts."""
    text = str(value or "").strip()
    if not text:
        raise URLRejectedError("url must not be empty")
    try:
        parsed = urlsplit(text)
    except ValueError as exc:
        raise URLRejectedError(f"invalid URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise URLRejectedError(f"unsupported scheme {scheme!r}; use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise URLRejectedError("refusing URL with embedded credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise URLRejectedError("invalid URL (no host)")
    try:
        parsed.port  # noqa: B018 - validates the port field
    except ValueError as exc:
        raise URLRejectedError(f"invalid port in URL: {exc}") from exc
    if (host in _BLOCKED_HOSTS
            or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES)):
        raise URLRejectedError(f"refusing to fetch internal host {_clean_host(host)!r}")
    for addr in _literal_addresses(host):
        reason = nonpublic_reason(addr)
        if reason:
            raise URLRejectedError(reason)
    return text


def validate_resolved_host(host):
    """Resolve *host* and reject any non-public address (preflight check).

    Callers that only need syntax/host validation can use :func:`validate_url`;
    the pinned transport performs the authoritative resolution check at connect.
    """
    infos = socket.getaddrinfo(host, None)
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        reason = nonpublic_reason(addr)
        if reason:
            raise URLRejectedError(reason)


def _origin(url):
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, (parsed.hostname or "").lower().rstrip("."), port


def is_sensitive_header(name):
    lowered = str(name or "").strip().lower()
    return any(marker in lowered for marker in _SENSITIVE_HEADER_MARKERS)


def strip_sensitive_headers(headers):
    return {k: v for k, v in dict(headers or {}).items() if not is_sensitive_header(k)}


class PinnedBackend(_BACKEND_BASE):
    """httpcore network backend that resolves once, validates all answers,
    and connects the socket directly to one validated address.

    HTTPS/TLS is applied by httpcore after :meth:`connect_tcp` using the
    original request host as ``server_hostname``; this class never changes
    that, so SNI and certificate hostname checks remain bound to the URL host.
    """

    def __init__(self, resolver=None, connector=None):
        self._resolver = resolver or self._resolve
        self._connector = connector or self._connect

    @staticmethod
    def _resolve(host, port):
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return [
            (family, socktype, proto, sockaddr)
            for family, socktype, proto, _canon, sockaddr in infos
        ]

    def connect_tcp(self, host, port, timeout=None, local_address=None,
                    socket_options=None):
        host_text = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
        try:
            infos = list(self._resolver(host_text, port) or [])
        except OSError as exc:
            raise DNSResolutionError(
                f"DNS resolution failed for {_clean_host(host_text)}") from exc
        if not infos:
            raise DNSResolutionError(
                f"DNS resolution returned no addresses for {_clean_host(host_text)}")

        validated = []
        seen = set()
        for info in infos:
            if len(info) == 5:
                family, socktype, proto, _canon, sockaddr = info
            else:
                family, socktype, proto, sockaddr = info
            if not isinstance(sockaddr, tuple) or not sockaddr:
                raise BlockedAddressError(
                    f"refusing malformed resolved address for {_clean_host(host_text)}")
            raw_ip = str(sockaddr[0]).split("%", 1)[0]
            try:
                addr = ipaddress.ip_address(raw_ip)
            except ValueError as exc:
                raise BlockedAddressError(
                    f"refusing unparseable resolved address for {_clean_host(host_text)}"
                ) from exc
            reason = nonpublic_reason(addr)
            if reason:
                raise BlockedAddressError(
                    f"refusing connection to {_clean_host(host_text)}: {reason}")
            key = (family, sockaddr)
            if key not in seen:
                seen.add(key)
                validated.append((family, socktype, proto, sockaddr))
        if not validated:
            raise httpcore.ConnectTimeout(
                f"no usable resolved address for {_clean_host(host_text)}")

        last_error = None
        for family, socktype, proto, sockaddr in validated:
            try:
                stream = self._connector(
                    family, socktype, proto, sockaddr, timeout,
                    local_address, socket_options,
                )
                return stream
            except socket.timeout as exc:
                last_error = exc
                continue
            except httpcore.ConnectTimeout as exc:
                last_error = exc
                continue
            except OSError as exc:
                last_error = exc
                continue
        if isinstance(last_error, socket.timeout):
            detail = "timed out"
        else:
            detail = type(last_error).__name__ if last_error else "connection failed"
        raise httpcore.ConnectError(
            f"could not connect to {_clean_host(host_text)} on port {port} ({detail})")

    @staticmethod
    def _connect(family, socktype, proto, sockaddr, timeout,
                 local_address=None, socket_options=None):
        sock = socket.socket(family, socktype, proto)
        try:
            if local_address:
                sock.bind((local_address, 0))
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
        except BaseException:
            sock.close()
            raise
        return SyncStream(sock)

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix domain sockets are disabled")

    def sleep(self, seconds):
        time.sleep(seconds)


class PinnedTransport(_TRANSPORT_BASE):
    """httpx transport backed by an httpcore pool using :class:`PinnedBackend`."""

    def __init__(self, backend=None, ssl_context=None):
        context = ssl_context or httpx.create_ssl_context(verify=True, trust_env=False)
        self._pool = httpcore.ConnectionPool(
            ssl_context=context,
            network_backend=backend or PinnedBackend(),
            max_connections=20,
            max_keepalive_connections=10,
            http1=True,
            http2=False,
        )

    def handle_request(self, request):
        assert isinstance(request.stream, httpx.SyncByteStream)
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with map_httpcore_exceptions():
            response = self._pool.handle_request(core_request)
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=ResponseStream(response.stream),
            extensions=response.extensions,
            request=request,
        )

    def close(self):
        self._pool.close()


class _CappedStreamResponse:
    """Proxy around an open httpx response enforcing a streaming byte cap."""

    def __init__(self, response, max_bytes):
        self._response = response
        self._max_bytes = max_bytes
        self._seen = 0
        self._overflow = False

    def __getattr__(self, name):
        return getattr(self._response, name)

    def iter_bytes(self, chunk_size=None):
        for chunk in self._response.iter_bytes(chunk_size=chunk_size):
            if self._overflow or self._seen >= self._max_bytes:
                self.close()
                raise ResponseTooLarge(
                    f"response exceeded {self._max_bytes} bytes while streaming")
            remaining = self._max_bytes - self._seen
            if len(chunk) > remaining:
                self._seen = self._max_bytes
                self._overflow = True
                yield chunk[:remaining]
                # If the caller keeps consuming past the cap, fail loudly.
                self.close()
                raise ResponseTooLarge(
                    f"response exceeded {self._max_bytes} bytes while streaming")
            self._seen += len(chunk)
            yield chunk

    def close(self):
        self._response.close()


class _StreamContext:
    def __init__(self, client, method, url, headers):
        self._client = client
        self._method = method
        self._url = url
        self._headers = headers
        self._response = None

    def __enter__(self):
        self._response = self._client._open_stream(
            self._method, self._url, self._headers)
        return self._response

    def __exit__(self, *exc):
        if self._response is not None:
            self._response.close()
        return False


class HardenedClient:
    """Small synchronous HTTP client with validation, pinning and caps."""

    def __init__(self, *, timeout=20.0, headers=None, follow_redirects=False,
                 max_bytes=DEFAULT_MAX_BYTES, max_redirects=DEFAULT_MAX_REDIRECTS,
                 transport=None):
        self._base_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
        self._timeout = timeout
        self._follow_redirects = bool(follow_redirects)
        self._max_bytes = int(max_bytes)
        self._max_redirects = int(max_redirects)
        self._client = httpx.Client(
            transport=transport or PinnedTransport(),
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        self._client.close()

    def _hop_headers(self, extra, strip_credentials):
        merged = dict(self._base_headers)
        if extra:
            merged.update({str(k): str(v) for k, v in dict(extra).items()})
        if strip_credentials:
            merged = strip_sensitive_headers(merged)
        return merged

    def _send(self, method, url, headers):
        # Never let httpx's cookie jar persist or replay server cookies.
        self._client.cookies.clear()
        request = self._client.build_request(method, url, headers=headers)
        try:
            return self._client.send(request, stream=True, follow_redirects=False)
        except httpx.ConnectError as exc:
            if isinstance(exc, URLRejectedError):
                raise
            # httpx maps httpcore exceptions while preserving the original
            # validation exception in the cause chain; surface it uniformly.
            cause = exc.__cause__
            seen = set()
            while cause is not None and id(cause) not in seen:
                if isinstance(cause, URLRejectedError):
                    raise URLRejectedError(str(exc)) from exc
                seen.add(id(cause))
                cause = cause.__cause__
            raise

    @staticmethod
    def _redirect_target(response):
        if response.status_code not in _REDIRECT_STATUSES:
            return None
        location = response.headers.get("location")
        if not location:
            return None
        return urljoin(str(response.url), location)

    def _next_hop(self, current, next_url, strip_credentials):
        validate_url(next_url)
        if _origin(next_url) != _origin(current):
            # Once a redirect leaves an origin, never re-attach credentials.
            strip_credentials = True
        return next_url, strip_credentials

    def get(self, url, headers=None):
        return self.request("GET", url, headers=headers)

    def request(self, method, url, headers=None):
        current = validate_url(url)
        strip_credentials = False
        for hop in range(self._max_redirects + 1):
            hop_headers = self._hop_headers(headers, strip_credentials)
            response = self._send(method, current, hop_headers)
            try:
                target = self._redirect_target(response)
                if target is not None and self._follow_redirects:
                    if hop >= self._max_redirects:
                        raise NetGuardError(
                            f"too many redirects (>{self._max_redirects})")
                    current, strip_credentials = self._next_hop(
                        current, target, strip_credentials)
                    continue
                return self._buffer(response)
            finally:
                response.close()
        raise NetGuardError(f"too many redirects (>{self._max_redirects})")

    def _buffer(self, response):
        length = response.headers.get("content-length")
        declared = None
        if length is not None:
            try:
                declared = int(length)
            except (TypeError, ValueError):
                declared = None
        if declared is not None and declared > self._max_bytes:
            raise ResponseTooLarge(
                f"response from {_clean_host(response.url.host)} exceeds "
                f"{self._max_bytes} bytes")
        raw = bytearray()
        for chunk in response.iter_bytes():
            if len(raw) + len(chunk) > self._max_bytes:
                raise ResponseTooLarge(
                    f"response from {_clean_host(response.url.host)} exceeds "
                    f"{self._max_bytes} bytes")
            raw.extend(chunk)
        return httpx.Response(
            status_code=response.status_code,
            headers=response.headers,
            content=bytes(raw),
            extensions=response.extensions,
            request=response.request,
        )

    def _open_stream(self, method, url, headers):
        current = validate_url(url)
        strip_credentials = False
        for hop in range(self._max_redirects + 1):
            hop_headers = self._hop_headers(headers, strip_credentials)
            response = self._send(method, current, hop_headers)
            target = self._redirect_target(response)
            if target is not None and self._follow_redirects:
                response.close()
                if hop >= self._max_redirects:
                    raise NetGuardError(
                        f"too many redirects (>{self._max_redirects})")
                current, strip_credentials = self._next_hop(
                    current, target, strip_credentials)
                continue
            return _CappedStreamResponse(response, self._max_bytes)
        raise NetGuardError(f"too many redirects (>{self._max_redirects})")

    def stream(self, method, url, headers=None):
        return _StreamContext(self, method, url, headers)


def new_client(module, *, timeout=20.0, follow_redirects=False, headers=None,
               max_bytes=DEFAULT_MAX_BYTES):
    """Return a hardened client, or the injected fake in the offline tests.

    ``module`` is the caller's imported ``httpx`` module. Identity with the
    real module is required; test doubles are accepted only here so existing
    unit-test seams keep working without weakening production requests.
    """
    if module is None:
        raise RuntimeError("httpx is not installed; run: pip install httpx")
    if module is not httpx:
        return module.Client(
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers=dict(headers or {}),
        )
    return HardenedClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        headers=headers,
        max_bytes=max_bytes,
    )
