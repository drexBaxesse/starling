# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Web-facing OSINT: HTTP fingerprinting, page metadata, robots.txt, search.

URL helpers reject non-HTTP schemes and obvious private/loopback targets so the
server cannot be pointed at local infrastructure. Page bodies are sanitized and
truncated before being returned.
"""

import html
import ipaddress
import os
import re
import socket
from urllib.parse import quote, urljoin, urlparse

import cache
import netguard
import utils

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

UA = "Mozilla/5.0 (compatible; starling/0.1; +clearnet-osint-mcp)"
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal"}

INTERESTING_HEADERS = [
    "server", "x-powered-by", "via", "x-generator", "x-aspnet-version",
    "x-drupal-cache", "x-shopify-stage", "cf-ray", "x-vercel-id", "x-amz-cf-id",
    "content-security-policy", "strict-transport-security", "x-frame-options",
]


def _nonpublic_reason(addr):
    """Return a refusal reason when *addr* is not a public unicast address."""
    if (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
        return f"refusing to fetch non-public address {addr}"
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return f"refusing to fetch carrier-grade NAT address {addr}"
    return ""


def _check_host(host):
    """Reject literal, legacy-encoded and resolving private hosts (SSRF guard)."""
    candidates = []
    try:
        candidates.append(ipaddress.ip_address(host))
    except ValueError:
        try:  # legacy forms: 2130706433, 0x7f000001, 0177.0.0.1, 127.1
            candidates.append(ipaddress.ip_address(socket.inet_aton(host)))
        except OSError:
            pass
    if not candidates and os.environ.get("STARLING_SSRF_RESOLVE", "1") != "0":
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            infos = []
        for info in infos:
            raw = str(info[4][0]).split("%", 1)[0]
            try:
                candidates.append(ipaddress.ip_address(raw))
            except ValueError:
                continue
    for addr in candidates:
        reason = _nonpublic_reason(addr)
        if reason:
            raise ValueError(reason)


def _url(value):
    """Validate an absolute http(s) URL and reject private/link-local targets."""
    text = str(value or "").strip()
    if not text:
        raise ValueError("url must not be empty")
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme {parsed.scheme!r}; use http or https")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"invalid URL (no host): {value!r}")
    if parsed.username or parsed.password:
        raise ValueError("refusing URL with embedded credentials")
    if host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"refusing to fetch internal host {host!r}")
    _check_host(host)
    return text


def _client(timeout=20, max_bytes=400_000):
    return netguard.new_client(
        httpx,
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*"},
        max_bytes=max_bytes,
    )


class _Fetched:
    """Minimal response record: status, headers, final URL and capped body."""

    __slots__ = ("status_code", "headers", "url", "text")

    def __init__(self, status_code, headers, url, text):
        self.status_code = status_code
        self.headers = dict(headers)
        self.url = url
        self.text = text

    @property
    def is_redirect(self):
        return 300 <= self.status_code < 400 and "location" in self.headers


def _fetch(url, max_bytes=400_000, max_redirects=5):
    """GET *url*, following redirects manually so every hop is re-validated.

    The body is streamed and hard-capped at *max_bytes* so a hostile or huge
    page cannot exhaust memory. Returns ``(response, body, history)`` where
    history lists the redirect hops as ``"<status> <url>"`` strings.
    """
    if httpx is None:
        raise RuntimeError("httpx is not installed; run: pip install httpx")
    current = url
    history = []
    for _ in range(max_redirects + 1):
        with _client(max_bytes=max_bytes) as client:
            with client.stream("GET", current) as resp:
                raw = bytearray()
                for chunk in resp.iter_bytes():
                    raw.extend(chunk)
                    if len(raw) >= max_bytes:
                        break
                encoding = resp.encoding or "utf-8"
                body = bytes(raw[:max_bytes]).decode(encoding, "replace")
                fetched = _Fetched(resp.status_code, resp.headers, str(resp.url), body)
        location = fetched.headers.get("location")
        if fetched.is_redirect and location:
            history.append(f"{fetched.status_code} {fetched.url}")
            current = _url(urljoin(fetched.url, location))
            continue
        return fetched, body, history
    raise RuntimeError(f"too many redirects (>{max_redirects})")


def http_fingerprint(url: str) -> str:
    """Profile a web endpoint: status chain, server/CDN headers, security
    headers, and CMS/framework hints from headers and HTML. Cached 6 h.
    """
    try:
        target = _url(url)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"fingerprint:{target}"

    def produce():
        resp, body, history = _fetch(target)
        soup_present = "<" in body
        title = ""
        generator = ""
        if soup_present:
            match = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
            if match:
                title = utils.clean_text(match.group(1))[:200]
            match = re.search(r"(?is)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body)
            if match:
                generator = utils.clean_text(match.group(1))[:120]
        headers = {k.lower(): v for k, v in resp.headers.items()}
        tech = []
        haystack = (body[:60_000] + " " + " ".join(f"{k}:{v}" for k, v in headers.items())).lower()
        for marker, label in (
            ("wp-content", "WordPress"), ("wp-includes", "WordPress"),
            ("/sites/default/files", "Drupal"), ("drupal", "Drupal"),
            ("joomla", "Joomla"), ("shopify", "Shopify"), ("wix.com", "Wix"),
            ("squarespace", "Squarespace"), ("__next_data__", "Next.js"),
            ("_nuxt", "Nuxt"), ("react", "React"), ("jquery", "jQuery"),
            ("bootstrap", "Bootstrap"), ("cloudflare", "Cloudflare"),
            ("google-analytics", "Google Analytics"), ("gtag(", "Google Tag Manager"),
            ("shopify", "Shopify"), ("magento", "Magento"),
        ):
            if marker in haystack and label not in tech:
                tech.append(label)
        return {
            "final_url": str(resp.url),
            "status": resp.status_code,
            "history": history[:10],
            "headers": {k: utils.clean_text(v)[:300] for k, v in headers.items()
                        if k in INTERESTING_HEADERS},
            "title": title,
            "generator": generator,
            "tech": tech[:12],
            "server": headers.get("server", ""),
        }

    try:
        data, hit = cache.cached(key, 21600, produce)
    except Exception as exc:
        return utils.error(f"http_fingerprint {target}: {exc}")

    lines = [f"HTTP fingerprint {data['final_url']}" + (" [cached]" if hit else ""),
             f"- status: {data['status']}"]
    for step in data["history"]:
        lines.append(f"- redirect: {step}")
    if data.get("title"):
        lines.append(f"- title: {data['title']}")
    if data.get("server"):
        lines.append(f"- server: {data['server']}")
    if data.get("generator"):
        lines.append(f"- generator: {data['generator']}")
    if data.get("tech"):
        lines.append(f"- tech hints: {', '.join(data['tech'])}")
    if data.get("headers"):
        lines.append("- headers:")
        lines += [f"  - {k}: {v}" for k, v in data["headers"].items()]
    return utils.finalize("\n".join(lines))


def page_metadata(url: str) -> str:
    """Extract page metadata: title, description, canonical, Open Graph tags,
    external links and any emails/forms referenced. Cached 6 h.
    """
    try:
        target = _url(url)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"metadata:{target}"

    def produce():
        resp, body, _ = _fetch(target)
        meta = {}
        for match in re.finditer(r"(?is)<meta\s+([^>]+?)/?>", body):
            attrs = dict(
                (m.group(1).lower(), m.group(3))
                for m in re.finditer(r"([a-zA-Z:-]+)\s*=\s*([\"'])(.*?)\2", match.group(1))
            )
            name = (attrs.get("name") or attrs.get("property") or "").lower()
            content = utils.clean_text(html.unescape(attrs.get("content", "")))[:400]
            if name and content and name not in meta:
                meta[name] = content
            if len(meta) >= 60:
                break
        title_match = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
        title = utils.clean_text(html.unescape(title_match.group(1)))[:300] if title_match else ""
        canonical = ""
        for link in re.finditer(r"(?is)<link\s[^>]*>", body):
            tag = link.group(0)
            rel = re.search(r"(?is)\brel\s*=\s*([\"'])(.*?)\1", tag)
            href = re.search(r"(?is)\bhref\s*=\s*([\"'])(.*?)\1", tag)
            if rel and href and "canonical" in rel.group(2).lower().split():
                canonical = html.unescape(href.group(2))[:300]
                break
        base_host = urlparse(str(resp.url)).netloc.lower()
        links = set()
        for match in re.finditer(r"(?is)<a\s+[^>]*href=[\"'](https?://[^\"']+)", body):
            link = html.unescape(match.group(1))
            if urlparse(link).netloc.lower() != base_host:
                links.add(link.split("#")[0][:300])
            if len(links) >= 80:
                break
        emails = sorted(set(re.findall(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", body
        )))
        emails = [
            e for e in emails
            if not re.search(r"@\d+x\.|\.(?:png|jpe?g|gif|svg|webp|ico)$", e, re.I)
        ][:25]
        return {
            "final_url": str(resp.url),
            "status": resp.status_code,
            "title": title,
            "canonical": canonical,
            "meta": meta,
            "external_links": sorted(links)[:60],
            "emails": emails,
        }

    try:
        data, hit = cache.cached(key, 21600, produce)
    except Exception as exc:
        return utils.error(f"page_metadata {target}: {exc}")

    lines = [f"page metadata {data['final_url']}" + (" [cached]" if hit else ""),
             f"- status: {data['status']}"]
    for field, label in (("title", "title"), ("canonical", "canonical")):
        if data.get(field):
            lines.append(f"- {label}: {data[field]}")
    keep = ["description", "og:title", "og:description", "og:site_name", "og:type",
            "twitter:site", "twitter:creator", "author", "keywords", "generator"]
    for name in keep:
        if data["meta"].get(name):
            lines.append(f"- {name}: {data['meta'][name]}")
    if data.get("emails"):
        lines.append("- emails on page:")
        lines += [f"  - {e}" for e in data["emails"]]
    if data.get("external_links"):
        lines.append(f"- external links: {len(data['external_links'])} (sample)")
        lines += [f"  - {link}" for link in data["external_links"][:20]]
    return utils.finalize("\n".join(lines))


def robots_txt(url: str) -> str:
    """Fetch and summarize ``robots.txt`` (disallow/allow rules and sitemaps).

    A one-page fetch, useful for identifying hidden paths. Cached 6 h.
    """
    try:
        target = _url(url)
    except ValueError as exc:
        return utils.error(str(exc))
    parsed = urlparse(target)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    key = f"robots:{robots_url}"

    def produce():
        resp, body, _ = _fetch(robots_url, max_bytes=200_000)
        if resp.status_code in (404, 410):
            return {"status": resp.status_code}
        if resp.status_code == 429 or resp.status_code >= 500:
            raise RuntimeError(f"robots.txt upstream failure (HTTP {resp.status_code})")
        if resp.status_code != 200:
            raise RuntimeError(f"robots.txt unexpected HTTP {resp.status_code}")
        disallow, allow, sitemaps, agents = [], [], [], []
        for raw in body.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field = field.strip().lower()
            value = value.strip()
            if field == "disallow" and value:
                disallow.append(value)
            elif field == "allow" and value:
                allow.append(value)
            elif field == "sitemap":
                sitemaps.append(value)
            elif field == "user-agent":
                agents.append(value)
        return {
            "status": 200,
            "agents": utils.cap_list(utils.dedupe(agents), 20),
            "disallow": utils.cap_list(utils.dedupe(disallow), 80),
            "allow": utils.cap_list(utils.dedupe(allow), 40),
            "sitemaps": utils.cap_list(utils.dedupe(sitemaps), 20),
        }

    try:
        data, hit = cache.cached(key, 21600, produce)
    except Exception as exc:
        return utils.error(f"robots_txt {robots_url}: {exc}")

    if data.get("status") != 200:
        return f"{robots_url}: HTTP {data.get('status')} (no robots.txt)"
    lines = [f"robots.txt {robots_url}" + (" [cached]" if hit else "")]
    if data.get("agents"):
        lines.append(f"- user-agents: {', '.join(data['agents'])}")
    for field, label in (("disallow", "disallow"), ("allow", "allow"),
                         ("sitemaps", "sitemaps")):
        values = data.get(field) or []
        if values:
            lines.append(f"- {label}:")
            lines += [f"  - {v}" for v in values]
    return utils.finalize("\n".join(lines))


def web_search(query: str, max_results: int = 10) -> str:
    """Search the clearnet (DuckDuckGo) and return titles, URLs and snippets.

    Use for discovery when no seed domain is known. Cached 1 h per query.
    """
    text = str(query or "").strip()
    if not text:
        return utils.error("query must not be empty")
    try:
        limit = max(1, min(int(max_results), 25))
    except (TypeError, ValueError):
        limit = 10

    key = f"search:{text.lower()}:{limit}"

    def produce():
        try:
            from ddgs import DDGS
        except ImportError:
            try:
                from duckduckgo_search import DDGS
            except ImportError:
                raise RuntimeError("ddgs is not installed; run: pip install ddgs")
        rows = []
        try:
            # Bound the third-party ddgs/primp client's own request timeout.
            ddgs_context = DDGS(timeout=10, verify=True)
        except TypeError:  # test doubles or older compatible ddgs signatures
            ddgs_context = DDGS()
        with ddgs_context as ddgs:
            for item in ddgs.text(text, max_results=limit):
                href = item.get("href") or item.get("url") or ""
                if href.startswith("/"):
                    href = "https://duckduckgo.com" + href
                rows.append({
                    "title": utils.clean_text(item.get("title", ""))[:200],
                    "url": href,
                    "snippet": utils.clean_text(item.get("body", ""))[:300],
                })
        return rows

    try:
        rows, hit = cache.cached(key, 3600, produce)
    except Exception as exc:
        return utils.error(f"web_search {text!r}: {exc}")

    if not rows:
        return f"no results for {text!r}" + (" [cached]" if hit else "")
    lines = [f"search {text!r}: {len(rows)} result(s)" + (" [cached]" if hit else "")]
    for i, row in enumerate(rows, 1):
        lines.append(f"{i}. {row['title']}")
        lines.append(f"   {row['url']}")
        if row.get("snippet"):
            lines.append(f"   {row['snippet']}")
    return utils.finalize("\n".join(lines))


_DOMAIN_LABEL_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")


def _bare_domain(value):
    """Extract and validate a bare domain from a domain-or-URL indicator."""
    text = str(value or "").strip().lower()
    if "://" in text:
        text = urlparse(text).hostname or ""
    else:
        text = text.split("/", 1)[0].split(":", 1)[0]
    text = text.strip(".").removeprefix("*.")
    if not _DOMAIN_LABEL_RE.match(text):
        raise ValueError(f"invalid domain: {value!r}")
    return text


def wayback_urls(domain: str, limit: int = 50) -> str:
    """List historical URLs for a domain from the Internet Archive CDX API.

    Uses ``collapse=urlkey`` so each distinct URL is returned once, with its
    earliest timestamp and status code. Indicator: bare domain (a URL's host
    is also accepted). Cached 24 h; non-200 responses are errors, never
    cached as an empty archive.
    """
    try:
        name = _bare_domain(domain)
        cap = max(1, min(int(limit), 200))
    except ValueError as exc:
        return utils.error(str(exc))
    if httpx is None:
        return utils.error("httpx is not installed; run: pip install httpx")

    key = f"wayback:{name}:{cap}"

    def produce():
        utils.throttle("https://web.archive.org/")
        url = ("https://web.archive.org/cdx/search/cdx"
               f"?url={quote(name, safe='')}&output=json"
               "&fl=timestamp,original,statuscode&collapse=urlkey"
               f"&limit={cap}")
        with netguard.new_client(
                httpx, timeout=30, follow_redirects=True,
                headers={"User-Agent": UA, "Accept": "application/json"},
                max_bytes=4_000_000) as client:
            resp = client.get(url)
        if resp.status_code == 429:
            raise RuntimeError("Wayback CDX rate limited (HTTP 429); retry later")
        if resp.status_code != 200:
            raise RuntimeError(f"Wayback CDX HTTP {resp.status_code}")
        try:
            rows = resp.json()
        except ValueError as exc:
            raise RuntimeError(f"Wayback CDX returned non-JSON data: {exc}")
        entries, seen = [], set()
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, (list, tuple)) or len(row) < 2:
                continue
            if row[0] == "timestamp" and len(row) >= 3 and row[1] == "original":
                continue  # header row of the CDX JSON array
            timestamp = str(row[0])[:30]
            original = str(row[1])[:500]
            status = str(row[2])[:10] if len(row) > 2 else ""
            if not original or original in seen:
                continue
            seen.add(original)
            entries.append({"timestamp": timestamp, "url": original, "status": status})
            if len(entries) >= cap:
                break
        return {"domain": name, "entries": entries}

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"wayback_urls {name}: {exc}")

    entries = data.get("entries") or []
    suffix = " [cached]" if hit else ""
    if not entries:
        return f"no archived URLs found for {name}{suffix}"
    lines = [f"Wayback URLs for {name}: {len(entries)} unique{suffix}"]
    for entry in entries:
        status = entry.get("status") or "?"
        lines.append(f"- {entry['timestamp']} [{status}] {entry['url']}")
    return utils.finalize("\n".join(lines))
