# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Passive IP intelligence: geolocation, ASN, reputational ports/CVEs, rDNS.

Sources are public and keyless (ip-api.com, ipinfo.io, Shodan InternetDB,
RDAP). All responses are cached and sanitized before leaving the tool.
"""

import ipaddress
import json
import re
from urllib.parse import quote, urlparse

import cache
import capture
import netguard
import utils

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

try:
    import dns.resolver
    import dns.reversename
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

UA = "starling/0.1 (clearnet OSINT MCP; authorized research)"


def _ip(value):
    """Parse and normalize an IPv4/IPv6 address (rejects hostnames)."""
    text = str(value or "").strip().strip("[]")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"invalid IP address: {value!r}")
    nonpublic = (addr.is_private or addr.is_loopback or addr.is_link_local
                 or addr.is_reserved or addr.is_multicast or addr.is_unspecified)
    cgnat = addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10")
    if nonpublic or cgnat:
        raise ValueError(f"{addr} is a non-public address; no public intel available")
    return str(addr)


def _client(timeout=20, headers=None):
    merged = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        merged.update(headers)
    return netguard.new_client(
        httpx,
        timeout=timeout,
        follow_redirects=True,
        headers=merged,
        max_bytes=netguard.DEFAULT_MAX_BYTES,
    )


def _get_json(url, headers=None):
    """GET JSON from *url*, spacing same-host calls via utils.throttle().

    Keys travel in headers whenever the upstream supports it; the one
    exception is Shodan's full API, which requires ``?key=`` -- error
    messages here therefore only ever name the host, never the URL, and any
    exception text is scrubbed before it can reach an ``[error]`` string.
    """
    if httpx is None:
        raise RuntimeError("httpx is not installed; run: pip install httpx")
    host = urlparse(str(url)).hostname or "upstream"
    utils.throttle(url)
    with _client(headers=headers) as client:
        resp = client.get(url)
    if resp.status_code == 429:
        raise RuntimeError(f"rate limited (HTTP 429) by {host}")
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code} from {host}")
    try:
        return resp.json()
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            utils.redact_secrets(f"malformed JSON from {host}: {exc}"))


def ip_geo(ip: str) -> str:
    """Geolocate an IPv4/IPv6 address and return ASN, country, city and org.

    Use for a public IP only (private/reserved ranges are rejected). Cached 24 h.
    """
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"ip-api:geo:{addr}"

    def produce():
        data = _get_json(
            f"http://ip-api.com/json/{addr}"
            "?fields=status,message,country,countryCode,regionName,city,zip,"
            "lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
        )
        if not data or not isinstance(data, dict):
            raise RuntimeError("ip-api returned an empty or malformed response")
        if data.get("status") != "success":
            raise RuntimeError(
                f"ip-api lookup failed: {data.get('message', 'unknown error')}"
            )
        return data

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_geo {addr}: {exc}")

    if data.get("status") == "notfound":
        return capture.annotate(
            f"no geolocation data for {addr}", source_key="ip_geo",
            outcome="not_found", reason_code="ip_geo_not_found")
    if data.get("status") != "success":
        return utils.error(f"ip_geo {addr}: {data.get('message')}")
    flags = [k for k in ("proxy", "hosting", "mobile") if data.get(k)]
    lines = [
        f"IP {addr}" + (" [cached]" if hit else ""),
        f"- location: {data.get('city') or '?'}, {data.get('regionName') or '?'}, "
        f"{data.get('country') or '?'} ({data.get('countryCode') or '??'})",
        f"- coordinates: {data.get('lat')}, {data.get('lon')} (tz {data.get('timezone') or '?'})",
        f"- network: {data.get('isp') or '?'} / {data.get('org') or '?'}",
        f"- asn: {data.get('as') or data.get('asname') or '?'}",
    ]
    if data.get("reverse"):
        lines.append(f"- reverse dns: {data['reverse']}")
    if flags:
        lines.append(f"- flags: {', '.join(flags)}")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="ip_geo",
        outcome="success", reason_code="ip_geo_record")


def _normalize_shodan_full(data):
    services = []
    for entry in data.get("data", []) or []:
        if not isinstance(entry, dict):
            continue
        port = entry.get("port")
        transport = str(entry.get("transport") or "tcp")
        product = str(entry.get("product") or "").strip()
        version = str(entry.get("version") or "").strip()
        label = f"{port}/{transport}".strip("/")
        if product:
            label += f" {product}"
        if version:
            label += f" {version}"
        if label.strip("/"):
            services.append(label.strip())
    return {
        "ports": sorted({int(p) for p in (data.get("ports") or []) if str(p).isdigit()}),
        "hostnames": utils.cap_list(utils.dedupe(data.get("hostnames", [])), 40),
        "os": str(data.get("os") or ""),
        "org": str(data.get("org") or ""),
        "isp": str(data.get("isp") or ""),
        "asn": str(data.get("asn") or ""),
        "last_update": str(data.get("last_update") or ""),
        "vulns": utils.cap_list(sorted(utils.dedupe(data.get("vulns", []) or [])), 60),
        "services": utils.cap_list(utils.dedupe(services), 25),
    }


def ip_ports(ip: str) -> str:
    """List open ports, hostnames, services (CPE) and known CVEs for a public IP.

    Uses Shodan InternetDB (free, no API key) by default and, when
    ``STARLING_SHODAN_KEY`` is configured server-side, transparently enriches
    the answer with the full Shodan host record. An empty result means Shodan
    has no observation for the address, not that it is unused. Cached 24 h.
    """
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))

    shodan_key = utils.secrets.get("shodan")
    suffix = ":shodan-full" if shodan_key else ""
    key = f"internetdb:{addr}{suffix}"

    def produce():
        data = _get_json(f"https://internetdb.shodan.io/{addr}")
        if not data:
            result = {"ports": [], "hostnames": [], "cpes": [], "vulns": [], "tags": []}
        else:
            result = {
                "ports": sorted(int(p) for p in data.get("ports", []) if str(p).isdigit()),
                "hostnames": utils.cap_list(utils.dedupe(data.get("hostnames", [])), 40),
                "cpes": utils.cap_list(utils.dedupe(data.get("cpes", [])), 40),
                "vulns": utils.cap_list(sorted(utils.dedupe(data.get("vulns", []))), 60),
                "tags": utils.cap_list(utils.dedupe(data.get("tags", [])), 20),
            }
        result["full"] = None
        result["full_checked"] = bool(shodan_key)
        if shodan_key:
            # Shodan's full API only accepts the key as ?key=...; errors from
            # _get_json name the host only, and utils.error/finalize scrub
            # any residual credential pattern before output or caching.
            full_url = (f"https://api.shodan.io/shodan/host/{quote(addr)}"
                        f"?key={quote(shodan_key, safe='')}")
            full_data = _get_json(full_url)
            if full_data:
                result["full"] = _normalize_shodan_full(full_data)
        return result

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_ports {addr}: {exc}")

    full = data.get("full") or {}
    has_internetdb = any(data.get(k) for k in ("ports", "hostnames", "cpes", "vulns", "tags"))
    has_full = any(full.get(k) for k in ("ports", "hostnames", "services", "vulns",
                                         "os", "org", "isp", "asn"))
    if not has_internetdb and not has_full:
        message = f"Shodan InternetDB has no observations for {addr}"
        if data.get("full_checked"):
            message += "; Shodan full API returned no usable record either"
        entries = [{
            "source_key": "shodan_internetdb",
            "outcome": "empty",
            "complete": True,
            "reason_code": "internetdb_no_observations",
            "raw_output": f"Shodan InternetDB {addr}\n- open ports: none recorded",
        }]
        if data.get("full_checked"):
            entries.append({
                "source_key": "shodan",
                "outcome": "empty",
                "complete": True,
                "reason_code": "shodan_full_no_record",
                "raw_output": f"Shodan API {addr}\n- no usable host record",
            })
        return capture.annotate_entries(
            message + (" [cached]" if hit else ""), entries)
    header = f"Shodan InternetDB {addr}"
    if full:
        header += " (+ optional Shodan API)"
    lines = [header + (" [cached]" if hit else "")]
    if has_internetdb:
        lines.append(f"- open ports: {', '.join(map(str, data['ports'])) or 'none recorded'}")
        for field, label in (("hostnames", "hostnames"), ("cpes", "services (CPE)"),
                             ("tags", "tags"), ("vulns", "CVEs")):
            values = data.get(field) or []
            if values:
                lines.append(f"- {label}:")
                lines += [f"  - {v}" for v in values]
    if full:
        lines.append("- Shodan full record:")
        if full.get("ports"):
            lines.append(f"  - open ports (full): {', '.join(map(str, full['ports']))}")
        for field, label in (("os", "os"), ("org", "org"), ("isp", "isp"),
                             ("asn", "asn"), ("last_update", "last update")):
            if full.get(field):
                lines.append(f"  - {label}: {full[field]}")
        if full.get("services"):
            lines.append("  - services:")
            lines += [f"    - {s}" for s in full["services"]]
        if full.get("vulns"):
            lines.append(f"  - CVEs (full): {', '.join(map(str, full['vulns']))}")
        if full.get("hostnames"):
            lines.append(f"  - hostnames (full): {', '.join(map(str, full['hostnames']))}")
    entries = []
    if has_internetdb:
        idb_lines = [f"Shodan InternetDB {addr}",
                     f"- open ports: {', '.join(map(str, data['ports'])) or 'none recorded'}"]
        for field, label in (("hostnames", "hostnames"), ("cpes", "services (CPE)"),
                             ("tags", "tags"), ("vulns", "CVEs")):
            values = data.get(field) or []
            if values:
                idb_lines.append(f"- {label}:")
                idb_lines += [f"  - {v}" for v in values]
        entries.append({
            "source_key": "shodan_internetdb",
            "outcome": "success",
            "complete": True,
            "reason_code": "internetdb_observations",
            "raw_output": "\n".join(idb_lines),
        })
    else:
        entries.append({
            "source_key": "shodan_internetdb",
            "outcome": "empty",
            "complete": True,
            "reason_code": "internetdb_no_observations",
            "raw_output": f"Shodan InternetDB {addr}\n- open ports: none recorded",
        })
    if has_full:
        full_lines = [f"Shodan API {addr}"]
        if full.get("ports"):
            full_lines.append(
                f"- open ports: {', '.join(map(str, full['ports']))}")
        for field, label in (("os", "os"), ("org", "org"), ("isp", "isp"),
                             ("asn", "asn"), ("last_update", "last update")):
            if full.get(field):
                full_lines.append(f"- {label}: {full[field]}")
        if full.get("services"):
            full_lines.append("- services:")
            full_lines += [f"  - {s}" for s in full["services"]]
        if full.get("vulns"):
            full_lines.append(
                f"- CVEs: {', '.join(map(str, full['vulns']))}")
        if full.get("hostnames"):
            full_lines.append(
                f"- hostnames: {', '.join(map(str, full['hostnames']))}")
        entries.append({
            "source_key": "shodan",
            "outcome": "success",
            "complete": True,
            "reason_code": "shodan_full_record",
            "raw_output": "\n".join(full_lines),
        })
    elif data.get("full_checked"):
        entries.append({
            "source_key": "shodan",
            "outcome": "empty",
            "complete": True,
            "reason_code": "shodan_full_no_record",
            "raw_output": f"Shodan API {addr}\n- no usable host record",
        })
    return capture.annotate_entries(utils.finalize("\n".join(lines)), entries)


def ip_reverse_dns(ip: str) -> str:
    """Resolve the PTR record for a public IP. Cached 1 h."""
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))
    if dns is None:
        return utils.error("dnspython is not installed; run: pip install dnspython")

    key = f"ptr:{addr}"

    def produce():
        try:
            rev = dns.reversename.from_address(addr)
            answers = dns.resolver.resolve(rev, "PTR", lifetime=8)
            return [rr.to_text().rstrip(".") for rr in answers]
        except dns.resolver.NXDOMAIN:
            return []
        except dns.resolver.NoAnswer:
            return []
        except dns.resolver.NoNameservers as exc:
            # SERVFAIL/refused is transient; do not cache it as "no PTR".
            raise RuntimeError(f"PTR lookup failed: {exc}")

    try:
        names, hit = cache.cached(key, 3600, produce)
    except Exception as exc:
        return utils.error(f"ip_reverse_dns {addr}: {exc}")

    suffix = " [cached]" if hit else ""
    if not names:
        return capture.annotate(
            f"no PTR record for {addr}{suffix}", source_key="dns",
            outcome="empty", reason_code="ptr_no_records")
    lines = [f"PTR {addr}{suffix}"] + [f"- {n}" for n in utils.dedupe(names)]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="dns",
        outcome="success", reason_code="ptr_records")


def ip_rdap(ip: str) -> str:
    """Return RDAP registration data (network name, range, org, abuse contact).

    Uses the public RDAP bootstrap service. Cached 24 h.
    """
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"rdap:ip:{addr}"

    def produce():
        data = _get_json(f"https://rdap.org/ip/{addr}")
        if not data:
            return {"status": "notfound"}
        entities = []
        for ent in data.get("entities", []) or []:
            roles = ", ".join(ent.get("roles", []) or [])
            vcard = ent.get("vcardArray") or [None, []]
            name = ""
            for item in vcard[1] if len(vcard) > 1 else []:
                if isinstance(item, list) and item and item[0] == "fn":
                    name = str(item[3])
                    break
            if name or roles:
                entities.append(f"{name or 'entity'} ({roles or 'role unknown'})")
        return {
            "status": "ok",
            "name": data.get("name") or "",
            "handle": data.get("handle") or "",
            "start": data.get("startAddress") or "",
            "end": data.get("endAddress") or "",
            "type": data.get("type") or "",
            "country": data.get("country") or "",
            "entities": utils.cap_list(utils.dedupe(entities), 25),
        }

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_rdap {addr}: {exc}")

    if data.get("status") != "ok":
        return capture.annotate(
            f"no RDAP record for {addr}", source_key="rdap",
            outcome="not_found", reason_code="rdap_no_record")
    lines = [f"RDAP {addr}" + (" [cached]" if hit else "")]
    for field, label in (("name", "network"), ("handle", "handle"), ("type", "type"),
                         ("country", "country")):
        if data.get(field):
            lines.append(f"- {label}: {data[field]}")
    if data.get("start"):
        lines.append(f"- range: {data['start']} - {data['end']}")
    if data.get("entities"):
        lines.append("- abuse/contacts:")
        lines += [f"  - {e}" for e in data["entities"]]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="rdap",
        outcome="success", reason_code="rdap_record")


def _asn_label(value):
    digits = re.sub(r"\D", "", str(value or ""))
    return f"AS{digits}" if digits else str(value or "")


def ip_bgp(ip: str) -> str:
    """Return BGP announcement data for a public IP via RIPEstat.

    Reports the announced CIDR prefix, originating ASN and holder.
    Indicator: public IPv4/IPv6 address (non-public ranges are rejected).
    Cached 24 h.
    """
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"ripestat-bgp:{addr}"

    def produce():
        resource = quote(addr, safe=":")
        info = _get_json(
            f"https://stat.ripe.net/data/network-info/data.json?resource={resource}")
        if not info or not isinstance(info.get("data"), dict):
            return {"status": "notfound"}
        block = info["data"]
        asns = block.get("asns") or []
        asn = _asn_label(asns[0]) if asns else ""
        holder = ""
        if asn:
            overview = _get_json(
                "https://stat.ripe.net/data/as-overview/data.json"
                f"?resource={quote(asn, safe='')}")
            if isinstance(overview, dict) and isinstance(overview.get("data"), dict):
                holder = str(overview["data"].get("holder") or "")
        return {
            "status": "ok",
            "prefix": str(block.get("prefix") or ""),
            "asn": asn,
            "holder": holder,
        }

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_bgp {addr}: {exc}")

    if data.get("status") != "ok":
        return capture.annotate(
            f"no RIPEstat BGP data for {addr}" + (" [cached]" if hit else ""),
            source_key="ripestat", outcome="empty",
            reason_code="bgp_no_data")
    lines = [f"BGP {addr}" + (" [cached]" if hit else "")]
    if data.get("prefix"):
        lines.append(f"- announced prefix: {data['prefix']}")
    if data.get("asn"):
        lines.append(f"- origin ASN: {data['asn']}")
    if data.get("holder"):
        lines.append(f"- holder: {data['holder']}")
    if len(lines) == 1:
        lines.append("- RIPEstat returned no prefix/ASN data")
        return capture.annotate(
            utils.finalize("\n".join(lines)), source_key="ripestat",
            outcome="empty", reason_code="bgp_empty")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="ripestat",
        outcome="success", reason_code="bgp_record")


_DOMAIN_TOKEN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def _vt_kind(text):
    """Classify a VirusTotal indicator as (kind, target) or raise ValueError."""
    raw = str(text or "").strip().rstrip(".").lower()
    try:
        return "ip", _ip(raw)
    except ValueError:
        pass
    if _HASH_RE.match(raw):
        return "file", raw
    if _DOMAIN_TOKEN_RE.match(raw):
        return "domain", raw
    raise ValueError(f"invalid VirusTotal indicator: {text!r} "
                     "(use a public IP, domain, or MD5/SHA1/SHA256 hash)")


def virustotal_lookup(indicator: str) -> str:
    """Look up an IP, domain or file hash on VirusTotal (API v3).

    Optional-key tool: it is only registered when ``STARLING_VT_KEY`` is
    configured server-side, and the key is sent in the ``x-apikey`` header,
    never as a tool argument or in the URL. Cached 24 h.
    """
    vt_key = utils.secrets.get("vt")
    if not vt_key:
        return utils.error("virustotal_lookup requires STARLING_VT_KEY to be "
                           "configured server-side (see .env.example)")
    try:
        kind, target = _vt_kind(indicator)
    except ValueError as exc:
        return utils.error(str(exc))

    endpoints = {
        "ip": "https://www.virustotal.com/api/v3/ip-addresses/",
        "domain": "https://www.virustotal.com/api/v3/domains/",
        "file": "https://www.virustotal.com/api/v3/files/",
    }
    key = f"virustotal:{kind}:{target}"

    def produce():
        data = _get_json(endpoints[kind] + quote(target, safe=""),
                         headers={"x-apikey": vt_key})
        if not data:
            return {"status": "notfound", "kind": kind, "target": target}
        attrs = {}
        if isinstance(data, dict):
            inner = data.get("data") if isinstance(data.get("data"), dict) else {}
            attrs = inner.get("attributes") or data.get("attributes") or data
        if not isinstance(attrs, dict):
            attrs = {}
        fields = {}
        for field in ("as_owner", "asn", "country", "network", "reputation",
                      "last_analysis_stats", "tags", "total_votes",
                      "names", "magic", "meaningful_name", "md5", "sha1",
                      "sha256", "type_description"):
            value = attrs.get(field)
            if value in (None, "", [], {}):
                continue
            if isinstance(value, dict):
                value = ", ".join(f"{k}={v}" for k, v in sorted(value.items()))
            elif isinstance(value, list):
                value = ", ".join(str(v) for v in value[:15])
            fields[field] = utils.clean_text(str(value))[:300]
        return {"status": "ok", "kind": kind, "target": target, "fields": fields}

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"virustotal_lookup {target}: {exc}")

    if data.get("status") != "ok":
        return capture.annotate(
            f"no VirusTotal report for {target} ({kind})"
            + (" [cached]" if hit else ""),
            source_key="virustotal", outcome="not_found",
            reason_code="vt_no_report")
    lines = [f"VirusTotal {kind} {target}" + (" [cached]" if hit else "")]
    for field, value in (data.get("fields") or {}).items():
        lines.append(f"- {field.replace('_', ' ')}: {value}")
    if len(lines) == 1:
        lines.append("- VirusTotal returned no summary fields")
        return capture.annotate(
            utils.finalize("\n".join(lines)), source_key="virustotal",
            outcome="empty", reason_code="vt_no_fields")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="virustotal",
        outcome="success", reason_code="vt_report")


vt_lookup = virustotal_lookup
