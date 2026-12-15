# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Passive IP intelligence: geolocation, ASN, reputational ports/CVEs, rDNS.

Sources are public and keyless (ip-api.com, ipinfo.io, Shodan InternetDB,
RDAP). All responses are cached and sanitized before leaving the tool.
"""

import ipaddress
import json

import cache
import utils

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

try:
    import dns.resolver
    import dns.reversename
except ImportError:  # pragma: no cover
    dns = None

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


def _client(timeout=20):
    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": UA, "Accept": "application/json"},
    )


def _get_json(url):
    if httpx is None:
        raise RuntimeError("httpx is not installed; run: pip install httpx")
    with _client() as client:
        resp = client.get(url)
    if resp.status_code == 429:
        raise RuntimeError(f"rate limited (HTTP 429) by {url.split('/')[2]}")
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code} from {url.split('/')[2]}")
    try:
        return resp.json()
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"malformed JSON from {url.split('/')[2]}: {exc}")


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
        if not data:
            return {"status": "notfound"}
        if data.get("status") != "success":
            return {"status": "fail", "message": data.get("message", "unknown")}
        return data

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_geo {addr}: {exc}")

    if data.get("status") == "notfound":
        return f"no geolocation data for {addr}"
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
    return utils.finalize("\n".join(lines))


def ip_ports(ip: str) -> str:
    """List open ports, hostnames, CPEs and known CVEs for a public IP.

    Uses Shodan InternetDB (free, no API key). An empty result means Shodan has
    no observation for the address, not that it is unused. Cached 24 h.
    """
    try:
        addr = _ip(ip)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"internetdb:{addr}"

    def produce():
        data = _get_json(f"https://internetdb.shodan.io/{addr}")
        if not data:
            return {"ports": [], "hostnames": [], "cpes": [], "vulns": [], "tags": []}
        return {
            "ports": sorted(int(p) for p in data.get("ports", []) if str(p).isdigit()),
            "hostnames": utils.cap_list(utils.dedupe(data.get("hostnames", [])), 40),
            "cpes": utils.cap_list(utils.dedupe(data.get("cpes", [])), 40),
            "vulns": utils.cap_list(sorted(utils.dedupe(data.get("vulns", []))), 60),
            "tags": utils.cap_list(utils.dedupe(data.get("tags", [])), 20),
        }

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"ip_ports {addr}: {exc}")

    if not any(data.get(k) for k in ("ports", "hostnames", "cpes", "vulns", "tags")):
        return f"Shodan InternetDB has no observations for {addr}" + (" [cached]" if hit else "")
    lines = [f"Shodan InternetDB {addr}" + (" [cached]" if hit else "")]
    lines.append(f"- open ports: {', '.join(map(str, data['ports'])) or 'none recorded'}")
    for field, label in (("hostnames", "hostnames"), ("cpes", "services (CPE)"),
                         ("tags", "tags"), ("vulns", "CVEs")):
        values = data.get(field) or []
        if values:
            lines.append(f"- {label}:")
            lines += [f"  - {v}" for v in values]
    return utils.finalize("\n".join(lines))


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
        return f"no PTR record for {addr}{suffix}"
    lines = [f"PTR {addr}{suffix}"] + [f"- {n}" for n in utils.dedupe(names)]
    return utils.finalize("\n".join(lines))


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
        return f"no RDAP record for {addr}"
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
    return utils.finalize("\n".join(lines))
