# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Passive domain reconnaissance: crt.sh, DNS records, WHOIS.

No active brute forcing and no direct connections to the target host are made
here (crt.sh, DNS resolvers and WHOIS are third-party/public sources).
"""

import json
import re
from urllib.parse import quote

import cache
import utils

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

try:
    import dns.resolver
    import dns.exception
except ImportError:  # pragma: no cover
    dns = None

try:
    import whois as whois_lib
except ImportError:  # pragma: no cover
    whois_lib = None

UA = "starling/0.1 (clearnet OSINT MCP; authorized research)"
_TIMEOUT_ERRORS = (httpx.TimeoutException,) if httpx is not None else ()
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z]{2,63}$")
DNS_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "CAA"}


def _domain(value):
    text = str(value or "").strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = text.split("/", 1)[0].split(":", 1)[0].strip(".")
    text = text.removeprefix("*.")
    if not DOMAIN_RE.match(text):
        raise ValueError(f"invalid domain: {value!r}")
    return text


def _client(timeout=20):
    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": UA, "Accept": "application/json,text/plain,*/*"},
    )


def crt_subdomains(domain: str, include_apex: bool = True) -> str:
    """Enumerate subdomains passively from certificate transparency (crt.sh).

    Accepts a bare domain (``example.com``). Returns a deduplicated, sorted
    list; results are cached for 6 hours.
    """
    try:
        name = _domain(domain)
    except ValueError as exc:
        return utils.error(str(exc))
    if httpx is None:
        return utils.error("httpx is not installed; run: pip install httpx")

    key = f"crt.sh:{name}"

    def produce():
        url = f"https://crt.sh/?q=%25.{quote(name)}&output=json"
        timeout = 45  # crt.sh is slow under load; one retry below
        for attempt in range(2):
            try:
                with _client(timeout=timeout) as client:
                    # crt.sh can return tens of MB for popular domains; stream
                    # with a hard cap instead of buffering the whole response.
                    with client.stream("GET", url) as resp:
                        if resp.status_code == 429:
                            raise RuntimeError(
                                "crt.sh rate limited (HTTP 429); retry later"
                            )
                        if resp.status_code == 404:
                            # crt.sh returns 404 from an overloaded backend as
                            # well as for empty queries; it is not evidence that
                            # a domain has no certificates. Never cache it as [].
                            raise RuntimeError(
                                "crt.sh HTTP 404 (often rate limiting or an "
                                "overloaded backend); retry later"
                            )
                        if resp.status_code != 200:
                            raise RuntimeError(f"crt.sh HTTP {resp.status_code}")
                        raw = bytearray()
                        for chunk in resp.iter_bytes():
                            raw.extend(chunk)
                            if len(raw) >= 8_000_000:
                                raise RuntimeError(
                                    "crt.sh response exceeds 8 MB; narrow the query "
                                    "(use a specific subdomain)"
                                )
                break
            except _TIMEOUT_ERRORS as exc:
                if attempt:
                    raise RuntimeError("crt.sh timed out twice; try again later") from exc
        try:
            rows = json.loads(raw or b"[]")
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"crt.sh returned non-JSON data: {exc}")
        names = set()
        for row in rows if isinstance(rows, list) else []:
            for raw in str(row.get("name_value", "")).splitlines():
                candidate = raw.strip().lower().lstrip("*.").strip(".")
                if candidate == name or candidate.endswith("." + name):
                    names.add(candidate)
        return sorted(names)

    try:
        names, hit = cache.cached(key, 21600, produce)
    except Exception as exc:
        return utils.error(f"crt.sh: {exc}")

    found = len(names)
    if not include_apex:
        names = [n for n in names if n != name]
    if not names:
        if found:
            return f"no subdomains found for {name} (apex only)" + (" [cached]" if hit else "")
        return f"no certificate-transparency names found for {name}" + (" [cached]" if hit else "")
    shown = utils.cap_list(names, 150)
    lines = [
        f"crt.sh subdomains for {name}: {len(names)} unique"
        + (f" (showing {len(shown)})" if len(shown) < len(names) else "")
        + (" [cached]" if hit else ""),
    ]
    lines += [f"- {n}" for n in shown]
    return utils.finalize("\n".join(lines))


def dns_lookup(domain: str, record_type: str = "A") -> str:
    """Resolve DNS records for a domain.

    Supported types: A, AAAA, MX, NS, TXT, CNAME, SOA, PTR, CAA. Cached 30 min.
    """
    try:
        name = _domain(domain)
        rtype = str(record_type or "A").upper().strip()
        if rtype not in DNS_TYPES:
            raise ValueError(f"unsupported record_type {rtype}; use one of {sorted(DNS_TYPES)}")
    except ValueError as exc:
        return utils.error(str(exc))
    if dns is None:
        return utils.error("dnspython is not installed; run: pip install dnspython")

    key = f"dns:{name}:{rtype}"

    def produce():
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 8
        resolver.timeout = 8
        try:
            answers = resolver.resolve(name, rtype, lifetime=8)
        except dns.resolver.NXDOMAIN:
            return {"status": "nxdomain", "records": []}
        except dns.resolver.NoAnswer:
            return {"status": "noanswer", "records": []}
        except dns.resolver.NoNameservers:
            return {"status": "nonameservers", "records": []}
        records = []
        for rr in answers:
            if rtype == "MX":
                host = rr.exchange.to_text().rstrip(".") or "."
                records.append(f"{rr.preference} {host}")
            elif rtype == "TXT":
                records.append("".join(part.decode("utf-8", "replace") for part in rr.strings))
            elif rtype == "SOA":
                records.append(
                    f"{rr.mname.to_text().rstrip('.')} {rr.rname.to_text().rstrip('.')} "
                    f"serial={rr.serial}"
                )
            else:
                records.append(rr.to_text().rstrip(".") if rtype in ("CNAME", "NS", "PTR") else rr.address if rtype in ("A", "AAAA") else rr.to_text())
        if rtype == "MX":
            records.sort(key=lambda r: int(r.split(" ", 1)[0]) if r.split(" ", 1)[0].isdigit() else 9999)
        return {"status": "ok", "records": utils.dedupe(records)}

    try:
        data, hit = cache.cached(key, 1800, produce)
    except Exception as exc:
        return utils.error(f"DNS {rtype} {name}: {exc}")

    status = data.get("status")
    records = data.get("records", [])
    suffix = " [cached]" if hit else ""
    if status != "ok":
        return f"{rtype} {name}: {status}{suffix}"
    if not records:
        return f"{rtype} {name}: no records{suffix}"
    lines = [f"{rtype} {name}: {len(records)} record(s){suffix}"]
    lines += [f"- {r}" for r in records]
    return utils.finalize("\n".join(lines))


def _listify(value):
    """Normalize a WHOIS field that may be a scalar, list or None."""
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if str(v).strip()]
    return [str(value)]


def _scalar(value):
    """Collapse a WHOIS field that may be a scalar or list into one string."""
    if isinstance(value, (list, tuple, set)):
        value = next((v for v in value if str(v).strip()), "")
    return utils.clean_text(value)[:300] if value else ""


def _date(value):
    if not value:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value)


def whois_lookup(domain: str) -> str:
    """Look up domain registration data via WHOIS (registrar, dates, NS,
    status, registrant org/country when published). Cached 24 hours."""
    try:
        name = _domain(domain)
    except ValueError as exc:
        return utils.error(str(exc))
    if whois_lib is None:
        return utils.error("python-whois is not installed; run: pip install python-whois")

    key = f"whois:{name}"

    def produce():
        record = whois_lib.whois(name, timeout=10)
        get = lambda k: getattr(record, k, None)
        data = {
            "domain": _scalar(get("domain_name")),
            "registrar": _scalar(get("registrar")),
            "org": _scalar(get("org") or get("registrant_organization")),
            "country": _scalar(get("country")),
            "creation": _date(get("creation_date")),
            "expiration": _date(get("expiration_date")),
            "updated": _date(get("updated_date")),
            "name_servers": utils.dedupe(
                [str(x).lower().rstrip(".") for x in _listify(get("name_servers"))]
            ),
            "status": utils.dedupe([str(x) for x in _listify(get("status"))]),
            "emails": utils.dedupe([str(x) for x in _listify(get("emails"))]),
        }
        return data

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"WHOIS {name}: {exc}")

    order = [
        ("domain", "domain"), ("registrar", "registrar"), ("org", "org"),
        ("country", "country"), ("creation", "created"), ("expiration", "expires"),
        ("updated", "updated"), ("emails", "emails"), ("name_servers", "name servers"),
        ("status", "status"),
    ]
    lines = [f"WHOIS {name}" + (" [cached]" if hit else "")]
    for field, label in order:
        value = data.get(field)
        if not value:
            continue
        if isinstance(value, list):
            lines.append(f"- {label}:")
            lines += [f"  - {v}" for v in utils.cap_list(value, 20)]
        else:
            lines.append(f"- {label}: {utils.clean_text(str(value))[:300]}")
    return utils.finalize("\n".join(lines))
