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
import capture
import netguard
import utils

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

try:
    import dns.resolver
    import dns.exception
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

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
    return netguard.new_client(
        httpx,
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": UA, "Accept": "application/json,text/plain,*/*"},
        max_bytes=8_000_000,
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
        utils.throttle("https://crt.sh/")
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
            text = f"no subdomains found for {name} (apex only)" + (" [cached]" if hit else "")
        else:
            text = f"no certificate-transparency names found for {name}" + (" [cached]" if hit else "")
        return capture.annotate(
            text, source_key="crt.sh", outcome="empty",
            reason_code="ct_no_names")
    shown = utils.cap_list(names, 150)
    lines = [
        f"crt.sh subdomains for {name}: {len(names)} unique"
        + (f" (showing {len(shown)})" if len(shown) < len(names) else "")
        + (" [cached]" if hit else ""),
    ]
    lines += [f"- {n}" for n in shown]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="crt.sh",
        outcome="success", reason_code="ct_names")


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
        except dns.resolver.NoNameservers as exc:
            # SERVFAIL/refused/no reachable nameserver is transient, never a
            # negative DNS finding and never cached.
            raise RuntimeError(f"DNS {rtype} lookup failed: {exc}") from exc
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
        outcome = "not_found" if status == "nxdomain" else "empty"
        reason = "dns_nxdomain" if status == "nxdomain" else "dns_noanswer"
        return capture.annotate(
            f"{rtype} {name}: {status}{suffix}", source_key="dns",
            outcome=outcome, reason_code=reason)
    if not records:
        return capture.annotate(
            f"{rtype} {name}: no records{suffix}", source_key="dns",
            outcome="empty", reason_code="dns_no_records")
    lines = [f"{rtype} {name}: {len(records)} record(s){suffix}"]
    lines += [f"- {r}" for r in records]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="dns",
        outcome="success", reason_code="dns_records")


DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1")


def _txt_record_text(rr):
    strings = getattr(rr, "strings", None)
    if strings:
        parts = []
        for part in strings:
            if isinstance(part, bytes):
                parts.append(part.decode("utf-8", "replace"))
            else:
                parts.append(str(part))
        return "".join(parts)
    try:
        text = rr.to_text()
    except Exception:
        return ""
    text = str(text).strip()
    # dnspython renders long TXT strings as quoted chunks: "a" "b"
    chunks = re.findall(r'"([^"]*)"', text)
    if chunks and text.replace('"', "").split() == ["".join(chunks)] or len(chunks) > 1:
        return "".join(chunks)
    return text.strip('"')


def _txt_records(name):
    """Return TXT strings for *name*; transient failures raise (not empty)."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    resolver.timeout = 8
    try:
        answers = resolver.resolve(name, "TXT", lifetime=8)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as exc:
        raise RuntimeError(f"DNS TXT lookup failed for {name}: {exc}")
    return [text for text in (_txt_record_text(rr) for rr in answers) if text]


def _spf_tokens(record):
    return str(record or "").split()


def _spf_includes(record):
    return [tok[len("include:"):].rstrip(".")
            for tok in _spf_tokens(record) if tok.startswith("include:")]


def _parse_tags(record):
    tags = {}
    for part in str(record or "").split(";"):
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


def email_security(domain: str) -> str:
    """Report SPF, DMARC and DKIM posture for a domain's mail infrastructure.

    Parses the SPF TXT record (following ``include:`` chains up to depth 3),
    the ``_dmarc`` policy, and DKIM records for common selectors
    (default, google, selector1, selector2, k1). Indicator: domain. Cached 1 h.
    Transient DNS failures are errors, never cached as "missing".
    """
    try:
        name = _domain(domain)
    except ValueError as exc:
        return utils.error(str(exc))
    if dns is None:
        return utils.error("dnspython is not installed; run: pip install dnspython")

    key = f"email-security:{name}"

    def produce():
        # SPF with a bounded, cycle-safe include chain.
        chain, visited = [], set()

        def collect(host, depth):
            host = host.rstrip(".").lower()
            if not host or host in visited or depth < 0:
                return
            visited.add(host)
            for record in _txt_records(host):
                if record.startswith("v=spf1") or record.startswith("v=spf1 "):
                    chain.append({"name": host, "record": record[:600]})
                    for included in _spf_includes(record):
                        collect(included, depth - 1)
                    break

        collect(name, 3)
        spf_record = chain[0]["record"] if chain else ""
        spf_tokens = _spf_tokens(spf_record)
        redirect = next((tok[len("redirect="):] for tok in spf_tokens
                         if tok.startswith("redirect=")), "")

        dmarc_record = ""
        for record in _txt_records(f"_dmarc.{name}"):
            if record.startswith("v=DMARC1"):
                dmarc_record = record
                break
        dmarc = _parse_tags(dmarc_record)

        dkim = {}
        for selector in DKIM_SELECTORS:
            found = None
            for record in _txt_records(f"{selector}._domainkey.{name}"):
                if "DKIM1" in record or re.search(r"(^|;)\s*p=", record):
                    found = record
                    break
            if found:
                tags = _parse_tags(found)
                found_entry = {
                    "present": True,
                    "key_type": tags.get("k", "rsa"),
                    "public_key_present": bool(tags.get("p")),
                }
            else:
                found_entry = {"present": False}
            dkim[selector] = found_entry

        return {
            "domain": name,
            "spf": {
                "present": bool(spf_record),
                "record": spf_record,
                "includes": utils.dedupe(
                    inc for entry in chain for inc in _spf_includes(entry["record"])),
                "chain": chain,
                "redirect": redirect,
                "mechanisms": spf_tokens[:30],
            },
            "dmarc": {
                "present": bool(dmarc_record),
                "raw": dmarc_record[:600],
                "tags": dmarc,
            },
            "dkim": dkim,
        }

    try:
        data, hit = cache.cached(key, 3600, produce)
    except Exception as exc:
        return utils.error(f"email_security {name}: {exc}")

    suffix = " [cached]" if hit else ""
    lines = [f"email security for {name}{suffix}"]
    spf = data.get("spf") or {}
    if spf.get("present"):
        lines.append(f"- SPF: present ({spf.get('record')})")
        if spf.get("includes"):
            lines.append(f"  - includes: {', '.join(spf['includes'][:15])}")
        if spf.get("chain"):
            lines.append("  - include chain: " + " -> ".join(
                entry["name"] for entry in spf["chain"]))
        if spf.get("redirect"):
            lines.append(f"  - redirect: {spf['redirect']}")
    else:
        lines.append("- SPF: missing (no v=spf1 TXT record)")
    dmarc = data.get("dmarc") or {}
    tags = dmarc.get("tags") or {}
    if dmarc.get("present"):
        parts = [f"p={tags.get('p', '?')}"]
        for tag in ("sp", "rua", "ruf", "pct", "adkim", "aspf"):
            if tags.get(tag):
                parts.append(f"{tag}={tags[tag]}")
        lines.append(f"- DMARC: present ({', '.join(parts)})")
        lines.append(f"  - raw: {dmarc.get('raw')}")
    else:
        lines.append(f"- DMARC: missing (no DMARC record at _dmarc.{name})")
    dkim = data.get("dkim") or {}
    present = [sel for sel in DKIM_SELECTORS if (dkim.get(sel) or {}).get("present")]
    missing = [sel for sel in DKIM_SELECTORS if sel not in present]
    if present:
        lines.append("- DKIM: present selectors:")
        for sel in present:
            entry = dkim[sel]
            lines.append(
                f"  - {sel}._domainkey.{name} (k={entry.get('key_type', 'rsa')}, "
                f"public key {'present' if entry.get('public_key_present') else 'absent'})"
            )
    else:
        lines.append("- DKIM: no common selector records found")
    if missing:
        lines.append(f"  - no record for selectors: {', '.join(missing)}")
    has_any = bool(spf.get("present") or dmarc.get("present") or present)
    if not has_any:
        lines.append("- note: no SPF, DMARC or common-selector DKIM records "
                     "(the domain may not exist or may not publish mail records)")
    if has_any:
        return capture.annotate(
            utils.finalize("\n".join(lines)), source_key="dns",
            outcome="success", reason_code="mail_security_records")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="dns",
        outcome="error", reason_code="mail_security_ambiguous_missing")


_HOMOGLYPHS = {"o": "0", "l": "1", "i": "1", "e": "3", "s": "5",
               "g": "9", "z": "2", "b": "8"}
_KEY_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


def _permutation_candidates(name):
    """Deterministic typo/homoglyph variants of *name* (original excluded)."""
    labels = name.split(".")
    if len(labels) < 2:
        return []
    prefix, core, tld = labels[:-2], labels[-2], labels[-1]

    def build(core_variant, tld_variant=None):
        if not core_variant or len(core_variant) > 63:
            return None
        candidate = ".".join(prefix + [core_variant, tld_variant or tld])
        if candidate == name or not DOMAIN_RE.match(candidate):
            return None
        return candidate

    variants = []

    def add(candidate):
        if candidate and candidate != name and candidate not in variants:
            variants.append(candidate)

    # 1. omission
    for i in range(len(core)):
        add(build(core[:i] + core[i + 1:]))
    # 2. adjacent transposition
    for i in range(len(core) - 1):
        swapped = core[:i] + core[i + 1] + core[i] + core[i + 2:]
        add(build(swapped))
    # 3. duplicated character
    for i in range(len(core)):
        add(build(core[:i] + core[i] + core[i:]))
    # 4. homoglyph substitutions (per character and common digraphs)
    for i, ch in enumerate(core):
        if ch in _HOMOGLYPHS:
            add(build(core[:i] + _HOMOGLYPHS[ch] + core[i + 1:]))
    for wrong, right in (("rn", "m"), ("m", "rn"), ("cl", "d"), ("vv", "w")):
        start = 0
        while True:
            idx = core.find(wrong, start)
            if idx < 0:
                break
            add(build(core[:idx] + right + core[idx + len(wrong):]))
            start = idx + 1
    # 5. keyboard-neighbour replacement
    for i, ch in enumerate(core):
        for row in _KEY_ROWS:
            if ch in row:
                pos = row.index(ch)
                for neighbour in (row[pos - 1] if pos > 0 else "",
                                  row[pos + 1] if pos + 1 < len(row) else ""):
                    if neighbour:
                        add(build(core[:i] + neighbour + core[i + 1:]))
                break
    # 6. inserted hyphen
    for i in range(1, len(core)):
        add(build(core[:i] + "-" + core[i:]))
    # 7. common affixes
    for affixed in (["the" + core, "get" + core, "my" + core, "go" + core,
                    core + "app", core + "online", core + "hq", core + "io"]):
        add(build(affixed))
    # 8. TLD swaps on the unmodified core label
    for alt_tld in ("net", "org", "io", "co", "app", "dev", "site", "online"):
        if alt_tld != tld:
            add(build(core, alt_tld))
    return variants


def domain_permutations(domain: str, max_checks: int = 25) -> str:
    """Generate typo/homoglyph variants of a domain and check which resolve.

    Variants are generated locally (omissions, transpositions, duplicated
    characters, homoglyphs, keyboard neighbours, affixes, TLD swaps) and at
    most *max_checks* are probed via A/AAAA/MX lookups. Indicator: domain.
    Cached 1 h; transient DNS failures are reported as unverified, and a
    wholesale DNS failure is an error rather than an empty result.
    """
    try:
        name = _domain(domain)
        limit = max(1, min(int(max_checks), 100))
    except ValueError as exc:
        return utils.error(str(exc))
    if dns is None:
        return utils.error("dnspython is not installed; run: pip install dnspython")

    key = f"domain-permutations:{name}:{limit}"

    def produce():
        candidates = utils.cap_list(_permutation_candidates(name), limit)
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 8
        resolver.timeout = 8
        resolving, errors = [], 0
        for candidate in candidates:
            found_type, failed = None, False
            for rtype in ("A", "AAAA", "MX"):
                try:
                    answers = resolver.resolve(candidate, rtype, lifetime=8)
                    if list(answers):
                        found_type = rtype
                        break
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    continue
                except Exception:
                    failed = True
                    break
            if found_type:
                resolving.append({"candidate": candidate, "type": found_type})
            elif failed:
                errors += 1
        if candidates and errors == len(candidates):
            raise RuntimeError(
                f"DNS checks failed for all {len(candidates)} permutation(s) of {name}")
        if not resolving and errors:
            # Never cache a negative result when transient DNS failures could
            # have hidden a resolving permutation.
            raise RuntimeError(
                f"DNS checks incomplete for {name}: {errors} of "
                f"{len(candidates)} candidate(s) failed transiently")
        return {
            "domain": name,
            "checked": candidates,
            "resolving": resolving,
            "errors": errors,
        }

    try:
        data, hit = cache.cached(key, 3600, produce)
    except Exception as exc:
        return utils.error(f"domain_permutations {name}: {exc}")

    suffix = " [cached]" if hit else ""
    resolving = data.get("resolving") or []
    lines = [f"domain permutations for {name}: {len(data.get('checked') or [])} "
             f"candidate(s) checked{suffix}"]
    if resolving:
        lines.append(f"- resolving permutations ({len(resolving)}):")
        lines += [f"  - {entry['candidate']} ({entry['type']})" for entry in resolving]
    else:
        lines.append("- no tested permutations resolve via A/AAAA/MX")
    if data.get("checked"):
        lines.append("- checked: " + ", ".join(data["checked"]))
    if data.get("errors"):
        lines.append(f"- note: {data['errors']} candidate(s) could not be checked "
                     "due to transient DNS errors")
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

        def get(k):
            return getattr(record, k, None)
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
    has_fields = False
    for field, label in order:
        value = data.get(field)
        if not value:
            continue
        has_fields = True
        if isinstance(value, list):
            lines.append(f"- {label}:")
            lines += [f"  - {v}" for v in utils.cap_list(value, 20)]
        else:
            lines.append(f"- {label}: {utils.clean_text(str(value))[:300]}")
    if has_fields:
        return capture.annotate(
            utils.finalize("\n".join(lines)), source_key="whois_lookup",
            outcome="success", reason_code="whois_fields")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="whois_lookup",
        outcome="error", reason_code="whois_ambiguous_empty")
