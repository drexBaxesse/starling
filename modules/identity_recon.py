# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Identity reconnaissance: email validation/exposure hints and username search.

Username enumeration prefers a local ``sherlock``/``maigret`` install (broad
site coverage) and falls back to a small curated HTTP probe when neither tool
is present, so the module degrades gracefully instead of failing.
"""

import hashlib
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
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
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]

UA = "starling/0.1 (clearnet OSINT MCP; authorized research)"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,50}$")

DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwawaymail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
    "getnada.com", "dispostable.com", "maildrop.cc", "fakeinbox.com",
}

# Small, stable probe set used when neither sherlock nor maigret is installed.
PROBE_SITES = [
    ("GitHub", "https://github.com/{}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("Reddit", "https://www.reddit.com/user/{}"),
    ("Keybase", "https://keybase.io/{}"),
    ("HackerNews", "https://news.ycombinator.com/user?id={}"),
    ("PyPI", "https://pypi.org/user/{}/"),
    ("NPM", "https://www.npmjs.com/~{}"),
    ("DockerHub", "https://hub.docker.com/u/{}"),
    ("Bitbucket", "https://bitbucket.org/{}/"),
    ("Instagram", "https://www.instagram.com/{}/"),
]


def _email(value):
    text = str(value or "").strip()
    if not EMAIL_RE.match(text):
        raise ValueError(f"invalid email address: {value!r}")
    return text.lower()


def _username(value):
    text = str(value or "").strip().lstrip("@")
    if not USERNAME_RE.match(text):
        raise ValueError(f"invalid username: {value!r} (allowed: A-Z a-z 0-9 . _ -)")
    return text


def email_validate(email: str) -> str:
    """Validate an email syntactically and check that its domain can receive
    mail (MX/A fallback). Flags disposable providers.

    This is a passive DNS check; no message is sent. Cached 6 h.
    """
    try:
        addr = _email(email)
    except ValueError as exc:
        return utils.error(str(exc))
    local, domain = addr.rsplit("@", 1)
    if dns is None:
        return utils.error("dnspython is not installed; run: pip install dnspython")

    key = f"email-check:v2:{addr}"

    def produce():
        disposable = domain in DISPOSABLE or any(
            domain.endswith("." + provider) for provider in DISPOSABLE
        )
        result = {"mx": [], "a": [], "disposable": disposable}
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 8
        resolver.timeout = 8
        try:
            result["mx"] = [
                f"{pref} {host or '.'}"
                for pref, host in sorted(
                    (rr.preference, rr.exchange.to_text().rstrip("."))
                    for rr in resolver.resolve(domain, "MX", lifetime=8)
                )
            ]
        except dns.resolver.NXDOMAIN:
            result["dns"] = "nxdomain"
            return result
        except dns.resolver.NoAnswer:
            result["mx"] = []
        except dns.resolver.NoNameservers as exc:
            # SERVFAIL/refused is transient, not proof that the domain has no MX.
            raise RuntimeError(f"DNS lookup failed for {domain}: {exc}")
        except Exception as exc:
            # A timeout or resolver failure is not evidence of a dead domain;
            # raise so the answer is not cached as "undeliverable".
            raise RuntimeError(f"DNS lookup failed for {domain}: {exc}")
        if not result["mx"]:
            try:
                result["a"] = sorted(
                    rr.address for rr in resolver.resolve(domain, "A", lifetime=8)
                )
            except dns.resolver.NXDOMAIN:
                result["a"] = []
            except dns.resolver.NoAnswer:
                result["a"] = []
            except dns.resolver.NoNameservers as exc:
                raise RuntimeError(f"DNS lookup failed for {domain}: {exc}")
            except Exception as exc:
                raise RuntimeError(f"DNS lookup failed for {domain}: {exc}")
        result["null_mx"] = any(mx.endswith(" .") for mx in result["mx"])
        result["dns"] = "ok"
        return result

    try:
        data, hit = cache.cached(key, 21600, produce)
    except Exception as exc:
        return utils.error(f"email_validate {addr}: {exc}")

    if data.get("dns") == "nxdomain":
        return capture.annotate(
            f"{addr}: domain does not exist (NXDOMAIN)", source_key="dns",
            outcome="not_found", reason_code="email_domain_nxdomain")
    deliverable = bool(data.get("mx") or data.get("a")) and not data.get("null_mx")
    lines = [
        f"email {addr}" + (" [cached]" if hit else ""),
        f"- syntax: valid ({len(local)} local chars, domain {domain})",
        f"- deliverable: {'yes' if deliverable else 'no MX/A records' if not data.get('null_mx') else 'no (null MX)'}",
    ]
    if data.get("null_mx"):
        lines.append("- note: domain publishes a null MX (RFC 7505) and accepts no email")
    if data.get("mx"):
        lines.append("- MX:")
        lines += [f"  - {m}" for m in data["mx"][:15]]
    elif data.get("a"):
        lines.append(f"- A fallback: {', '.join(data['a'][:5])}")
    if data.get("disposable"):
        lines.append("- warning: disposable/temporary email provider")
    has_dns = bool(data.get("mx") or data.get("a") or data.get("null_mx"))
    if has_dns:
        return capture.annotate(
            utils.finalize("\n".join(lines)), source_key="dns",
            outcome="success", reason_code="email_dns_records")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="dns",
        outcome="empty", reason_code="email_no_mail_records")


def email_gravatar(email: str) -> str:
    """Check whether an email has a public Gravatar profile and return its
    display name, about text and linked accounts. Cached 24 h.
    """
    try:
        addr = _email(email)
    except ValueError as exc:
        return utils.error(str(exc))
    if httpx is None:
        return utils.error("httpx is not installed; run: pip install httpx")

    digest = hashlib.md5(addr.encode("utf-8")).hexdigest()
    key = f"gravatar:{digest}"

    def produce():
        with netguard.new_client(httpx, timeout=15, follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
            resp = client.get(f"https://gravatar.com/{digest}.json")
        if resp.status_code == 404:
            return {"found": False}
        if resp.status_code != 200:
            raise RuntimeError(f"gravatar HTTP {resp.status_code}")
        payload = resp.json()
        entries = payload.get("entry") or []
        if not entries:
            return {"found": False}
        entry = entries[0]
        accounts = []
        for acc in entry.get("accounts", []) or []:
            accounts.append(f"{acc.get('shortname', '?')}: {acc.get('username', '?')} "
                            f"({acc.get('url', '')})")
        return {
            "found": True,
            "hash": digest,
            "display": entry.get("displayName") or "",
            "about": entry.get("aboutMe") or "",
            "profile": entry.get("profileUrl") or "",
            "location": entry.get("currentLocation") or "",
            "accounts": utils.cap_list(utils.dedupe(accounts), 25),
        }

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"email_gravatar {addr}: {exc}")

    if not data.get("found"):
        return capture.annotate(
            f"no Gravatar profile for {addr} (hash {digest})",
            source_key="gravatar", outcome="empty",
            reason_code="gravatar_absent")
    lines = [f"Gravatar profile for {addr}" + (" [cached]" if hit else ""),
             f"- hash: {digest}"]
    for field, label in (("display", "display name"), ("about", "about"),
                         ("location", "location"), ("profile", "profile URL")):
        if data.get(field):
            lines.append(f"- {label}: {utils.clean_text(data[field])[:400]}")
    if data.get("accounts"):
        lines.append("- linked accounts:")
        lines += [f"  - {a}" for a in data["accounts"]]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="gravatar",
        outcome="success", reason_code="gravatar_profile")


def _run_sherlock(username):
    """Run sherlock/maigret if present; return a list of found profiles."""
    for tool, args in (
        ("sherlock", ["--print-found", "--no-color", username]),
        ("maigret", ["--no-color", "--no-progressbar", "--top-sites", "100", username]),
    ):
        exe = shutil.which(tool)
        if not exe:
            continue
        try:
            proc = subprocess.run(
                [exe] + args, capture_output=True, text=True, timeout=120, check=False
            )
        except (subprocess.TimeoutExpired, OSError):
            continue
        found = []
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line or "not found" in line.lower() or line.startswith("[-]"):
                continue
            if not re.search(r"https?://\S+", line):
                continue
            found.append(line[:300])
        if found:
            return utils.dedupe(found)
    return []


def username_search(username: str) -> str:
    """Check where a username has a profile.

    Uses ``sherlock`` or ``maigret`` when installed; otherwise probes a small
    curated site list over HTTP. Results are indicative, not proof of identity.
    Cached 12 h.
    """
    try:
        name = _username(username)
    except ValueError as exc:
        return utils.error(str(exc))

    key = f"username:v2:{name}"

    def produce():
        found = _run_sherlock(name)
        if found:
            return {"method": "sherlock/maigret", "found": found, "checked": None}
        if httpx is None:
            raise RuntimeError("httpx is not installed; run: pip install httpx")
        deny = ("no such user", "nobody on reddit goes by that name",
                "page not found", "user not found", "isn't available")
        with netguard.new_client(httpx, timeout=12, follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
            def probe(item):
                site, template = item
                url = template.format(name)
                try:
                    resp = client.get(url)
                except Exception as exc:
                    return "transient", f"{site}: {type(exc).__name__}"
                status = getattr(resp, "status_code", 0)
                if status in (404, 410):
                    return "missing", None
                if status == 429 or status >= 500 or status in (401, 403, 408):
                    return "transient", f"{site}: HTTP {status}"
                if status != 200:
                    # Unusual redirects/4xx are not proof of a missing profile.
                    return "transient", f"{site}: HTTP {status}"
                body = resp.text
                low = body.lower()
                if name.lower() not in low:
                    return "missing", None
                if any(marker in low for marker in deny):
                    return "missing", None
                title = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
                title = title.group(1) if title else ""
                label = "confirmed page" if name.lower() in title.lower() else "unverified"
                if site in ("Reddit", "Instagram"):
                    label = "unverified (login/bot wall)"
                return "hit", f"{site} [{label}]: {url}"

            with ThreadPoolExecutor(max_workers=5) as pool:
                results = list(pool.map(probe, PROBE_SITES))
        hits = [value for kind, value in results if kind == "hit"]
        failures = [value for kind, value in results if kind == "transient"]
        checked = sum(1 for kind, _ in results if kind in ("hit", "missing"))
        if not hits and failures:
            sample = failures[0] if failures else "unknown"
            raise RuntimeError(
                f"username probe incomplete for '{name}': {len(failures)} of "
                f"{len(PROBE_SITES)} site(s) failed transiently ({sample})"
            )
        return {
            "method": "http probe",
            "found": hits,
            "checked": checked,
            "failed": len(failures),
        }

    try:
        data, hit = cache.cached(key, 43200, produce)
    except Exception as exc:
        return utils.error(f"username_search {name}: {exc}")

    method = data.get("method")
    found = data.get("found") or []
    suffix = " [cached]" if hit else ""
    if method == "http probe":
        source_key = "username_probe"
    elif method == "sherlock/maigret":
        source_key = "username_enumeration"
    else:
        source_key = ""
    if not found:
        scope = f"{data.get('checked')} sites" if data.get("checked") else "known sites"
        text = f"no profile found for '{name}' across {scope} ({method}){suffix}"
        if source_key:
            return capture.annotate(
                text, source_key=source_key, outcome="empty",
                reason_code="username_no_profiles")
        return text
    lines = [f"profiles for '{name}': {len(found)} page(s) via {method}{suffix}"]
    lines += [f"- {item}" for item in utils.cap_list(found, 80)]
    failed = data.get("failed") or 0
    if failed:
        total = (data.get("checked") or 0) + failed
        lines.append(f"- note: {failed} of {total} site(s) failed transiently; "
                     "coverage incomplete")
    lines.append("- note: a handle page is not proof of identity; only signed "
                 "proofs or official links attribute an account to a person")
    text = utils.finalize("\n".join(lines))
    if not source_key:
        return text
    if failed:
        return capture.annotate(
            text, source_key=source_key, outcome="incomplete", complete=False,
            reason_code=("username_probe_partial" if source_key == "username_probe"
                         else "username_enumeration_partial"))
    return capture.annotate(
        text, source_key=source_key, outcome="success",
        reason_code="username_profiles")


def username_variants(name: str, extra_terms: str = "") -> str:
    """Generate common username permutations (suffixes, separators, years) for
    pivoting to other handles. Purely local; no requests are made.
    """
    try:
        base = _username(name)
    except ValueError as exc:
        return utils.error(str(exc))
    extra = [t.strip() for t in re.split(r"[,\s]+", str(extra_terms)) if t.strip()]
    out = []
    for term in [base] + extra:
        for suffix in ("", "1", "123", "01", "_", ".", "-"):
            candidate = f"{term}{suffix}"
            if USERNAME_RE.match(candidate):
                out.append(candidate)
        for year in ("2024", "2025", "2026"):
            candidate = f"{term}{year}"
            if USERNAME_RE.match(candidate):
                out.append(candidate)
    variants = utils.cap_list(utils.dedupe(out), 60)
    lines = [f"username variants for '{base}': {len(variants)}"]
    lines += [f"- {v}" for v in variants]
    return utils.finalize("\n".join(lines))


def _github_client():
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    token = utils.secrets.get("github")
    if token:
        # Sent as a header, never in the URL and never as a tool argument.
        headers["Authorization"] = f"Bearer {token}"
    return netguard.new_client(httpx, timeout=20, follow_redirects=True,
                               headers=headers)


def _github_get(client, url, allow_404=False):
    resp = client.get(url)
    if resp.status_code in (403, 429):
        raise RuntimeError(f"GitHub rate limited or forbidden (HTTP {resp.status_code}); "
                           "retry later")
    if resp.status_code == 404 and allow_404:
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"GitHub HTTP {resp.status_code}")
    return resp.json()


def github_osint(username: str) -> str:
    """Fetch public GitHub profile, repositories and public-event emails.

    Uses the unauthenticated GitHub REST API by default; when
    ``STARLING_GITHUB_KEY`` is configured server-side the token is attached
    as an ``Authorization: Bearer`` header. Extracts profile metadata,
    blog/company, organizations (profile mentions + event orgs), top public
    repos and commit author emails from public events. Indicator: username.
    Cached 1 h.
    """
    try:
        name = _username(username)
    except ValueError as exc:
        return utils.error(str(exc))
    if httpx is None:
        return utils.error("httpx is not installed; run: pip install httpx")

    key = f"github:{name.lower()}"

    def produce():
        utils.throttle("https://api.github.com/")
        user_url = f"https://api.github.com/users/{quote(name, safe='')}"
        with _github_client() as client:
            profile = _github_get(client, user_url, allow_404=True)
            if profile is None:
                return {"found": False, "login": name}
            repos_raw = _github_get(client, f"{user_url}/repos?per_page=100&type=owner")
            events_raw = _github_get(client, f"{user_url}/events/public?per_page=100")

        repos = []
        for repo in repos_raw if isinstance(repos_raw, list) else []:
            if not isinstance(repo, dict):
                continue
            try:
                stars = int(repo.get("stargazers_count") or 0)
            except (TypeError, ValueError):
                stars = 0
            repos.append({
                "name": str(repo.get("name") or ""),
                "url": str(repo.get("html_url") or ""),
                "description": utils.clean_text(repo.get("description") or "")[:200],
                "homepage": str(repo.get("homepage") or ""),
                "language": str(repo.get("language") or ""),
                "stars": stars,
            })
        repos = [r for r in repos if r["name"]]
        repos.sort(key=lambda r: (-r["stars"], r["name"].lower()))

        emails, orgs = [], []
        for event in events_raw if isinstance(events_raw, list) else []:
            if not isinstance(event, dict):
                continue
            org = event.get("org")
            if isinstance(org, dict) and org.get("login"):
                orgs.append(str(org["login"]))
            payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
            for commit in payload.get("commits", []) or []:
                if isinstance(commit, dict):
                    author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
                    email = str(author.get("email") or "").strip()
                    if "@" in email:
                        emails.append(email)
        company = str(profile.get("company") or "")
        for mention in re.split(r"[,\s]+", company):
            mention = mention.strip().lstrip("@")
            if mention:
                orgs.append(mention)

        return {
            "found": True,
            "profile": {
                field: profile.get(field)
                for field in ("login", "name", "company", "blog", "location",
                              "email", "bio", "twitter_username", "html_url",
                              "public_repos", "public_gists", "followers",
                              "following", "created_at", "type")
            },
            "repos": repos[:30],
            "repo_count": len(repos),
            "emails": utils.cap_list(utils.dedupe(emails), 25),
            "organizations": utils.cap_list(utils.dedupe(orgs), 25),
        }

    try:
        data, hit = cache.cached(key, 3600, produce)
    except Exception as exc:
        return utils.error(f"github_osint {name}: {exc}")

    if not data.get("found"):
        return capture.annotate(
            f"no public GitHub profile for '{name}'" + (" [cached]" if hit else ""),
            source_key="github_osint", outcome="not_found",
            reason_code="github_profile_absent")
    profile = data.get("profile") or {}
    lines = [f"GitHub @{profile.get('login') or name}" + (" [cached]" if hit else "")]
    for field, label in (("name", "name"), ("company", "company"), ("blog", "blog/website"),
                         ("location", "location"), ("email", "public email"),
                         ("twitter_username", "twitter"), ("bio", "bio"),
                         ("html_url", "url"), ("created_at", "created")):
        value = profile.get(field)
        if value:
            lines.append(f"- {label}: {value}")
    counts = ", ".join(
        f"{label}={profile[field]}"
        for field, label in (("public_repos", "repos"), ("followers", "followers"),
                             ("following", "following"))
        if profile.get(field) is not None
    )
    if counts:
        lines.append(f"- {counts}")
    if data.get("organizations"):
        lines.append("- organizations: " + ", ".join(data["organizations"]))
    repos = data.get("repos") or []
    if repos:
        lines.append(f"- public repositories ({data.get('repo_count', len(repos))} total, "
                     f"top {len(repos)} by stars):")
        for repo in repos:
            bits = [repo["name"]]
            if repo.get("language"):
                bits.append(repo["language"])
            if repo.get("stars"):
                bits.append(f"{repo['stars']} stars")
            line = "  - " + " · ".join(bits)
            if repo.get("url"):
                line += f" ({repo['url']})"
            if repo.get("description"):
                line += f" — {repo['description']}"
            if repo.get("homepage"):
                line += f" [homepage: {repo['homepage']}]"
            lines.append(line)
    else:
        lines.append("- public repositories: none listed")
    if data.get("emails"):
        lines.append("- commit author emails (from public events):")
        lines += [f"  - {e}" for e in data["emails"]]
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="github_osint",
        outcome="success", reason_code="github_profile")


def hibp_lookup(email: str) -> str:
    """Check an email against Have I Been Pwned breach records.

    Optional-key tool: only registered when ``STARLING_HIBP_KEY`` is
    configured server-side; the key is sent in the ``hibp-api-key`` header.
    Indicator: email address. Cached 24 h.
    """
    hibp_key = utils.secrets.get("hibp")
    if not hibp_key:
        return utils.error("hibp_lookup requires STARLING_HIBP_KEY to be "
                           "configured server-side (see .env.example)")
    try:
        addr = _email(email)
    except ValueError as exc:
        return utils.error(str(exc))
    if httpx is None:
        return utils.error("httpx is not installed; run: pip install httpx")

    key = f"hibp:{addr}"

    def produce():
        utils.throttle("https://haveibeenpwned.com/")
        headers = {"User-Agent": UA, "Accept": "application/json",
                   "hibp-api-key": hibp_key}
        with netguard.new_client(httpx, timeout=20, follow_redirects=True,
                                 headers=headers) as client:
            resp = client.get(
                "https://haveibeenpwned.com/api/v3/breachedaccount/"
                + quote(addr, safe=""))
        if resp.status_code == 404:
            return {"found": False, "breaches": []}
        if resp.status_code in (401, 403):
            raise RuntimeError(f"HIBP rejected the configured API key (HTTP {resp.status_code})")
        if resp.status_code == 429:
            raise RuntimeError("HIBP rate limited (HTTP 429); retry later")
        if resp.status_code != 200:
            raise RuntimeError(f"HIBP HTTP {resp.status_code}")
        payload = resp.json()
        breaches = []
        for item in payload if isinstance(payload, list) else []:
            if not isinstance(item, dict):
                continue
            breaches.append({
                "name": str(item.get("Name") or item.get("Title") or ""),
                "title": str(item.get("Title") or ""),
                "domain": str(item.get("Domain") or ""),
                "date": str(item.get("BreachDate") or item.get("AddedDate") or ""),
                "data_classes": utils.cap_list(
                    [str(c) for c in (item.get("DataClasses") or [])], 20),
                "description": utils.clean_text(item.get("Description") or "")[:300],
            })
        return {"found": bool(breaches), "breaches": breaches[:50]}

    try:
        data, hit = cache.cached(key, 86400, produce)
    except Exception as exc:
        return utils.error(f"hibp_lookup {addr}: {exc}")

    suffix = " [cached]" if hit else ""
    breaches = data.get("breaches") or []
    if not breaches:
        return capture.annotate(
            f"no HIBP breach records for {addr}{suffix}", source_key="hibp",
            outcome="empty", reason_code="hibp_no_breaches")
    lines = [f"HIBP breaches for {addr}: {len(breaches)}{suffix}"]
    for breach in breaches:
        label = breach.get("title") or breach.get("name") or "unknown breach"
        meta = " · ".join(part for part in (breach.get("domain"), breach.get("date")) if part)
        lines.append(f"- {label}" + (f" ({meta})" if meta else ""))
        if breach.get("data_classes"):
            lines.append(f"  - data classes: {', '.join(breach['data_classes'])}")
        if breach.get("description"):
            lines.append(f"  - {breach['description']}")
    return capture.annotate(
        utils.finalize("\n".join(lines)), source_key="hibp",
        outcome="success", reason_code="hibp_breaches")
