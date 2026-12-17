#!/usr/bin/env python3
# Copyright (C) 2026 drexBaxesse
# SPDX-License-Identifier: GPL-3.0-only
"""Static security self-audit for Starling (stdlib only, no network).

Scans the repository for the failure modes Starling's design promises to
avoid, and writes a Markdown + JSON report:

* hardcoded secret patterns (``sk-``, ``ghp_``, literal ``Bearer <token>``,
  generic ``key``/``secret`` assignments, high-entropy string literals),
* dangerous execution (``eval``/``exec``/``compile``, ``shell=True``,
  ``os.system``, pickle/marshal), subprocess use is reported for review
  (list-argv calls are the accepted pattern),
* unexpected outbound hosts (anything fetched that is not on the public
  sources allowlist) and non-GET outbound calls,
* MCP tool schemas that accept ``key``/``secret``/``token``/``password``
  parameters, plus a live probe that ``utils.redact_secrets`` scrubs a
  planted dummy value,
* obfuscation signals (base64 decode chains, oversized b64 blobs,
  ``chr()`` construction),
* git hygiene: ``.env``/``*.key`` must be git-ignored *and* untracked.

Usage:
    python scripts/security_check.py [--root PATH] [--out-dir PATH] [--strict]

Exit code is 1 when any FAIL finding exists (with ``--strict``, warnings
also fail). Placeholder values (``test-…``, ``dummy``, ``{env:…}``,
``<PROJECT_DIR>``, …) are exempt — that is what keeps the documented
examples in the README/tests from false-flagging, while real tokens still
fail. This script never prints a full matched secret.
"""

import argparse
import ast
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT_DEFAULT = Path(__file__).resolve().parent.parent
SELF_NAME = "security_check.py"
SKIP_DIRS = {".venv", ".git", "__pycache__", "data", "reports"}
CODE_SUFFIXES = {".py", ".sh", ".ps1", ".toml", ".yml", ".yaml"}
PLACEHOLDER_MARKERS = (
    "test-secret", "dummy", "smoke-", "example", "placeholder", "changeme",
    "change-me", "your-", "your_", "<project", "{env:", "{file:", "not-a-real",
    "fake-", "sample", "xxxx", "redacted", "...",
)

SECRET_PATTERNS = [
    ("openai-style key", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}")),
    ("github token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("literal bearer token", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("generic credential assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
        r"client[_-]?secret|password|passwd)\b\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']")),
]

ALLOWED_HOSTS = {
    "crt.sh", "ip-api.com", "internetdb.shodan.io", "api.shodan.io",
    "stat.ripe.net", "rdap.org", "gravatar.com", "api.github.com",
    "github.com", "haveibeenpwned.com", "www.virustotal.com",
    "web.archive.org", "duckduckgo.com", "gitlab.com", "www.reddit.com",
    "keybase.io", "news.ycombinator.com", "pypi.org", "www.npmjs.com",
    "hub.docker.com", "bitbucket.org", "www.instagram.com",
    "www.w3.org", "example.com", "example.org", "example.net",
}
SECRET_PARAM_MARKERS = ("secret", "password", "token", "passwd")


class Finding:
    def __init__(self, severity, category, path, line, message):
        self.severity = severity
        self.category = category
        self.path = path
        self.line = line
        self.message = message

    def as_dict(self):
        return {
            "severity": self.severity, "category": self.category,
            "file": self.path, "line": self.line, "message": self.message,
        }


def _is_placeholder(text):
    lowered = str(text).lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total)
                for count in counts.values())


def _iter_files(root):
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in CODE_SUFFIXES | {".md"}:
            if path.name == SELF_NAME:
                continue
            yield path


def _scan_text_patterns(root, findings):
    for path in _iter_files(root):
        if path.suffix.lower() == ".md":
            continue  # docs legitimately show redacted/placeholder examples
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = str(path.relative_to(root))
        for lineno, line in enumerate(lines, 1):
            for label, pattern in SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    token = match.group(0)
                    if _is_placeholder(token) or _is_placeholder(line):
                        continue
                    # f-string/header construction like: f"Bearer {token}"
                    if token.rstrip().endswith("{") or "{token" in line:
                        continue
                    findings.append(Finding(
                        "FAIL", "hardcoded-secret", rel, lineno,
                        f"possible {label} (redacted: {token[:4]}…)"))
                    break


def _call_name(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts = []
        cur = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _scan_python_ast(root, findings):
    for path in _iter_files(root):
        if path.suffix.lower() != ".py":
            continue
        rel = str(path.relative_to(root))
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError) as exc:
            findings.append(Finding("FAIL", "parse", rel, 0, f"cannot parse: {exc}"))
            continue
        chr_calls = 0
        has_b64_decode = False
        has_dynamic_exec = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
                if (len(text) >= 24 and _entropy(text) >= 4.1
                        and re.fullmatch(r"[A-Za-z0-9_\-+/=]+", text)
                        and any(ch.isdigit() for ch in text)
                        and not _is_placeholder(text)
                        and not text.startswith("STARLING_")):
                    findings.append(Finding(
                        "FAIL", "high-entropy-string", rel, node.lineno,
                        f"high-entropy string literal ({len(text)} chars, "
                        f"redacted: {text[:4]}…)"))
                if (len(text) >= 80 and _entropy(text) >= 4.5
                        and re.fullmatch(r"[A-Za-z0-9+/=]+", text)
                        and not _is_placeholder(text)):
                    findings.append(Finding(
                        "WARN", "obfuscation", rel, node.lineno,
                        "oversized base64-like blob; confirm it is benign data"))
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            line = node.lineno
            bare = name.split(".")[-1]
            if bare == "chr":
                chr_calls += 1
            if name in ("eval", "exec") or bare in ("eval", "exec") and "." not in name:
                findings.append(Finding(
                    "FAIL", "dangerous-execution", rel, line,
                    f"bare {bare}() call"))
                has_dynamic_exec = True
            elif node.func.__class__ is ast.Name and node.func.id == "compile":
                findings.append(Finding(
                    "FAIL", "obfuscation", rel, line,
                    "bare compile() call (re.compile attribute use is fine)"))
                has_dynamic_exec = True
            if name in ("os.system", "os.popen", "popen"):
                findings.append(Finding(
                    "FAIL", "dangerous-execution", rel, line,
                    f"{name}() shell execution"))
            if bare in ("loads", "load") and name.split(".")[0] in ("pickle", "marshal"):
                findings.append(Finding(
                    "FAIL", "dangerous-execution", rel, line,
                    f"{name}() unsafe deserialization"))
            if "b64decode" in name or "urlsafe_b64decode" in name:
                has_b64_decode = True
            if name.startswith("subprocess.") or name.split(".")[0] == "subprocess":
                keywords = {kw.arg: kw.value for kw in node.keywords}
                shell = keywords.get("shell")
                if isinstance(shell, ast.Constant) and shell.value is True:
                    findings.append(Finding(
                        "FAIL", "dangerous-execution", rel, line,
                        "subprocess call with shell=True"))
                else:
                    severity = "WARN"
                    findings.append(Finding(
                        severity, "subprocess-review", rel, line,
                        "subprocess invocation — confirm argv is a fixed list "
                        "and input is validated (list-argv pattern expected)"))
            if re.search(r"\.(post|put|patch|delete)\b", name) and "httpx" in name:
                findings.append(Finding(
                    "WARN", "outbound-network", rel, line,
                    f"non-GET outbound call {name}() — confirm destination"))
        if chr_calls > 5:
            findings.append(Finding(
                "WARN", "obfuscation", rel, 0,
                f"{chr_calls} chr() calls — possible string construction"))
        if has_b64_decode and has_dynamic_exec:
            findings.append(Finding(
                "FAIL", "obfuscation", rel, 0,
                "base64 decode combined with dynamic execution in one file"))


def _scan_network_hosts(root, findings):
    url_re = re.compile(r"https?://([A-Za-z0-9.-]+)")
    seen = set()
    for path in _iter_files(root):
        if path.suffix.lower() == ".md":
            continue
        rel = str(path.relative_to(root))
        if rel.startswith("tests/"):
            continue  # synthetic SSRF fixtures (127.0.0.1, *.example, ...)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for host in url_re.findall(line):
                host = host.lower().rstrip(".")
                if host in ALLOWED_HOSTS or (rel, host) in seen:
                    continue
                seen.add((rel, host))
                findings.append(Finding(
                    "WARN", "outbound-network", rel, lineno,
                    f"outbound host not on the public-source allowlist: {host}"))


def _secret_like_params(params):
    bad = []
    for param in params:
        lowered = str(param).lower()
        if (lowered == "key" or lowered.endswith("_key")
                or any(marker in lowered for marker in SECRET_PARAM_MARKERS)):
            bad.append(str(param))
    return bad


def _scan_tool_schemas(root, findings):
    # Live check first: import the real catalog exactly as clients see it.
    sys.path.insert(0, str(root))
    dummy = "security-check-dummy-secret-value"
    previous = os.environ.get("STARLING_SHODAN_KEY")
    try:
        import server as starling_server
        import utils as starling_utils

        for name, func, _desc in starling_server.TOOLS:
            try:
                params = list(__import__("inspect").signature(func).parameters)
            except (TypeError, ValueError):
                continue
            bad = _secret_like_params(params)
            if bad:
                findings.append(Finding(
                    "FAIL", "mcp-schema", "server.py", 0,
                    f"tool {name} accepts secret-like parameter(s): {bad}"))
        os.environ["STARLING_SHODAN_KEY"] = dummy
        try:
            probe = starling_utils.redact_secrets(f"probe {dummy} probe")
            if dummy in probe:
                findings.append(Finding(
                    "FAIL", "mcp-schema", "utils.py", 0,
                    "redact_secrets() failed to scrub a configured secret"))
        finally:
            if previous is None:
                os.environ.pop("STARLING_SHODAN_KEY", None)
            else:
                os.environ["STARLING_SHODAN_KEY"] = previous
        return
    except Exception as exc:  # fall through to the static check
        static_error = str(exc)[:160]
    finally:
        if str(root) in sys.path:
            sys.path.remove(str(root))

    # Static fallback: any function parameter named like a credential.
    param_re = re.compile(r"def\s+\w+\(([^)]*)\)", re.S)
    for path in [root / "server.py", root / "correlation.py"]:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in param_re.finditer(text):
            params = [p.split(":")[0].split("=")[0].strip()
                      for p in match.group(1).split(",")]
            bad = _secret_like_params([p for p in params if p and p != "self"])
            if bad:
                findings.append(Finding(
                    "FAIL", "mcp-schema", str(path.relative_to(root)), 0,
                    f"function accepts secret-like parameter(s): {bad} "
                    f"(live import also failed: {static_error})"))
                return
    findings.append(Finding(
        "WARN", "mcp-schema", "server.py", 0,
        "could not import live tool catalog for schema check"))


def _scan_git_hygiene(root, findings):
    ignore_path = root / ".gitignore"
    ignore_text = ""
    if ignore_path.is_file():
        ignore_text = ignore_path.read_text(encoding="utf-8", errors="replace")
    lines = {line.strip() for line in ignore_text.splitlines()}
    for required in (".env", "*.key"):
        if required not in lines:
            findings.append(Finding(
                "FAIL", "git-hygiene", ".gitignore", 0,
                f".gitignore does not contain required pattern {required!r}"))
    env_example = root / ".env.example"
    if env_example.is_file():
        for lineno, line in enumerate(
                env_example.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            _key, _, value = stripped.partition("=")
            if value.strip():
                findings.append(Finding(
                    "WARN", "git-hygiene", ".env.example", lineno,
                    ".env.example contains a non-blank value; placeholders only"))
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        findings.append(Finding(
            "WARN", "git-hygiene", ".gitignore", 0,
            "git unavailable; could not verify untracked secrets"))
        return
    if proc.returncode != 0:
        findings.append(Finding(
            "WARN", "git-hygiene", ".gitignore", 0,
            "git ls-files failed; could not verify untracked secrets"))
        return
    for tracked in proc.stdout.splitlines():
        name = tracked.strip()
        base = os.path.basename(name)
        if (base.startswith(".env") and base != ".env.example") or base.endswith(".key") \
                or name.startswith("secrets/"):
            findings.append(Finding(
                "FAIL", "git-hygiene", name, 0,
                "secret material is tracked by git"))


def run_checks(root):
    findings = []
    _scan_text_patterns(root, findings)
    _scan_python_ast(root, findings)
    _scan_network_hosts(root, findings)
    _scan_tool_schemas(root, findings)
    _scan_git_hygiene(root, findings)
    order = {"FAIL": 0, "WARN": 1}
    findings.sort(key=lambda f: (order.get(f.severity, 2), f.path, f.line))
    return findings


def render_markdown(findings, root):
    fails = [f for f in findings if f.severity == "FAIL"]
    warns = [f for f in findings if f.severity == "WARN"]
    lines = [
        "# Starling security self-audit",
        "",
        f"- root: `{root}`",
        f"- result: **{'FAIL' if fails else 'PASS'}** "
        f"({len(fails)} fail, {len(warns)} warn)",
        "",
    ]
    if not findings:
        lines.append("No findings.")
    for finding in findings:
        lines.append(
            f"- [{finding.severity}] `{finding.category}` "
            f"`{finding.path}:{finding.line}` — {finding.message}")
    lines += [
        "",
        "_Generated by `scripts/security_check.py`. Matched secret material "
        "is never printed in full._",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(ROOT_DEFAULT),
                        help="repository root to scan (default: parent of scripts/)")
    parser.add_argument("--out-dir", default=".",
                        help="directory for security-report.md/.json (default: cwd)")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as failures")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    findings = run_checks(root)
    fails = [f for f in findings if f.severity == "FAIL"]
    warns = [f for f in findings if f.severity == "WARN"]

    (out_dir / "security-report.json").write_text(json.dumps({
        "root": str(root),
        "result": "FAIL" if fails else "PASS",
        "failures": len(fails), "warnings": len(warns),
        "findings": [f.as_dict() for f in findings],
    }, indent=2) + "\n", encoding="utf-8")
    (out_dir / "security-report.md").write_text(
        render_markdown(findings, root), encoding="utf-8")

    for finding in findings:
        print(f"[{finding.severity}] {finding.category} "
              f"{finding.path}:{finding.line} — {finding.message}")
    print(f"security_check: {'FAIL' if fails else 'PASS'} "
          f"({len(fails)} fail, {len(warns)} warn); "
          f"reports in {out_dir}/security-report.{{md,json}}")
    if fails or (args.strict and warns):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
