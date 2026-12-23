# Contributing to Starling

Thanks for helping improve Starling. Security issues go through
[SECURITY.md](SECURITY.md) (private reporting), not public issues.

## Setup

```bash
git clone https://github.com/drexBaxesse/starling.git starling
cd starling
./install.sh            # or .\install.ps1 on Windows
. .venv/bin/activate
pip install coverage ruff mypy   # dev-only tooling used by CI
```

No API keys are needed for development or testing.

## Before opening a PR

```bash
.venv/bin/python -m unittest discover -s tests -v   # offline suite
.venv/bin/python scripts/security_check.py --strict # static audit (exit 0 with approved baseline)
.venv/bin/python scripts/verify_clients.py          # live stdio smoke check
.venv/bin/ruff check .
.venv/bin/mypy
```

All of the above must pass. CI repeats them on Python 3.10/3.11/3.12.

## Style & architecture rules (please keep them)

- **Atomic tools.** One tool = one indicator = one source. No monolithic
  scans, no hidden chaining; the model decides the next call.
- **Output discipline.** Every tool response goes through
  `utils.finalize()` (sanitize → redact → `STARLING_MAX_CHARS` cap).
  Errors are short `[error]` strings, never tracebacks.
- **Negative evidence.** Definitive empties (NXDOMAIN, empty 200) may be
  cached; timeouts/SERVFAIL/upstream 404-5xx are errors and must **not** be
  cached as \"nothing exists\".
- **SSRF.** Any new URL fetch must validate scheme/host/resolution like
  `modules/web_osint.py` does (including redirect re-validation) and cap
  body size.
- **Secrets.** Never accept keys as tool parameters; never print/cache a
  secret value; prefer header auth; keep `.env`/`*.key` out of git. New
  keyed tools must be registered only when their key is configured.
- **Dependencies stay optional.** New libraries must be import-guarded with
  a graceful `[error]` fallback (see the `httpx`/`dns`/`whois` pattern) and
  pinned in `requirements.txt` + `pyproject.toml`. No new runtime
  dependency without a clear justification.
- **Offline tests.** Tests fake HTTP/DNS/subprocess (`tests/test_starling.py`
  shows the fakes). Never make the suite touch the network. Cover new tools'
  success, error semantics, and rejection paths.
- **Lint/format.** Ruff config lives in `pyproject.toml`
  (line length 100, E4/E7/E9/F). Run `ruff check .` — keep it clean.
  `mypy` runs gradual mode; annotate new code where practical.
- **Docs.** New tools/prompts/env vars go in the README catalog tables and
  `CHANGELOG.md` (`[Unreleased]` section) in the same PR.

## Issues

Use the bug-report / feature-request templates. For bugs include: OS,
Python version, MCP client (OpenCode / Claude Code / Codex CLI / local
host) and how Starling was launched, minimal reproduction, and **redacted**
logs — never paste API keys, `.env` contents, databases, or unredacted
reports.
