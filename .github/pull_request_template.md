## What & why

Briefly describe the change and the motivation.

## Verification

- [ ] `python -m unittest discover -s tests -v` passes (offline)
- [ ] `python scripts/security_check.py` passes
- [ ] `python scripts/verify_clients.py` passes (SDK and/or `--raw`)
- [ ] `ruff check .` and `mypy` are clean
- [ ] No secrets, `.env`, databases, or reports included in the diff

## Compatibility checklist

- [ ] Existing tool names/signatures/outputs unchanged, or migration noted
- [ ] New tools are atomic, capped via `utils.finalize()`, TTL-cached, and
      never cache transient failures as empty results
- [ ] No key/secret/token/password tool parameters; upstream auth uses
      headers where supported
- [ ] README catalog/configuration updated; `CHANGELOG.md` `[Unreleased]`
      entry added
- [ ] No new runtime dependency, or it is optional-at-import and pinned in
      `requirements.txt` + `pyproject.toml`
