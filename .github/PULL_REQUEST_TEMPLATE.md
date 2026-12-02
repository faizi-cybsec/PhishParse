## What this changes

Briefly describe the change and why.

## Checklist

- [ ] `pytest -q` passes
- [ ] `ruff check phishparse tests` and `ruff format --check phishparse tests` pass
- [ ] `mypy phishparse` passes
- [ ] No new third-party runtime dependencies (standard library only)
- [ ] All URLs / domains / IPs in output remain defanged
- [ ] New or changed detection rules have tests, and sample verdicts are unchanged unless intended
- [ ] Sample data uses fictional domains and TEST-NET IPs only
- [ ] CHANGELOG.md updated under Unreleased
