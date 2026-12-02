# Changelog

All notable changes to PhishParse are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, CHANGELOG.md.
- GitHub issue and pull request templates; Dependabot for Actions and pip.
- README badges (CI, release, Python, license) and a sample HTML report screenshot (`docs/report.png`).
- Makefile, `.python-version`, `.env.example` (no variables required — zero-config by design), `uv.lock`.
- `dev` extra (pytest, pytest-cov, ruff, mypy) and ruff/mypy configuration in pyproject.toml.

### Changed
- CI: actions bumped to checkout@v7 / setup-python@v7; new lint job (ruff check, ruff format --check, mypy); tests report coverage.
- Codebase formatted with ruff; two nested conditions merged; one mypy type fix in the parser fallback. No behaviour change — all sample verdicts identical.

## [1.0.0] - 2026-12-02

### Added
- `phishparse triage <file.eml>` CLI: offline phishing email triage with a 0–100 risk score and Likely phishing / Suspicious / Clean / Inconclusive verdicts.
- Header analysis: From / Reply-To / Return-Path / Sender mismatches, display-name brand spoofing, Received-chain checks.
- SPF / DKIM / DMARC read from the `Authentication-Results` header (no live DNS lookups).
- IOC extraction with mandatory defanging (`hxxps://`, `example[.]com`) across terminal, HTML and JSON output — no live URL in any report.
- Attachment MD5 / SHA-256 hashing with double-extension and risky-extension flags, plus ZIP inspection.
- MITRE ATT&CK T1566 mapping and a "check next" step on every finding.
- JSON report with a ShiftSentinel-shaped alert list for shift handovers.
- `--fail-on` exit codes for CI and scripting; `--show-body` opt-in.
- Sample emails: `samples/phishing.eml` (Likely phishing, 100/100) and `samples/legit.eml` (Clean, 0/100).
- 20-test pytest suite; CI on Python 3.10 / 3.11 / 3.12 with ruff and mypy.
