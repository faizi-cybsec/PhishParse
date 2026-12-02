# Contributing to PhishParse

Thanks for your interest in contributing. PhishParse is a small, focused tool that helps SOC L1 analysts triage phishing email faster and more consistently. Contributions that keep it small, honest, and safe are very welcome — new detection rules, clearer reports, bug fixes, and documentation improvements all count.

## Ground rules

Three principles govern every change:

1. **Zero third-party dependencies.** The runtime uses the Python standard library only, so PhishParse can run on any analyst workstation without an install battle. Development tools (pytest, pytest-cov, ruff, mypy) are pinned in the `dev` extra and in `uv.lock`; they never ship with the tool.
2. **Safety first.** Every URL, domain, IP address, and email address in any output — terminal, HTML, or JSON — must stay defanged (`hxxps://`, `example[.]com`). A change that lets a live link into a report is a security bug, not a feature, and will be rejected.
3. **Honest limits.** PhishParse is fully offline. It reads SPF, DKIM, and DMARC results from the `Authentication-Results` header and performs no live DNS or reputation lookups. Findings are heuristics that assist triage; never present them as proof, and report a missing header as `not present`, never as a failure.

## Development setup

You need Python 3.10 or newer.

```bash
git clone https://github.com/faizi-cybsec/PhishParse.git
cd PhishParse
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Using [uv](https://docs.astral.sh/uv/) instead? `uv sync --extra dev` reproduces the exact locked environment from `uv.lock`. A `Makefile` wraps the common commands: `make install`, `make test`, `make lint`.

Try the tool on the bundled samples before changing anything:

```bash
phishparse triage samples/phishing.eml   # expected: Likely phishing, 100/100
phishparse triage samples/legit.eml      # expected: Clean, 0/100
```

## Code style

Style is enforced by tooling, not taste. Ruff handles linting and formatting (configuration lives in `pyproject.toml` under `[tool.ruff]`), and mypy type-checks the package. Run `ruff format` before committing rather than hand-formatting. Broad `except` clauses in `phishparse/parse.py` and `phishparse/urls.py` are deliberate — the tool parses hostile, malformed email and must degrade to warnings instead of crashing — which is why the blind-except rules are not selected in the ruff configuration.

## Running the tests

```bash
pytest -q                                    # full suite
pytest --cov=phishparse --cov-report=term    # with coverage
```

All tests must pass, and both sample verdicts must stay exactly as documented unless your change intentionally alters scoring — say so in the pull request if it does.

## Adding a detection rule

Most valuable contributions are new rules. The pattern:

1. Decide where the check belongs: `headers.py` (header/auth alignment), `urls.py` (links and IOCs), `attachments.py` (files), or `verdict.py` (body heuristics and scoring).
2. Emit a `Finding` with a unique rule ID (for example `HDR-007`), a plain-English title, category, severity (`critical` / `high` / `medium` / `low`), confidence, the evidence (defanged), an explanation a junior analyst can learn from, a concrete "check next" step, and the MITRE ATT&CK technique where one applies (usually T1566.001 or T1566.002).
3. Add tests in the matching file under `tests/` that build a minimal email triggering the rule — and one that should not trigger it.
4. Note the rule in `CHANGELOG.md` under Unreleased.

## Sample data safety

Never commit a real email. Samples and test fixtures must use fictional domains (`example.com`, `example.org`, `example.net`) and TEST-NET IP addresses only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Real phishing samples belong on an isolated analysis machine, not in a public repository.

## Pull requests

- Branch from `main`, keep the change focused, and fill in the pull request template.
- Before pushing, run the same checks CI runs: `pytest -q`, `ruff check phishparse tests`, `ruff format --check phishparse tests`, and `mypy phishparse` (or simply `make lint` plus `make test`).
- CI runs the test suite on Python 3.10, 3.11, and 3.12, plus a lint job. A red CI blocks merging.

## Reporting bugs and vulnerabilities

Open a bug report with the command you ran and a sanitised sample that reproduces it. If you find a parser-safety or defanging issue, do **not** open a public issue — follow `SECURITY.md` and report it privately through GitHub's security advisory flow. All participation is covered by the Contributor Covenant in `CODE_OF_CONDUCT.md`.
