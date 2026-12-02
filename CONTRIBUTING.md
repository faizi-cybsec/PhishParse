# Contributing to PhishParse

Thanks for your interest. PhishParse is a small, focused tool — contributions that keep it that way are welcome.

## Ground rules

- **Zero third-party dependencies.** The runtime uses the Python standard library only. Dev tools (pytest, ruff, mypy) live in the `dev` extra.
- **Safety first:** every URL, domain, IP and email address in any output must stay defanged. A change that lets a live link into a report is a bug, not a feature.
- **Honest limits:** PhishParse performs no live DNS or reputation lookups. Findings are heuristics that assist triage — never present them as proof.

## Development setup

```bash
git clone https://github.com/faizi-cybsec/PhishParse.git
cd PhishParse
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
pytest -q
ruff check phishparse tests
ruff format --check phishparse tests
mypy phishparse
```

All four must pass. Add tests for new detection rules, and include a sample-based check when a rule changes a sample verdict.

## Sample data

Never commit a real email. Samples must use fictional domains (`example.com` / `.org` / `.net`) and TEST-NET IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) only.
