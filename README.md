# PhishParse

[![CI](https://github.com/faizi-cybsec/PhishParse/actions/workflows/ci.yml/badge.svg)](https://github.com/faizi-cybsec/PhishParse/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/faizi-cybsec/PhishParse)](https://github.com/faizi-cybsec/PhishParse/releases)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![RepoGrade](https://www.repo-grade.com/api/badge/faizi-cybsec/phishparse)](https://www.repo-grade.com/report/faizi-cybsec/phishparse)

**Feed it an `.eml`, get a triage verdict — before the user clicks.**

PhishParse is an offline, zero-dependency phishing email triage tool built for SOC L1 analysts. Phishing is the #1 L1 queue, yet analysts still triage it by hand — pasting headers into web tools, copying URLs one by one, and eyeballing sender mismatches. PhishParse parses a saved `.eml` file using Python's standard library and outputs a structured verdict, defanged IOCs, MITRE ATT&CK mappings, and concrete "check next" steps in under a second.

*Motivation:* Built after completing the TryHackMe SOC Simulator scenario **"Introduction to Phishing"** (Nov 28, 2026 — 305 points, 100% true-positive rate) to turn that manual L1 triage workflow into a fast, repeatable CLI tool.

---

## Install

Requires **Python 3.10+** and has **zero third-party dependencies**.

```bash
git clone https://github.com/faizi-cybsec/PhishParse.git
cd PhishParse
pip install -e .
```

## Quick Start

```bash
# Triage the hostile sample (expected verdict: Likely phishing)
phishparse triage samples/phishing.eml

# Triage the legitimate newsletter sample (expected verdict: Clean)
phishparse triage samples/legit.eml

# Export a self-contained dark-theme HTML report or JSON report
phishparse triage samples/phishing.eml --format html --output report.html
phishparse triage samples/phishing.eml --format json --output report.json
```

**Sample attachment hashes (`samples/phishing.eml` -> `Invoice.pdf.exe`):**
- MD5: `efc01120bdf9014f470ce115fa9d1141`
- SHA-256: `b27959ee3ee8f0777404bcddffca15012957ab67d5b7f6b453476a9a3114ba00`

CI / scripting flags:
- `--fail-on suspicious` (or `likely-phishing`) exits with code `1` when the verdict meets or exceeds that level.
- `--show-body` (opt-in) prints the defanged plain-text body; bodies are hidden by default.

---

## Sample Report

![PhishParse HTML triage report](docs/report.png)

*The HTML report for `samples/phishing.eml` — **Likely phishing, 100/100**: the `Invoice.pdf.exe` double-extension attachment (critical), SPF/DMARC failures, Reply-To and Return-Path mismatches, a link-text mismatch and an IP-literal URL — every IOC defanged, every finding with a "check next" step.*

---

## How to Save a Real `.eml` File

- **Gmail (web):** Open the email -> click the **three-dot menu** (`⋮`) at the top-right of the message -> select **Show original** -> click **Download Original** (saves as `.eml`).
- **Outlook (web / New Outlook):** Open the email -> click the **three-dot menu** (`...`) -> **Download** (or **View** -> **Download message**), which saves a `.eml` file.
- **Outlook (Classic Desktop):** Drag and drop the email onto your Desktop, or open it and choose **File -> Save As** (if saved as `.msg`, export via **Forward as Attachment** or an `.eml` export).

---

## What It Checks

1. **Headers:** Parses `From` (display name vs. address), `Reply-To`, `Return-Path`, `Sender`, `Message-ID`, and `Received` hop chain; flags display-name brand spoofing, Reply-To/Return-Path/Sender mismatches, 1-hop chains, and first-hop domain mismatches.
2. **Authentication:** Reads `Authentication-Results` (and `Received-SPF` fallback) for `SPF`, `DKIM`, and `DMARC` (`pass`, `fail`, `softfail`, `neutral`, `none`, or `not present`).
3. **URLs, Domains & IPs:** Extracts URLs from plain text, HTML (`<a href>`, `<img src>`, `<form action>`), and headers; detects HTML link-text mismatches, IP-literal URLs, URL shorteners (`data/shorteners.json`), punycode/non-ASCII domains, and 1-edit brand lookalikes (`data/brands.json`, a small non-exhaustive list of common tech brands).
4. **Attachments:** Computes MD5 and SHA-256 in memory without writing to disk; flags double extensions (e.g. `.pdf.exe`), risky executable/script extensions, password-protected `.zip` archives, and `.zip` archives containing executables/scripts.
5. **Body Signals:** Lightweight heuristics for urgency/threat phrases, credential-harvesting requests, generic greetings, and mismatched branding.

---

## Verdict Model & Honest Limits

- **Scoring (0–100):** Starts at `0`, adds per finding (`critical` +30, `high` +18, `medium` +8, `low` +2), capped at `100`.
- **Verdict rules** (driven by finding severity/combinations, not score alone):
  - **Likely phishing:** any `critical` finding, or `>= 2` `high` findings, or `SPF/DMARC fail` + header mismatch.
  - **Suspicious:** any `high` finding, or medium findings present.
  - **Clean:** no finding above `low`, and auth passed or absent with matching headers.
  - **Inconclusive:** message too malformed/incomplete to judge.
- **Limits:** PhishParse is **100% offline**. It reads `Authentication-Results` headers as written and performs **no live DNS lookups or reputation queries** — a missing header is reported as `not present`, never `failed`. Findings are heuristics to assist triage; a human analyst always confirms the verdict.
- **Safety:** Every URL, domain, IP, and email in all outputs is **defanged** (`hxxps://`, `example[.]com`, `1[.]2[.]3[.]4`). Never re-fang or visit extracted links from an analyst workstation.

---

## Reports & JSON Schema

- **Terminal:** Verdict banner, header/auth table, defanged IOCs, and severity-grouped findings with MITRE ATT&CK tags and "check next" steps.
- **HTML:** Single self-contained dark-theme file with inline CSS and no external assets.
- **JSON:** Top-level keys: `tool`, `version`, `metadata`, `verdict`, `headers`, `auth`, `iocs`, `attachments`, `findings`, and `shift_sentinel` (flat alert list with `timestamp`, `rule_name`, `severity`, `source_ip`, `host`, `user`, `mitre_technique`, `description`).

---

## Project Structure

```text
PhishParse/
├── pyproject.toml
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE
├── Makefile
├── uv.lock
├── docs/
│   └── report.png
├── phishparse/
│   ├── __init__.py
│   ├── cli.py
│   ├── parse.py
│   ├── headers.py
│   ├── urls.py
│   ├── attachments.py
│   ├── verdict.py
│   ├── models.py
│   ├── report.py
│   └── data/
│       ├── shorteners.json
│       └── brands.json
├── samples/
│   ├── phishing.eml
│   └── legit.eml
└── tests/
```

## Testing

```bash
pytest -v
```

## License

MIT License — Copyright (c) 2026 Faizan Ahmed.

## Author

**Faizan Ahmed** — BS Cyber Security student, Superior University  
GitHub: [https://github.com/faizi-cybsec](https://github.com/faizi-cybsec)  
LinkedIn: [https://www.linkedin.com/in/faizi-cybsec/](https://www.linkedin.com/in/faizi-cybsec/)
