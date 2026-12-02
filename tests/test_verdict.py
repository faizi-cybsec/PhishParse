"""Tests for verdict rules, scoring, and sample outcomes."""

import json
import re
from pathlib import Path

from phishparse.models import Finding, Message
from phishparse.parse import parse_eml_file
from phishparse.report import render_html, render_json, render_terminal
from phishparse.verdict import compute_verdict, triage_message

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
LIVE_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def test_phishing_sample_verdict_and_no_live_urls() -> None:
    msg = parse_eml_file(SAMPLES / "phishing.eml")
    verdict, _, iocs = triage_message(msg)
    assert verdict.label == "Likely phishing"
    assert verdict.score >= 50

    rule_ids = {f.rule_id for f in verdict.findings}
    assert "HDR-001" in rule_ids
    assert "HDR-002" in rule_ids
    assert "AUTH-001" in rule_ids
    assert "URL-001" in rule_ids
    assert "URL-002" in rule_ids
    assert "URL-003" in rule_ids
    assert "ATT-001" in rule_ids

    term_out = render_terminal(msg, verdict, iocs)
    html_out = render_html(msg, verdict, iocs)
    json_out = render_json(msg, verdict, iocs)

    assert not LIVE_URL_RE.search(term_out)
    assert not LIVE_URL_RE.search(html_out)
    assert not LIVE_URL_RE.search(json_out)


def test_legit_sample_clean_verdict() -> None:
    msg = parse_eml_file(SAMPLES / "legit.eml")
    verdict, _, iocs = triage_message(msg)
    assert verdict.label == "Clean"
    assert verdict.score == 0
    assert verdict.findings == []

    term_out = render_terminal(msg, verdict, iocs)
    assert not LIVE_URL_RE.search(term_out)


def test_single_medium_finding_is_not_likely_phishing() -> None:
    msg = Message(
        filename="single_med.eml",
        from_address="user@example.com",
        from_domain="example.com",
        raw_headers={"from": ["user@example.com"]},
        text_body="Hello",
    )
    med = Finding(
        rule_id="URL-003",
        title="URL shortener link detected",
        category="url",
        severity="medium",
        confidence="medium",
        evidence="hxxps://bit[.]ly/abc",
        explanation="Shortener",
        check_next="Expand in sandbox",
    )
    verdict = compute_verdict(msg, [med])
    assert verdict.label != "Likely phishing"
    assert verdict.label == "Suspicious"
    assert verdict.score == 8


def test_json_report_schema_keys() -> None:
    msg = parse_eml_file(SAMPLES / "phishing.eml")
    verdict, _, iocs = triage_message(msg)
    data = json.loads(render_json(msg, verdict, iocs))
    for key in (
        "tool",
        "version",
        "metadata",
        "verdict",
        "headers",
        "auth",
        "iocs",
        "attachments",
        "findings",
        "shift_sentinel",
    ):
        assert key in data

    assert isinstance(data["shift_sentinel"], list)
    assert len(data["shift_sentinel"]) == len(data["findings"])
    first_alert = data["shift_sentinel"][0]
    for field in (
        "timestamp",
        "rule_name",
        "severity",
        "source_ip",
        "host",
        "user",
        "mitre_technique",
        "description",
    ):
        assert field in first_alert
