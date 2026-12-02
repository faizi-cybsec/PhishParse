"""Tests for header mismatch and authentication result checks."""

from phishparse.headers import analyze_headers, parse_auth_results
from phishparse.parse import parse_eml_bytes


def test_matching_headers_produce_no_findings() -> None:
    raw = (
        b"From: \"Acme Support\" <support@acme.example.com>\r\n"
        b"Reply-To: support@acme.example.com\r\n"
        b"Return-Path: <support@acme.example.com>\r\n"
        b"Sender: support@acme.example.com\r\n"
        b"Received: from mx2.acme.example.com ([203.0.113.2]) by mx.dest.example.net\r\n"
        b"Received: from mail.acme.example.com ([203.0.113.1]) by mx2.acme.example.com\r\n"
        b"Authentication-Results: mx.dest.example.net; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"\r\nHello.\r\n"
    )
    msg = parse_eml_bytes(raw)
    findings = analyze_headers(msg)
    assert findings == []
    assert msg.auth.spf == "pass"
    assert msg.auth.dkim == "pass"
    assert msg.auth.dmarc == "pass"


def test_header_mismatches_flagged() -> None:
    raw = (
        b"From: \"Microsoft Support\" <help@gmail.com>\r\n"
        b"Reply-To: thief@evil.example.net\r\n"
        b"Return-Path: <bounce@other.example.org>\r\n"
        b"Sender: agent@mailer.example.org\r\n"
        b"Received: from odd-host.example.net ([203.0.113.9]) by mx.corp.example.net\r\n"
        b"\r\nBody\r\n"
    )
    msg = parse_eml_bytes(raw)
    findings = analyze_headers(msg)
    rule_ids = {f.rule_id for f in findings}
    assert "HDR-001" in rule_ids  # Microsoft display name from gmail.com
    assert "HDR-002" in rule_ids  # Reply-To mismatch
    assert "HDR-003" in rule_ids  # Return-Path mismatch
    assert "HDR-004" in rule_ids  # Sender mismatch
    assert "HDR-005" in rule_ids  # 1-hop chain
    assert "HDR-006" in rule_ids  # First hop domain mismatch


def test_auth_parsing_and_received_spf_fallback() -> None:
    raw = (
        b"From: user@example.com\r\n"
        b"Received-SPF: fail (example.com: domain does not designate IP)\r\n"
        b"\r\nBody\r\n"
    )
    msg = parse_eml_bytes(raw)
    auth = parse_auth_results(msg)
    assert auth.spf == "fail"
    assert auth.dkim == "not present"
    assert auth.dmarc == "not present"

    findings = analyze_headers(msg)
    assert any(f.rule_id == "AUTH-002" for f in findings)
