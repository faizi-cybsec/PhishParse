"""Tests for URL/domain/IP extraction, defanging, and lookalike checks."""

from phishparse.parse import parse_eml_bytes
from phishparse.urls import defang_domain, defang_ip, defang_url, extract_urls_and_iocs


def test_defang_helpers() -> None:
    assert defang_url("https://example.com/login") == "hxxps://example[.]com/login"
    assert defang_url("http://203.0.113.45/a") == "hxxp://203[.]0[.]113[.]45/a"
    assert defang_domain("sub.example.com") == "sub[.]example[.]com"
    assert defang_ip("203.0.113.45") == "203[.]0[.]113[.]45"


def test_link_text_mismatch_shortener_ip_and_lookalike() -> None:
    raw = (
        b"From: alerts@micros0ft-secure.example.com\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<p>Visit <a href="https://micros0ft-secure.example.com/auth">https://login.microsoft.com</a></p>'
        b'<p>Short: <a href="https://bit.ly/demo123">click</a></p>'
        b'<p>IP: <a href="http://203.0.113.45/login">portal</a></p>'
        b"<p>Contact helpdesk@micros0ft-secure.example.com</p>"
    )
    msg = parse_eml_bytes(raw)
    urls, iocs, findings = extract_urls_and_iocs(msg)
    rule_ids = {f.rule_id for f in findings}

    assert "URL-001" in rule_ids  # link-text mismatch
    assert "URL-002" in rule_ids  # IP-literal
    assert "URL-003" in rule_ids  # shortener
    assert "URL-005" in rule_ids  # lookalike for microsoft
    assert len(urls) == 3

    for u in iocs.urls:
        assert "http://" not in u and "https://" not in u
    assert "203[.]0[.]113[.]45" in iocs.ips
    assert "helpdesk[@]micros0ft-secure[.]example[.]com" in iocs.emails
