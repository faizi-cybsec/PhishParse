"""Tests for attachment hashing, risky extensions, and ZIP inspection."""

import base64
import io
import zipfile

from phishparse.attachments import analyze_attachments
from phishparse.parse import parse_eml_bytes


def _make_eml_with_attachment(filename: str, content: bytes) -> bytes:
    b64 = base64.b64encode(content).decode("ascii")
    return (
        b"From: sender@example.com\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="B1"\r\n\r\n'
        b"--B1\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n"
        b"--B1\r\n"
        + f'Content-Type: application/octet-stream; name="{filename}"\r\n'.encode(
            "ascii"
        )
        + f'Content-Disposition: attachment; filename="{filename}"\r\n'.encode("ascii")
        + b"Content-Transfer-Encoding: base64\r\n\r\n"
        + b64.encode("ascii")
        + b"\r\n--B1--\r\n"
    )


def test_double_extension_flagged_critical() -> None:
    raw = _make_eml_with_attachment("invoice.pdf.exe", b"MZ-fake")
    msg = parse_eml_bytes(raw)
    findings = analyze_attachments(msg)
    assert any(f.rule_id == "ATT-001" and f.severity == "critical" for f in findings)


def test_executable_extension_flagged_high() -> None:
    raw = _make_eml_with_attachment("payload.ps1", b"Write-Host 'test'")
    msg = parse_eml_bytes(raw)
    findings = analyze_attachments(msg)
    assert any(f.rule_id == "ATT-002" and f.severity == "high" for f in findings)


def test_zip_with_executable_inside_flagged() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "hi")
        zf.writestr("runner.vbs", "msgbox 1")
    raw = _make_eml_with_attachment("docs.zip", buf.getvalue())
    msg = parse_eml_bytes(raw)
    findings = analyze_attachments(msg)
    assert any(f.rule_id == "ATT-004" and f.severity == "critical" for f in findings)
