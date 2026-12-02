"""Tests for .eml parsing in phishparse.parse."""

from pathlib import Path

from phishparse.parse import parse_eml_bytes, parse_eml_file

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_parse_phishing_sample() -> None:
    msg = parse_eml_file(SAMPLES / "phishing.eml")
    assert msg.from_display == "Microsoft Support"
    assert msg.from_address == "support@micros0ft-secure.example.com"
    assert msg.from_domain == "micros0ft-secure.example.com"
    assert msg.reply_to_address == "urgent-verify@freemail-drop.example.net"
    assert msg.return_path_address == "bounce@relay-node.example.org"
    assert len(msg.received_chain) == 2
    assert "Dear Customer" in msg.text_body
    assert "<a href=" in msg.html_body
    assert len(msg.attachments) == 1
    att = msg.attachments[0]
    assert att.filename == "Invoice.pdf.exe"
    assert att.md5 == "efc01120bdf9014f470ce115fa9d1141"
    assert (
        att.sha256 == "b27959ee3ee8f0777404bcddffca15012957ab67d5b7f6b453476a9a3114ba00"
    )


def test_parse_legit_sample() -> None:
    msg = parse_eml_file(SAMPLES / "legit.eml")
    assert msg.from_display == "Acme Engineering Digest"
    assert msg.from_address == "newsletter@acme-corp.example.com"
    assert msg.reply_to_address == "newsletter@acme-corp.example.com"
    assert msg.return_path_address == "newsletter@acme-corp.example.com"
    assert len(msg.attachments) == 0
    assert "monthly summary" in msg.text_body.lower()


def test_parse_encoded_word_and_quoted_printable() -> None:
    raw = (
        b"From: =?UTF-8?B?VGVzdCBTZW5kZXI=?= <sender@example.com>\r\n"
        b"Subject: =?UTF-8?Q?Invoice_#42?=\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"Hello=20World!\r\n"
    )
    msg = parse_eml_bytes(raw, filename="encoded.eml")
    assert msg.from_display == "Test Sender"
    assert msg.subject == "Invoice #42"
    assert "Hello World!" in msg.text_body


def test_parse_empty_or_malformed_does_not_crash() -> None:
    msg = parse_eml_bytes(b"", filename="empty.eml")
    assert msg.parse_warnings
    msg2 = parse_eml_bytes(b"\xff\xfe\x00\x01not-an-email", filename="garbage.eml")
    assert msg2.filename == "garbage.eml"
