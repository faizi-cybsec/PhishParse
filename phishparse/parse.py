"""EML parser built exclusively on Python's standard library."""

from __future__ import annotations

import email
import email.header
import email.message
import email.parser
import email.policy
import email.utils
import hashlib
import io
import re
import zipfile
from pathlib import Path

from phishparse.models import AttachmentInfo, AuthResults, Message, ReceivedHop

_RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s\(\);]+)", re.IGNORECASE)
_RECEIVED_BY_RE = re.compile(r"\bby\s+([^\s\(\);]+)", re.IGNORECASE)
_RECEIVED_IP_RE = re.compile(r"[\[\(]((?:IPv6:)?[0-9a-fA-F:\.]{3,45})[\]\)]")


def _extract_domain(addr: str) -> str:
    """Return the lowercased domain part of an email address."""
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(">").lower()


def _safe_header_str(raw_val: object) -> str:
    """Decode an email header value safely, handling encoded words."""
    if raw_val is None:
        return ""
    text = str(raw_val)
    if "=?" in text:
        try:
            parts = email.header.decode_header(text)
            decoded: list[str] = []
            for chunk, charset in parts:
                if isinstance(chunk, bytes):
                    decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
                else:
                    decoded.append(chunk)
            return "".join(decoded).strip()
        except Exception:
            return text.strip()
    return text.strip()


def _parse_address_field(raw_val: str) -> tuple[str, str, str]:
    """Return (display_name, address, domain) from a header value."""
    if not raw_val:
        return "", "", ""
    display, addr = email.utils.parseaddr(raw_val)
    display = _safe_header_str(display)
    addr = addr.strip().lower()
    domain = _extract_domain(addr)
    return display, addr, domain


def _parse_received_hop(raw: str) -> ReceivedHop:
    """Extract originating domain, receiving domain, and IP from a Received line."""
    from_match = _RECEIVED_FROM_RE.search(raw)
    by_match = _RECEIVED_BY_RE.search(raw)
    ip_match = _RECEIVED_IP_RE.search(raw)

    from_domain = from_match.group(1).strip("[]()").lower() if from_match else ""
    by_domain = by_match.group(1).strip("[]()").lower() if by_match else ""
    source_ip = ""
    if ip_match:
        candidate = ip_match.group(1)
        if candidate.lower().startswith("ipv6:"):
            candidate = candidate[5:]
        if "." in candidate or ":" in candidate:
            source_ip = candidate

    return ReceivedHop(
        raw=raw,
        from_domain=from_domain,
        by_domain=by_domain,
        source_ip=source_ip,
    )


def _decode_part_bytes(part: email.message.Message, warnings: list[str]) -> bytes:
    """Decode a MIME part payload to bytes without raising on bad encoding."""
    try:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload
    except Exception as exc:
        warnings.append(f"Failed to decode MIME payload: {exc}")

    raw_payload = part.get_payload(decode=False)
    if isinstance(raw_payload, str):
        return raw_payload.encode("utf-8", errors="replace")
    return b""


def _decode_text_bytes(data: bytes, charset: str | None) -> str:
    """Decode text bytes with graceful charset fallbacks."""
    for enc in [charset, "utf-8", "latin-1"]:
        if not enc:
            continue
        try:
            return data.decode(enc, errors="replace")
        except LookupError:
            continue
    return data.decode("utf-8", errors="replace")


def _inspect_zip_bytes(data: bytes, warnings: list[str]) -> tuple[list[str], bool]:
    """List filenames inside a ZIP archive in memory without extracting."""
    entries: list[str] = []
    encrypted = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                entries.append(info.filename)
                if info.flag_bits & 0x1:
                    encrypted = True
    except zipfile.BadZipFile:
        warnings.append("Archive attachment is not a valid ZIP file or is corrupted.")
    except Exception as exc:
        warnings.append(f"Could not inspect ZIP archive listing: {exc}")
    return entries, encrypted


def parse_eml_bytes(raw_bytes: bytes, filename: str = "<memory>") -> Message:
    """Parse raw .eml bytes into a normalised Message object."""
    warnings: list[str] = []
    if not raw_bytes or not raw_bytes.strip():
        warnings.append("Input .eml file is empty.")
        return Message(filename=filename, parse_warnings=warnings)

    msg: email.message.Message
    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            raw_bytes
        )
    except Exception as exc:
        warnings.append(
            f"Primary email parser failed ({exc}); falling back to compat32."
        )
        try:
            msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(
                raw_bytes
            )
        except Exception as exc2:
            warnings.append(f"Fallback email parser failed: {exc2}")
            return Message(filename=filename, parse_warnings=warnings)

    raw_headers: dict[str, list[str]] = {}
    for key, val in msg.raw_items():
        lower_key = key.lower()
        raw_headers.setdefault(lower_key, []).append(_safe_header_str(val))

    from_display, from_addr, from_dom = _parse_address_field(
        _safe_header_str(msg.get("From"))
    )
    rt_display, rt_addr, rt_dom = _parse_address_field(
        _safe_header_str(msg.get("Reply-To"))
    )
    _, rp_addr, rp_dom = _parse_address_field(_safe_header_str(msg.get("Return-Path")))
    _, snd_addr, snd_dom = _parse_address_field(_safe_header_str(msg.get("Sender")))

    subject = _safe_header_str(msg.get("Subject"))
    date_str = _safe_header_str(msg.get("Date"))
    message_id = _safe_header_str(msg.get("Message-ID"))

    # Received headers are ordered newest-first in RFC 5322; reverse to chronological order.
    received_raw = raw_headers.get("received", [])
    received_chain = [_parse_received_hop(r) for r in reversed(received_raw)]

    auth_raw = raw_headers.get("authentication-results", []) + raw_headers.get(
        "received-spf", []
    )
    auth = AuthResults(raw_headers=auth_raw)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        content_type = (part.get_content_type() or "application/octet-stream").lower()
        disposition = (part.get_content_disposition() or "").lower()
        part_filename = _safe_header_str(part.get_filename())

        is_attachment = disposition == "attachment" or bool(part_filename)
        if is_attachment:
            data = _decode_part_bytes(part, warnings)
            fname = part_filename or "unnamed_attachment"
            md5_hex = hashlib.md5(data).hexdigest()
            sha256_hex = hashlib.sha256(data).hexdigest()
            archive_entries: list[str] = []
            is_encrypted = False
            if fname.lower().endswith(".zip") or content_type == "application/zip":
                archive_entries, is_encrypted = _inspect_zip_bytes(data, warnings)

            attachments.append(
                AttachmentInfo(
                    filename=fname,
                    size=len(data),
                    mime_type=content_type,
                    md5=md5_hex,
                    sha256=sha256_hex,
                    data=data,
                    archive_entries=archive_entries,
                    is_encrypted_archive=is_encrypted,
                )
            )
            continue

        data = _decode_part_bytes(part, warnings)
        charset = part.get_content_charset()
        decoded_text = _decode_text_bytes(data, charset)
        if content_type == "text/plain":
            text_parts.append(decoded_text)
        elif content_type == "text/html":
            html_parts.append(decoded_text)
        elif not text_parts and content_type.startswith("text/"):
            text_parts.append(decoded_text)

    if not raw_headers:
        warnings.append("No headers were found in the message.")

    return Message(
        filename=filename,
        from_display=from_display,
        from_address=from_addr,
        from_domain=from_dom,
        reply_to_display=rt_display,
        reply_to_address=rt_addr,
        reply_to_domain=rt_dom,
        return_path_address=rp_addr,
        return_path_domain=rp_dom,
        sender_address=snd_addr,
        sender_domain=snd_dom,
        subject=subject,
        date=date_str,
        message_id=message_id,
        received_chain=received_chain,
        auth=auth,
        raw_headers=raw_headers,
        text_body="\n".join(text_parts),
        html_body="\n".join(html_parts),
        attachments=attachments,
        parse_warnings=warnings,
    )


def parse_eml_file(path: str | Path) -> Message:
    """Read and parse an .eml file from disk."""
    p = Path(path)
    raw_bytes = p.read_bytes()
    return parse_eml_bytes(raw_bytes, filename=p.name)
