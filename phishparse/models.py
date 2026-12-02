"""Core data models for PhishParse."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReceivedHop:
    """Represents a single SMTP Received header hop."""

    raw: str
    from_domain: str = ""
    by_domain: str = ""
    source_ip: str = ""


@dataclass
class AuthResults:
    """Authentication verdict summary read from message headers."""

    spf: str = "not present"
    dkim: str = "not present"
    dmarc: str = "not present"
    raw_headers: list[str] = field(default_factory=list)


@dataclass
class AttachmentInfo:
    """Metadata and cryptographic hashes for an email attachment."""

    filename: str
    size: int
    mime_type: str
    md5: str
    sha256: str
    data: bytes = field(default=b"", repr=False)
    archive_entries: list[str] = field(default_factory=list)
    is_encrypted_archive: bool = False


@dataclass
class ExtractedURL:
    """A URL extracted from the message body or headers."""

    raw: str
    defanged: str
    domain: str
    source: str
    is_ip_literal: bool = False
    is_shortener: bool = False
    is_punycode: bool = False
    lookalike_brand: str | None = None
    link_text: str | None = None


@dataclass
class IOCSummary:
    """Defanged indicators of compromise extracted from the message."""

    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)


@dataclass
class Message:
    """Normalised representation of a parsed .eml file."""

    filename: str
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_display: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    return_path_address: str = ""
    return_path_domain: str = ""
    sender_address: str = ""
    sender_domain: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    received_chain: list[ReceivedHop] = field(default_factory=list)
    auth: AuthResults = field(default_factory=AuthResults)
    raw_headers: dict[str, list[str]] = field(default_factory=dict)
    text_body: str = ""
    html_body: str = ""
    attachments: list[AttachmentInfo] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """A single triage finding with severity, evidence, and next step."""

    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    evidence: str
    explanation: str
    check_next: str
    mitre_technique: str | None = None


@dataclass
class Verdict:
    """Overall triage verdict, risk score, and collected findings."""

    label: str
    score: int
    reasons: list[str] = field(default_factory=list)
    clean_note: str = ""
    findings: list[Finding] = field(default_factory=list)
