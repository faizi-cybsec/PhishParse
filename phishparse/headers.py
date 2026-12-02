"""Header mismatch and email authentication (SPF/DKIM/DMARC) checks."""

from __future__ import annotations

import re

from phishparse.models import AuthResults, Finding, Message
from phishparse.urls import (
    BRANDS,
    defang_domain,
    defang_email,
    is_official_brand_domain,
)

_AUTH_MECH_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)
_RECEIVED_SPF_RE = re.compile(
    r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)
_DISPLAY_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def parse_auth_results(msg: Message) -> AuthResults:
    """Populate SPF, DKIM, and DMARC statuses from message headers only."""
    spf = "not present"
    dkim = "not present"
    dmarc = "not present"

    for hdr in msg.raw_headers.get("authentication-results", []):
        for match in _AUTH_MECH_RE.finditer(hdr):
            mech = match.group(1).lower()
            status = match.group(2).lower()
            if mech == "spf" and spf == "not present":
                spf = status
            elif mech == "dkim" and dkim == "not present":
                dkim = status
            elif mech == "dmarc" and dmarc == "not present":
                dmarc = status

    if spf == "not present":
        for hdr in msg.raw_headers.get("received-spf", []):
            m = _RECEIVED_SPF_RE.search(hdr)
            if m:
                spf = m.group(1).lower()
                break

    msg.auth = AuthResults(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        raw_headers=msg.auth.raw_headers,
    )
    return msg.auth


def _domains_related(d1: str, d2: str) -> bool:
    """Return True if two domains are equal or one is a subdomain of the other."""
    if not d1 or not d2:
        return False
    d1 = d1.lower().strip(".")
    d2 = d2.lower().strip(".")
    return d1 == d2 or d1.endswith("." + d2) or d2.endswith("." + d1)


def analyze_headers(msg: Message) -> list[Finding]:
    """Run header-mismatch and authentication-result checks."""
    findings: list[Finding] = []
    auth = parse_auth_results(msg)

    # 1. From display name vs From address domain
    display_lower = msg.from_display.lower()
    if msg.from_display and msg.from_domain:
        # Check if display name embeds an email address from another domain
        embedded = _DISPLAY_EMAIL_RE.search(display_lower)
        if embedded and not _domains_related(embedded.group(1), msg.from_domain):
            findings.append(
                Finding(
                    rule_id="HDR-001",
                    title="From display name impersonates another domain",
                    category="header",
                    severity="high",
                    confidence="high",
                    evidence=(
                        f"Display: '{defang_email(msg.from_display)}' | "
                        f"From: {defang_email(msg.from_address)}"
                    ),
                    explanation=(
                        "The From display name contains an email address from a different "
                        "domain than the actual sender address."
                    ),
                    check_next=(
                        "Treat the sender address as untrusted and check whether the "
                        "impersonated domain is a target of spoofing."
                    ),
                    mitre_technique="T1566.002",
                )
            )
        else:
            # Check if display name claims a known brand without an official domain
            for brand in BRANDS:
                if re.search(rf"\b{re.escape(brand)}\b", display_lower):
                    if not is_official_brand_domain(msg.from_domain, brand):
                        findings.append(
                            Finding(
                                rule_id="HDR-001",
                                title=f"From display name claims '{brand}' from non-official domain",
                                category="header",
                                severity="high",
                                confidence="high",
                                evidence=(
                                    f"Display: '{msg.from_display}' | "
                                    f"From: {defang_email(msg.from_address)}"
                                ),
                                explanation=(
                                    f"The display name references '{brand}', but the sending "
                                    f"domain '{defang_domain(msg.from_domain)}' is not an "
                                    f"official {brand} domain."
                                ),
                                check_next=(
                                    "Verify whether this sender is an authorized third-party "
                                    "vendor; otherwise treat as brand impersonation."
                                ),
                                mitre_technique="T1566.002",
                            )
                        )
                        break

    # 2. Reply-To differs from From
    if (
        msg.reply_to_address
        and msg.from_address
        and msg.reply_to_address != msg.from_address
    ):
        findings.append(
            Finding(
                rule_id="HDR-002",
                title="Reply-To address differs from From address",
                category="header",
                severity="medium",
                confidence="high",
                evidence=(
                    f"From: {defang_email(msg.from_address)} | "
                    f"Reply-To: {defang_email(msg.reply_to_address)}"
                ),
                explanation=(
                    "Replies to this message are routed to a different address than the "
                    "visible From header, a common tactic in BEC and credential phishing."
                ),
                check_next=(
                    "Check whether the Reply-To domain is legitimate or a free-mail / "
                    "attacker-controlled mailbox."
                ),
                mitre_technique="T1566.002",
            )
        )

    # 3. Return-Path differs from From
    if (
        msg.return_path_domain
        and msg.from_domain
        and not _domains_related(msg.return_path_domain, msg.from_domain)
    ):
        findings.append(
            Finding(
                rule_id="HDR-003",
                title="Return-Path domain differs from From domain",
                category="header",
                severity="medium",
                confidence="medium",
                evidence=(
                    f"From: {defang_email(msg.from_address)} | "
                    f"Return-Path: {defang_email(msg.return_path_address)}"
                ),
                explanation=(
                    "The envelope bounce address (Return-Path) uses a different domain "
                    "than the From header, which often indicates spoofing or unauthorized relaying."
                ),
                check_next=(
                    "Inspect SPF alignment and verify whether the Return-Path domain belongs "
                    "to an approved email service provider."
                ),
                mitre_technique="T1566.002",
            )
        )

    # 4. Sender differs from From
    if msg.sender_address and msg.from_address and msg.sender_address != msg.from_address:
        findings.append(
            Finding(
                rule_id="HDR-004",
                title="Sender header differs from From header",
                category="header",
                severity="low",
                confidence="medium",
                evidence=(
                    f"From: {defang_email(msg.from_address)} | "
                    f"Sender: {defang_email(msg.sender_address)}"
                ),
                explanation=(
                    "The RFC 5322 Sender header does not match the From address, indicating "
                    "the message was transmitted on behalf of another address."
                ),
                check_next="Confirm whether the Sender address is an authorized mailing agent.",
            )
        )

    # 5. Received chain checks
    if len(msg.received_chain) == 1:
        hop = msg.received_chain[0]
        findings.append(
            Finding(
                rule_id="HDR-005",
                title="Suspiciously short Received chain (1 hop)",
                category="header",
                severity="low",
                confidence="low",
                evidence=(
                    f"1 Received hop (from={defang_domain(hop.from_domain or 'unknown')}, "
                    f"by={defang_domain(hop.by_domain or 'unknown')})"
                ),
                explanation=(
                    "External mail typically traverses multiple MTA hops; a single Received "
                    "header can indicate direct injection or stripped/forged headers."
                ),
                check_next="Verify the receiving MTA in your mail gateway logs.",
            )
        )

    if msg.received_chain and msg.from_domain:
        first_hop = msg.received_chain[0]
        if first_hop.from_domain and not _domains_related(
            first_hop.from_domain, msg.from_domain
        ):
            findings.append(
                Finding(
                    rule_id="HDR-006",
                    title="First Received hop domain mismatches From domain",
                    category="header",
                    severity="medium",
                    confidence="medium",
                    evidence=(
                        f"First hop from={defang_domain(first_hop.from_domain)} | "
                        f"From domain={defang_domain(msg.from_domain)}"
                    ),
                    explanation=(
                        "The earliest recorded mail server in the Received chain does not "
                        "match the From header domain."
                    ),
                    check_next=(
                        "Check the first-hop IP/hostname against the From domain's SPF record "
                        "in an external lookup tool."
                    ),
                )
            )

    # 6. Authentication-Results checks (headers only — no live DNS)
    if auth.dmarc == "fail":
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title="DMARC authentication failed",
                category="auth",
                severity="high",
                confidence="high",
                evidence="Authentication-Results reports dmarc=fail",
                explanation=(
                    "The receiving mail server recorded a DMARC failure, meaning neither SPF "
                    "nor DKIM aligned with the From domain."
                ),
                check_next=(
                    "Review why the message was not quarantined/rejected by the SEG and "
                    "check for domain spoofing."
                ),
                mitre_technique="T1566.002",
            )
        )

    if auth.spf in ("fail", "softfail"):
        sev = "medium" if auth.spf == "fail" else "low"
        findings.append(
            Finding(
                rule_id="AUTH-002",
                title=f"SPF authentication {auth.spf}",
                category="auth",
                severity=sev,
                confidence="high",
                evidence=f"Header reports spf={auth.spf}",
                explanation=(
                    "The sending IP was not authorized by the domain's SPF record according "
                    "to the receiving server's header."
                ),
                check_next=(
                    "Inspect the originating IP in the Received chain and confirm whether "
                    "the sender is spoofed."
                ),
                mitre_technique="T1566.002",
            )
        )

    if auth.dkim == "fail":
        findings.append(
            Finding(
                rule_id="AUTH-003",
                title="DKIM signature failed",
                category="auth",
                severity="medium",
                confidence="high",
                evidence="Authentication-Results reports dkim=fail",
                explanation=(
                    "The DKIM cryptographic signature failed verification, suggesting the "
                    "message was altered in transit or forged."
                ),
                check_next="Check if a mail gateway modified the body or if the signature is forged.",
            )
        )

    return findings
