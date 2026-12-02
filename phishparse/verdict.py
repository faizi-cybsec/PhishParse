"""Body heuristics, risk scoring, and overall triage verdict engine."""

from __future__ import annotations

import re

from phishparse.attachments import analyze_attachments
from phishparse.headers import analyze_headers
from phishparse.models import ExtractedURL, Finding, IOCSummary, Message, Verdict
from phishparse.urls import BRANDS, defang_domain, extract_urls_and_iocs, is_official_brand_domain

_HTML_TAG_RE = re.compile(r"<[^>]+>")

_URGENCY_PHRASES = [
    "account suspended",
    "account will be suspended",
    "suspended in 24 hours",
    "verify immediately",
    "action required within 24 hours",
    "your password expires today",
    "unusual sign-in",
]

_CREDENTIAL_PHRASES = [
    "sign in to verify",
    "confirm your password",
    "update your payment details",
]

_GENERIC_GREETINGS = [
    "dear customer",
    "dear user",
    "dear valued customer",
    "dear account holder",
]

_SEVERITY_WEIGHTS = {
    "critical": 30,
    "high": 18,
    "medium": 8,
    "low": 2,
}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _plain_body_corpus(msg: Message) -> str:
    """Combine text body and tag-stripped HTML body for heuristic scanning."""
    html_text = _HTML_TAG_RE.sub(" ", msg.html_body) if msg.html_body else ""
    combined = f"{msg.text_body}\n{html_text}"
    return " ".join(combined.split()).lower()


def analyze_body_signals(
    msg: Message, extracted_urls: list[ExtractedURL]
) -> list[Finding]:
    """Run lightweight, labelled body-language and branding heuristics."""
    findings: list[Finding] = []
    corpus = _plain_body_corpus(msg)
    if not corpus:
        return findings

    matched_urgency = [p for p in _URGENCY_PHRASES if p in corpus]
    if matched_urgency:
        findings.append(
            Finding(
                rule_id="BODY-001",
                title="Urgency or account-threat language detected",
                category="body",
                severity="low",
                confidence="low",
                evidence=", ".join(f"'{p}'" for p in matched_urgency[:3]),
                explanation=(
                    "The message uses high-pressure urgency phrases commonly used to rush "
                    "recipients into clicking before verifying."
                ),
                check_next="Corroborate with header alignment and URL/attachment findings.",
                mitre_technique="T1566.002",
            )
        )

    matched_cred = [p for p in _CREDENTIAL_PHRASES if p in corpus]
    if matched_cred:
        findings.append(
            Finding(
                rule_id="BODY-002",
                title="Credential-harvesting language detected",
                category="body",
                severity="medium",
                confidence="medium",
                evidence=", ".join(f"'{p}'" for p in matched_cred[:3]),
                explanation=(
                    "The body asks the recipient to sign in, confirm a password, or update "
                    "payment details — a strong credential-phishing indicator."
                ),
                check_next="Verify the destination URL domain before allowing user access.",
                mitre_technique="T1566.002",
            )
        )

    matched_greeting = [g for g in _GENERIC_GREETINGS if g in corpus]
    if matched_greeting:
        findings.append(
            Finding(
                rule_id="BODY-003",
                title="Generic greeting in service-style email",
                category="body",
                severity="low",
                confidence="low",
                evidence=f"'{matched_greeting[0]}'",
                explanation=(
                    "Mass phishing campaigns often use generic salutations ('Dear Customer') "
                    "instead of the account holder's name."
                ),
                check_next="Use as supporting context alongside header and link checks.",
            )
        )

    # Mismatched branding: body mentions a brand whose official domain never appears
    all_domains = {
        d
        for d in [msg.from_domain, msg.reply_to_domain, msg.return_path_domain]
        + [u.domain for u in extracted_urls]
        if d
    }
    for brand in BRANDS:
        if re.search(rf"\b{re.escape(brand)}\b", corpus):
            if not any(is_official_brand_domain(d, brand) for d in all_domains):
                dom_list = ", ".join(defang_domain(d) for d in sorted(all_domains)[:4])
                findings.append(
                    Finding(
                        rule_id="BODY-004",
                        title=f"Mismatched branding: '{brand}' mentioned without official domain",
                        category="body",
                        severity="medium",
                        confidence="medium",
                        evidence=(
                            f"Brand '{brand}' in body; observed domains: "
                            f"{dom_list or 'none'}"
                        ),
                        explanation=(
                            f"The email references '{brand}', yet none of the sender or "
                            f"embedded URL domains belong to {brand}'s official domains."
                        ),
                        check_next=(
                            "Confirm whether a third-party service is expected to send on "
                            f"behalf of {brand}."
                        ),
                        mitre_technique="T1566.002",
                    )
                )
                break

    return findings


def compute_verdict(msg: Message, findings: list[Finding]) -> Verdict:
    """Calculate 0-100 risk score and rule-based verdict from findings."""
    ordered = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.rule_id),
    )

    score = sum(_SEVERITY_WEIGHTS.get(f.severity, 0) for f in ordered)
    score = min(100, score)

    # Check if message is too incomplete to judge
    missing: list[str] = []
    if not msg.raw_headers:
        missing.append("all headers")
    if not msg.from_address:
        missing.append("From address")
    if not msg.text_body and not msg.html_body and not msg.attachments:
        missing.append("message body and attachments")

    if not msg.raw_headers or (not msg.from_address and not msg.text_body and not msg.html_body):
        return Verdict(
            label="Inconclusive",
            score=score,
            reasons=[f"Message could not be parsed well enough to judge (missing: {', '.join(missing)})."],
            findings=ordered,
        )

    crit_count = sum(1 for f in ordered if f.severity == "critical")
    high_count = sum(1 for f in ordered if f.severity == "high")
    med_count = sum(1 for f in ordered if f.severity == "medium")

    has_auth_fail = any(
        f.rule_id in ("AUTH-001", "AUTH-002") and "fail" in f.title.lower()
        for f in ordered
    )
    has_header_mismatch = any(f.category == "header" for f in ordered)

    reasons: list[str] = []
    clean_note = ""

    if crit_count > 0 or high_count >= 2 or (has_auth_fail and has_header_mismatch):
        label = "Likely phishing"
        if crit_count > 0:
            reasons.append(f"{crit_count} critical finding(s)")
        if high_count >= 2:
            reasons.append(f"{high_count} high-severity findings")
        if has_auth_fail and has_header_mismatch:
            reasons.append("SPF/DMARC failure combined with header mismatch")
    elif high_count >= 1 or med_count >= 3 or med_count >= 1:
        label = "Suspicious"
        if high_count >= 1:
            reasons.append(f"{high_count} high-severity finding(s)")
        if med_count >= 1:
            reasons.append(f"{med_count} medium-severity finding(s)")
    else:
        label = "Clean"
        auth_vals = [msg.auth.spf, msg.auth.dkim, msg.auth.dmarc]
        if all(v == "pass" for v in auth_vals):
            clean_note = "SPF, DKIM, and DMARC all passed with matching headers and no findings above low."
        elif all(v == "not present" for v in auth_vals):
            clean_note = "Authentication headers not present; headers match with no findings above low."
        else:
            clean_note = (
                f"No findings above low (SPF={msg.auth.spf}, DKIM={msg.auth.dkim}, "
                f"DMARC={msg.auth.dmarc}; headers consistent)."
            )
        reasons.append(clean_note)

    return Verdict(
        label=label,
        score=score,
        reasons=reasons,
        clean_note=clean_note,
        findings=ordered,
    )


def triage_message(
    msg: Message,
) -> tuple[Verdict, list[ExtractedURL], IOCSummary]:
    """Run all PhishParse checks on a parsed Message and return verdict + IOCs."""
    header_findings = analyze_headers(msg)
    extracted_urls, iocs, url_findings = extract_urls_and_iocs(msg)
    attachment_findings = analyze_attachments(msg)
    body_findings = analyze_body_signals(msg, extracted_urls)

    all_findings = (
        header_findings + url_findings + attachment_findings + body_findings
    )
    verdict = compute_verdict(msg, all_findings)
    return verdict, extracted_urls, iocs
