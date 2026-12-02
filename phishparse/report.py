"""Terminal, HTML, and JSON report renderers for PhishParse."""

from __future__ import annotations

import html
import json
from typing import Any

from phishparse import __version__
from phishparse.models import IOCSummary, Message, Verdict
from phishparse.urls import defang_domain, defang_email, defang_ip, defang_text

_SEVERITY_ORDER = ("critical", "high", "medium", "low")


def _first_source_ip(msg: Message) -> str:
    for hop in msg.received_chain:
        if hop.source_ip:
            return defang_ip(hop.source_ip)
    return ""


def build_json_payload(
    msg: Message, verdict: Verdict, iocs: IOCSummary
) -> dict[str, Any]:
    """Build the machine-readable JSON report dictionary."""
    first_hop_dom = (
        defang_domain(msg.received_chain[0].from_domain)
        if msg.received_chain and msg.received_chain[0].from_domain
        else ""
    )
    last_hop_dom = (
        defang_domain(msg.received_chain[-1].by_domain)
        if msg.received_chain and msg.received_chain[-1].by_domain
        else ""
    )

    first_ip = _first_source_ip(msg)
    defanged_from = defang_email(msg.from_address) if msg.from_address else ""
    defanged_from_dom = defang_domain(msg.from_domain) if msg.from_domain else ""

    shift_sentinel_alerts = [
        {
            "timestamp": msg.date or "",
            "rule_name": f"{f.rule_id}: {f.title}",
            "severity": f.severity,
            "source_ip": first_ip,
            "host": defanged_from_dom,
            "user": defanged_from,
            "mitre_technique": f.mitre_technique or "",
            "description": f"{f.explanation} Evidence: {f.evidence}",
        }
        for f in verdict.findings
    ]

    return {
        "tool": "PhishParse",
        "version": __version__,
        "metadata": {
            "filename": msg.filename,
            "subject": defang_text(msg.subject),
            "date": msg.date,
            "message_id": defang_text(msg.message_id),
            "parse_warnings": [defang_text(w) for w in msg.parse_warnings],
        },
        "verdict": {
            "label": verdict.label,
            "score": verdict.score,
            "reasons": [defang_text(r) for r in verdict.reasons],
            "clean_note": defang_text(verdict.clean_note),
        },
        "headers": {
            "from_display": defang_text(msg.from_display),
            "from_address": defanged_from,
            "from_domain": defanged_from_dom,
            "reply_to_address": defang_email(msg.reply_to_address)
            if msg.reply_to_address
            else "",
            "return_path_address": defang_email(msg.return_path_address)
            if msg.return_path_address
            else "",
            "sender_address": defang_email(msg.sender_address)
            if msg.sender_address
            else "",
            "received_hops": {
                "count": len(msg.received_chain),
                "first_hop_domain": first_hop_dom,
                "last_hop_domain": last_hop_dom,
                "hops": [
                    {
                        "from_domain": defang_domain(h.from_domain)
                        if h.from_domain
                        else "",
                        "by_domain": defang_domain(h.by_domain) if h.by_domain else "",
                        "source_ip": defang_ip(h.source_ip) if h.source_ip else "",
                    }
                    for h in msg.received_chain
                ],
            },
        },
        "auth": {
            "spf": msg.auth.spf,
            "dkim": msg.auth.dkim,
            "dmarc": msg.auth.dmarc,
            "note": "Read from message headers only; no live DNS lookups performed.",
        },
        "iocs": {
            "urls": iocs.urls,
            "domains": iocs.domains,
            "ips": iocs.ips,
            "emails": iocs.emails,
        },
        "attachments": [
            {
                "filename": a.filename,
                "size": a.size,
                "mime_type": a.mime_type,
                "md5": a.md5,
                "sha256": a.sha256,
                "archive_entries": a.archive_entries,
                "is_encrypted_archive": a.is_encrypted_archive,
            }
            for a in msg.attachments
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "evidence": defang_text(f.evidence),
                "explanation": f.explanation,
                "check_next": f.check_next,
                "mitre_technique": f.mitre_technique,
            }
            for f in verdict.findings
        ],
        "shift_sentinel": shift_sentinel_alerts,
    }


def render_json(msg: Message, verdict: Verdict, iocs: IOCSummary) -> str:
    """Render the triage report as formatted JSON."""
    return json.dumps(build_json_payload(msg, verdict, iocs), indent=2)


def render_terminal(
    msg: Message,
    verdict: Verdict,
    iocs: IOCSummary,
    show_body: bool = False,
) -> str:
    """Render a clean, defanged terminal triage report."""
    lines: list[str] = []
    sep = "=" * 72
    sub = "-" * 72

    lines.append(sep)
    lines.append(f"PhishParse v{__version__} — SOC L1 Email Triage Report")
    lines.append(sep)
    lines.append(f"File    : {msg.filename}")
    lines.append(f"Subject : {defang_text(msg.subject) or '(none)'}")
    lines.append(
        f"From    : {defang_text(msg.from_display) or '(no display name)'} "
        f"<{defang_email(msg.from_address) if msg.from_address else 'none'}>"
    )
    lines.append(f"Date    : {msg.date or '(none)'}")
    lines.append("")

    # Big verdict line
    reasons_str = "; ".join(defang_text(r) for r in verdict.reasons) or "No anomalies"
    lines.append(
        f">>> VERDICT: {verdict.label.upper()} (Risk Score: {verdict.score}/100)"
    )
    lines.append(f"    Reasons: {reasons_str}")
    lines.append("")

    if msg.parse_warnings:
        lines.append("Parse Warnings:")
        for w in msg.parse_warnings:
            lines.append(f"  [!] {defang_text(w)}")
        lines.append("")

    # Header & Auth table
    lines.append(sub)
    lines.append("HEADER & AUTHENTICATION SUMMARY")
    lines.append(sub)
    first_hop = (
        defang_domain(msg.received_chain[0].from_domain)
        if msg.received_chain and msg.received_chain[0].from_domain
        else "(none)"
    )
    last_hop = (
        defang_domain(msg.received_chain[-1].by_domain)
        if msg.received_chain and msg.received_chain[-1].by_domain
        else "(none)"
    )
    header_rows = [
        ("From Display", defang_text(msg.from_display) or "(none)"),
        (
            "From Address",
            defang_email(msg.from_address) if msg.from_address else "(none)",
        ),
        (
            "Reply-To",
            defang_email(msg.reply_to_address) if msg.reply_to_address else "(not set)",
        ),
        (
            "Return-Path",
            defang_email(msg.return_path_address)
            if msg.return_path_address
            else "(not set)",
        ),
        (
            "Sender",
            defang_email(msg.sender_address) if msg.sender_address else "(not set)",
        ),
        ("Subject", defang_text(msg.subject) or "(none)"),
        ("Date", msg.date or "(none)"),
        ("Message-ID", defang_text(msg.message_id) or "(none)"),
        (
            "Received Chain",
            f"{len(msg.received_chain)} hop(s) | first={first_hop} | last={last_hop}",
        ),
    ]
    for label, val in header_rows:
        lines.append(f"  {label:<15}: {val}")

    lines.append("")
    lines.append("Authentication (headers only — no live DNS lookups):")
    lines.append(f"  SPF   : {msg.auth.spf}")
    lines.append(f"  DKIM  : {msg.auth.dkim}")
    lines.append(f"  DMARC : {msg.auth.dmarc}")
    lines.append("")

    # Defanged IOCs
    lines.append(sub)
    lines.append("DEFANGED IOCs (safe to paste into tickets)")
    lines.append(sub)
    lines.append(f"  URLs ({len(iocs.urls)}):")
    if iocs.urls:
        for u in iocs.urls:
            lines.append(f"    - {u}")
    else:
        lines.append("    (none)")

    lines.append(f"  Domains ({len(iocs.domains)}):")
    lines.append(f"    {', '.join(iocs.domains) if iocs.domains else '(none)'}")

    lines.append(f"  IPs ({len(iocs.ips)}):")
    lines.append(f"    {', '.join(iocs.ips) if iocs.ips else '(none)'}")

    lines.append(f"  Body Emails ({len(iocs.emails)}):")
    lines.append(f"    {', '.join(iocs.emails) if iocs.emails else '(none)'}")

    lines.append(f"  Attachments ({len(msg.attachments)}):")
    if msg.attachments:
        for a in msg.attachments:
            lines.append(
                f"    - {a.filename} ({a.size} bytes, {a.mime_type}) | "
                f"MD5: {a.md5} | SHA256: {a.sha256}"
            )
    else:
        lines.append("    (none)")
    lines.append("")

    # Findings grouped by severity
    lines.append(sub)
    lines.append(f"FINDINGS ({len(verdict.findings)})")
    lines.append(sub)
    if not verdict.findings:
        lines.append("  No findings triggered.")
    else:
        for sev in _SEVERITY_ORDER:
            group = [f for f in verdict.findings if f.severity == sev]
            if not group:
                continue
            lines.append(f"  [{sev.upper()}]")
            for f in group:
                mitre = f" | MITRE: {f.mitre_technique}" if f.mitre_technique else ""
                lines.append(
                    f"    * {f.rule_id}: {f.title} "
                    f"(category: {f.category}, confidence: {f.confidence}{mitre})"
                )
                lines.append(f"      Evidence   : {defang_text(f.evidence)}")
                lines.append(f"      Why        : {f.explanation}")
                lines.append(f"      Check next : {f.check_next}")
            lines.append("")

    if show_body:
        lines.append(sub)
        lines.append("DECODED TEXT BODY (--show-body opt-in, defanged)")
        lines.append(sub)
        lines.append(defang_text(msg.text_body.strip()) or "(empty text body)")
        lines.append("")

    lines.append(sep)
    return "\n".join(lines)


def render_html(msg: Message, verdict: Verdict, iocs: IOCSummary) -> str:
    """Render a self-contained dark-theme HTML report with inline CSS only."""
    verdict_colors = {
        "Likely phishing": "#ef4444",
        "Suspicious": "#f59e0b",
        "Clean": "#22c55e",
        "Inconclusive": "#94a3b8",
    }
    sev_colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#d97706",
        "low": "#2563eb",
    }
    banner_color = verdict_colors.get(verdict.label, "#94a3b8")

    def esc(val: str) -> str:
        return html.escape(val, quote=True)

    first_hop = (
        defang_domain(msg.received_chain[0].from_domain)
        if msg.received_chain and msg.received_chain[0].from_domain
        else "(none)"
    )
    last_hop = (
        defang_domain(msg.received_chain[-1].by_domain)
        if msg.received_chain and msg.received_chain[-1].by_domain
        else "(none)"
    )

    finding_cards = []
    for f in verdict.findings:
        chip = sev_colors.get(f.severity, "#475569")
        mitre_html = (
            f'<span class="chip" style="background:#334155;">{esc(f.mitre_technique)}</span>'
            if f.mitre_technique
            else ""
        )
        finding_cards.append(
            f"""
            <div class="card">
              <div class="card-head">
                <span class="chip" style="background:{chip};">{esc(f.severity.upper())}</span>
                <span class="chip" style="background:#1e293b;">{esc(f.category)}</span>
                {mitre_html}
                <strong>{esc(f.rule_id)}: {esc(f.title)}</strong>
                <span class="muted">(confidence: {esc(f.confidence)})</span>
              </div>
              <p><strong>Evidence:</strong> <code>{esc(defang_text(f.evidence))}</code></p>
              <p><strong>Why it matters:</strong> {esc(f.explanation)}</p>
              <p><strong>Check next:</strong> {esc(f.check_next)}</p>
            </div>
            """
        )

    findings_html = (
        "\n".join(finding_cards)
        if finding_cards
        else '<p class="muted">No findings triggered.</p>'
    )

    att_rows = "\n".join(
        f"<tr><td>{esc(a.filename)}</td><td>{a.size} B</td><td>{esc(a.mime_type)}</td>"
        f"<td><code>{esc(a.md5)}</code></td><td><code>{esc(a.sha256)}</code></td></tr>"
        for a in msg.attachments
    )
    if not att_rows:
        att_rows = '<tr><td colspan="5" class="muted">No attachments</td></tr>'

    urls_html = (
        "".join(f"<li><code>{esc(u)}</code></li>" for u in iocs.urls)
        or '<li class="muted">(none)</li>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PhishParse Report - {esc(msg.filename)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:ui-sans-serif,system-ui,sans-serif; margin:0; padding:24px; line-height:1.5; }}
  .container {{ max-width:980px; margin:0 auto; }}
  h1, h2 {{ margin:0 0 12px 0; color:#f8fafc; }}
  .banner {{ background:#1e293b; border-left:6px solid {banner_color}; padding:16px 20px; border-radius:8px; margin-bottom:20px; }}
  .verdict-title {{ font-size:1.5rem; font-weight:700; color:{banner_color}; }}
  .panel {{ background:#1e293b; padding:16px 20px; border-radius:8px; margin-bottom:20px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.92rem; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #334155; vertical-align:top; }}
  th {{ color:#94a3b8; width:170px; }}
  code {{ background:#0f172a; padding:2px 6px; border-radius:4px; font-family:ui-monospace,monospace; word-break:break-all; }}
  .card {{ background:#0f172a; border:1px solid #334155; border-radius:8px; padding:14px 16px; margin-bottom:12px; }}
  .card-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:8px; }}
  .chip {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:700; color:#fff; }}
  .muted {{ color:#94a3b8; }}
  footer {{ text-align:center; color:#64748b; font-size:0.85rem; margin-top:28px; }}
</style>
</head>
<body>
<div class="container">
  <h1>PhishParse Triage Report</h1>
  <p class="muted">File: {esc(msg.filename)} | Subject: {esc(defang_text(msg.subject) or "(none)")}</p>

  <div class="banner">
    <div class="verdict-title">{esc(verdict.label)} — Risk Score: {verdict.score}/100</div>
    <div>{esc("; ".join(defang_text(r) for r in verdict.reasons))}</div>
  </div>

  <div class="panel">
    <h2>Header &amp; Authentication Summary</h2>
    <table>
      <tr><th>From Display</th><td>{esc(defang_text(msg.from_display) or "(none)")}</td></tr>
      <tr><th>From Address</th><td><code>{esc(defang_email(msg.from_address) if msg.from_address else "(none)")}</code></td></tr>
      <tr><th>Reply-To</th><td><code>{esc(defang_email(msg.reply_to_address) if msg.reply_to_address else "(not set)")}</code></td></tr>
      <tr><th>Return-Path</th><td><code>{esc(defang_email(msg.return_path_address) if msg.return_path_address else "(not set)")}</code></td></tr>
      <tr><th>Sender</th><td><code>{esc(defang_email(msg.sender_address) if msg.sender_address else "(not set)")}</code></td></tr>
      <tr><th>Date</th><td>{esc(msg.date or "(none)")}</td></tr>
      <tr><th>Message-ID</th><td><code>{esc(defang_text(msg.message_id) or "(none)")}</code></td></tr>
      <tr><th>Received Chain</th><td>{len(msg.received_chain)} hop(s) | first={esc(first_hop)} | last={esc(last_hop)}</td></tr>
      <tr><th>SPF / DKIM / DMARC</th><td>SPF: <strong>{esc(msg.auth.spf)}</strong> | DKIM: <strong>{esc(msg.auth.dkim)}</strong> | DMARC: <strong>{esc(msg.auth.dmarc)}</strong> <span class="muted">(headers only — no live DNS)</span></td></tr>
    </table>
  </div>

  <div class="panel">
    <h2>Defanged IOCs</h2>
    <p><strong>URLs:</strong></p>
    <ul>{urls_html}</ul>
    <p><strong>Domains:</strong> {", ".join(f"<code>{esc(d)}</code>" for d in iocs.domains) or '<span class="muted">(none)</span>'}</p>
    <p><strong>IPs:</strong> {", ".join(f"<code>{esc(ip)}</code>" for ip in iocs.ips) or '<span class="muted">(none)</span>'}</p>
    <p><strong>Body Emails:</strong> {", ".join(f"<code>{esc(e)}</code>" for e in iocs.emails) or '<span class="muted">(none)</span>'}</p>
    <h3>Attachments</h3>
    <table>
      <tr><th>Filename</th><th>Size</th><th>MIME</th><th>MD5</th><th>SHA-256</th></tr>
      {att_rows}
    </table>
  </div>

  <div class="panel">
    <h2>Findings ({len(verdict.findings)})</h2>
    {findings_html}
  </div>

  <footer>Generated by PhishParse v{esc(__version__)}</footer>
</div>
</body>
</html>
"""
