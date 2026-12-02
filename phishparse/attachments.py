"""Attachment hashing and risky-extension / archive inspection."""

from __future__ import annotations

from pathlib import PurePosixPath

from phishparse.models import Finding, Message

RISKY_EXTENSIONS: set[str] = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".msi",
    ".iso",
    ".img",
    ".lnk",
    ".hta",
    ".docm",
    ".xlsm",
}

ARCHIVE_EXTENSIONS: set[str] = {".zip", ".rar", ".7z"}


def _get_extensions(filename: str) -> list[str]:
    """Return lowercased suffixes for a filename (e.g. ['.pdf', '.exe'])."""
    name = filename.strip().split("/")[-1].split("\\")[-1]
    return [s.lower() for s in PurePosixPath(name).suffixes]


def analyze_attachments(msg: Message) -> list[Finding]:
    """Inspect attachment metadata and archive listings without writing to disk."""
    findings: list[Finding] = []

    for att in msg.attachments:
        exts = _get_extensions(att.filename)
        final_ext = exts[-1] if exts else ""
        has_double_ext = len(exts) >= 2 and final_ext in RISKY_EXTENSIONS

        if has_double_ext:
            findings.append(
                Finding(
                    rule_id="ATT-001",
                    title="Double-extension executable attachment",
                    category="attachment",
                    severity="critical",
                    confidence="high",
                    evidence=(
                        f"{att.filename} (sha256: {att.sha256}, md5: {att.md5})"
                    ),
                    explanation=(
                        "The attachment uses a decoy extension followed by an executable or "
                        "script extension (e.g. .pdf.exe) to trick users into running malware."
                    ),
                    check_next=(
                        "Do NOT open. Search the SHA-256 hash in your EDR/threat intel and "
                        "quarantine all copies across user mailboxes."
                    ),
                    mitre_technique="T1566.001",
                )
            )
        elif final_ext in RISKY_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="ATT-002",
                    title=f"High-risk attachment extension ({final_ext})",
                    category="attachment",
                    severity="high",
                    confidence="high",
                    evidence=(
                        f"{att.filename} (sha256: {att.sha256}, md5: {att.md5})"
                    ),
                    explanation=(
                        f"Attachments ending in '{final_ext}' can execute code or macros "
                        "directly on an endpoint."
                    ),
                    check_next=(
                        "Submit the SHA-256 hash to your sandbox/threat intel and verify "
                        "whether any user downloaded or executed the file."
                    ),
                    mitre_technique="T1566.001",
                )
            )

        if final_ext in ARCHIVE_EXTENSIONS:
            if att.is_encrypted_archive:
                findings.append(
                    Finding(
                        rule_id="ATT-003",
                        title="Password-protected archive attachment",
                        category="attachment",
                        severity="high",
                        confidence="medium",
                        evidence=f"{att.filename} (sha256: {att.sha256})",
                        explanation=(
                            "The archive is encrypted/password-protected, so its contents "
                            "cannot be inspected statically — a common technique to evade SEG "
                            "scanning."
                        ),
                        check_next=(
                            "Check the email body for an archive password and detonate in an "
                            "isolated malware sandbox."
                        ),
                        mitre_technique="T1566.001",
                    )
                )

            risky_inside = [
                entry
                for entry in att.archive_entries
                if (_get_extensions(entry)[-1:] or [""])[0] in RISKY_EXTENSIONS
            ]
            if risky_inside:
                findings.append(
                    Finding(
                        rule_id="ATT-004",
                        title="Archive contains executable or script file",
                        category="attachment",
                        severity="critical",
                        confidence="high",
                        evidence=(
                            f"{att.filename} -> {', '.join(risky_inside[:5])} "
                            f"(sha256: {att.sha256})"
                        ),
                        explanation=(
                            "Inspecting the archive directory listing revealed an executable "
                            "or script inside the compressed attachment."
                        ),
                        check_next=(
                            "Quarantine the message immediately and pivot on the archive "
                            "SHA-256 hash in your SIEM/EDR."
                        ),
                        mitre_technique="T1566.001",
                    )
                )

    return findings
