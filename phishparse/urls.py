"""URL, domain, IP, and email extraction, defanging, and lookalike analysis."""

from __future__ import annotations

import ipaddress
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

from phishparse.models import ExtractedURL, Finding, IOCSummary, Message

_DATA_DIR = Path(__file__).parent / "data"

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_DOMAIN_LIKE_RE = re.compile(
    r"^(?:https?://)?([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+)(?:/.*)?$"
)


def _load_shorteners() -> set[str]:
    path = _DATA_DIR / "shorteners.json"
    with path.open("r", encoding="utf-8") as f:
        return {d.lower() for d in json.load(f)}


def _load_brands() -> dict[str, list[str]]:
    path = _DATA_DIR / "brands.json"
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return {k.lower(): [d.lower() for d in v] for k, v in data.items()}


SHORTENERS: set[str] = _load_shorteners()
BRANDS: dict[str, list[str]] = _load_brands()


def defang_ip(ip: str) -> str:
    """Defang an IPv4 or IPv6 address."""
    if ":" in ip:
        return ip.replace(":", "[:]")
    return ip.replace(".", "[.]")


def defang_domain(domain: str) -> str:
    """Defang a domain name by replacing dots with [.]."""
    return domain.replace(".", "[.]")


def defang_email(addr: str) -> str:
    """Defang an email address."""
    if "@" not in addr:
        return defang_domain(addr)
    local, dom = addr.rsplit("@", 1)
    return f"{local}[@]{defang_domain(dom)}"


def defang_url(url: str) -> str:
    """Defang an HTTP/HTTPS URL and its host."""
    lowered = url.lower()
    if lowered.startswith("https://"):
        scheme = "hxxps://"
        rest = url[8:]
    elif lowered.startswith("http://"):
        scheme = "hxxp://"
        rest = url[7:]
    else:
        return defang_domain(url)

    if "/" in rest:
        host_part, path_part = rest.split("/", 1)
        return f"{scheme}{defang_domain(host_part)}/{path_part}"
    return f"{scheme}{defang_domain(rest)}"


def defang_text(text: str) -> str:
    """Defang all URLs, emails, and IPv4 addresses inside arbitrary text."""
    if not text:
        return text
    text = _URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    text = _EMAIL_RE.sub(lambda m: defang_email(m.group(0)), text)

    def _replace_ip(match: re.Match[str]) -> str:
        candidate = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
            return defang_ip(candidate)
        except ValueError:
            return candidate

    return _IPV4_RE.sub(_replace_ip, text)


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def is_official_brand_domain(domain: str, brand: str) -> bool:
    """Return True if domain matches or is a subdomain of an official brand domain."""
    dom = domain.lower().strip(".")
    for official in BRANDS.get(brand, []):
        if dom == official or dom.endswith("." + official):
            return True
    return False


def detect_lookalike_brand(domain: str) -> str | None:
    """Return brand name if domain looks like a brand spoof/typosquat."""
    dom = domain.lower().strip(".")
    if not dom:
        return None
    # Split labels and hyphenated tokens (e.g., micros0ft-secure.example.com)
    labels = dom.split(".")
    tokens: list[str] = []
    for lbl in labels[:-1] if len(labels) > 1 else labels:
        tokens.append(lbl)
        tokens.extend(lbl.split("-"))

    for brand in BRANDS:
        if is_official_brand_domain(dom, brand):
            continue
        for tok in tokens:
            if not tok or len(tok) < 4:
                continue
            if tok == brand or _levenshtein(tok, brand) == 1:
                return brand
    return None


class _HTMLLinkParser(HTMLParser):
    """Extract <a href>, <img src>, and <form action> from HTML bodies."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str, str]] = []  # (url, tag, visible_text)
        self._in_a = False
        self._current_href = ""
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "a" and "href" in attr_map:
            self._in_a = True
            self._current_href = attr_map["href"].strip()
            self._current_text = []
        elif t == "img" and "src" in attr_map:
            src = attr_map["src"].strip()
            if src:
                self.links.append((src, "html_img", ""))
        elif t == "form" and "action" in attr_map:
            action = attr_map["action"].strip()
            if action:
                self.links.append((action, "html_form", ""))

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_a:
            visible = " ".join("".join(self._current_text).split())
            if self._current_href:
                self.links.append((self._current_href, "html_a", visible))
            self._in_a = False
            self._current_href = ""
            self._current_text = []


def _normalize_url(raw: str) -> str:
    return raw.rstrip(".,;:!?\"'")


def _extract_host(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        return host.lower().strip(".")
    except Exception:
        return ""


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _has_punycode_or_non_ascii(domain: str) -> bool:
    return "xn--" in domain.lower() or any(ord(ch) > 127 for ch in domain)


def _extract_domain_from_visible_text(text: str) -> str:
    """Return a domain if the visible link text looks like a URL or domain."""
    cleaned = text.strip()
    if not cleaned or " " in cleaned:
        return ""
    m = _DOMAIN_LIKE_RE.match(cleaned)
    if not m:
        return ""
    candidate = m.group(1).lower()
    # Avoid treating simple decimal numbers or filenames as domains
    if _is_ip_literal(candidate):
        return candidate
    if "." not in candidate:
        return ""
    tld = candidate.rsplit(".", 1)[1]
    if tld.isdigit() or len(tld) < 2:
        return ""
    return candidate


def extract_urls_and_iocs(
    msg: Message,
) -> tuple[list[ExtractedURL], IOCSummary, list[Finding]]:
    """Extract URLs, domains, IPs, and emails, and flag URL-based findings."""
    raw_candidates: list[tuple[str, str, str | None]] = []

    # 1. Plain text body
    for m in _URL_RE.finditer(msg.text_body):
        raw_candidates.append((_normalize_url(m.group(0)), "text_body", None))

    # 2. HTML body tags + fallback regex
    if msg.html_body:
        parser = _HTMLLinkParser()
        try:
            parser.feed(msg.html_body)
            parser.close()
        except Exception:
            pass
        for url_val, src_tag, vis in parser.links:
            if url_val.lower().startswith(("http://", "https://")):
                raw_candidates.append((_normalize_url(url_val), src_tag, vis or None))

    # 3. All headers
    for hdr_name, hdr_vals in msg.raw_headers.items():
        for val in hdr_vals:
            for m in _URL_RE.finditer(val):
                raw_candidates.append(
                    (_normalize_url(m.group(0)), f"header:{hdr_name}", None)
                )

    extracted: list[ExtractedURL] = []
    seen_url_keys: set[tuple[str, str, str | None]] = set()
    findings: list[Finding] = []
    seen_finding_keys: set[tuple[str, str]] = set()

    def _add_finding(f: Finding) -> None:
        key = (f.rule_id, f.evidence)
        if key not in seen_finding_keys:
            seen_finding_keys.add(key)
            findings.append(f)

    for raw_url, source, link_text in raw_candidates:
        key = (raw_url, source, link_text)
        if key in seen_url_keys:
            continue
        seen_url_keys.add(key)

        domain = _extract_host(raw_url)
        ip_lit = _is_ip_literal(domain)
        shortener = domain in SHORTENERS
        puny = _has_punycode_or_non_ascii(domain)
        brand = detect_lookalike_brand(domain) if not ip_lit else None
        defanged = defang_url(raw_url)

        item = ExtractedURL(
            raw=raw_url,
            defanged=defanged,
            domain=domain,
            source=source,
            is_ip_literal=ip_lit,
            is_shortener=shortener,
            is_punycode=puny,
            lookalike_brand=brand,
            link_text=link_text,
        )
        extracted.append(item)

        # Link-text mismatch check
        if source == "html_a" and link_text:
            vis_domain = _extract_domain_from_visible_text(link_text)
            if vis_domain and domain and vis_domain != domain:
                _add_finding(
                    Finding(
                        rule_id="URL-001",
                        title="HTML link-text domain mismatch",
                        category="url",
                        severity="high",
                        confidence="high",
                        evidence=f"Visible text '{defang_text(link_text)}' -> href '{defanged}'",
                        explanation=(
                            "The clickable link text displays a different domain than the actual "
                            "destination href, a classic technique to disguise a phishing destination."
                        ),
                        check_next=(
                            "Compare the destination domain against the claimed sender and block "
                            "the href domain in your proxy/SEG if unauthorized."
                        ),
                        mitre_technique="T1566.002",
                    )
                )

        if ip_lit:
            _add_finding(
                Finding(
                    rule_id="URL-002",
                    title="IP-literal URL detected",
                    category="url",
                    severity="high",
                    confidence="high",
                    evidence=defanged,
                    explanation=(
                        "The message links directly to a raw IP address instead of a domain name, "
                        "commonly used to bypass domain-based reputation filters."
                    ),
                    check_next=(
                        "Check internal proxy/firewall logs for any connections to this IP "
                        "and pivot on the IP in threat intel."
                    ),
                    mitre_technique="T1566.002",
                )
            )

        if shortener:
            _add_finding(
                Finding(
                    rule_id="URL-003",
                    title="URL shortener link detected",
                    category="url",
                    severity="medium",
                    confidence="medium",
                    evidence=defanged,
                    explanation=(
                        "URL shorteners hide the final landing page from both the user and "
                        "static email inspection."
                    ),
                    check_next=(
                        "Detonate or expand the shortened URL inside an isolated sandbox "
                        "(never from an analyst workstation)."
                    ),
                    mitre_technique="T1566.002",
                )
            )

        if puny:
            _add_finding(
                Finding(
                    rule_id="URL-004",
                    title="Punycode or non-ASCII domain in URL",
                    category="url",
                    severity="high",
                    confidence="medium",
                    evidence=defanged,
                    explanation=(
                        "Internationalized (IDN/punycode) domains can visually impersonate "
                        "legitimate ASCII domains via homoglyphs."
                    ),
                    check_next=(
                        "Inspect the decoded Unicode domain and compare against legitimate "
                        "vendor or internal domains."
                    ),
                    mitre_technique="T1566.002",
                )
            )

        if brand:
            _add_finding(
                Finding(
                    rule_id="URL-005",
                    title=f"Lookalike domain impersonating '{brand}'",
                    category="url",
                    severity="high",
                    confidence="high",
                    evidence=defanged,
                    explanation=(
                        f"The domain '{defang_domain(domain)}' is within one edit or matches "
                        f"the brand '{brand}' while not belonging to its official domains."
                    ),
                    check_next=(
                        "Confirm whether this domain is an authorized partner; if not, submit "
                        "for blocking and hunt for other recipients."
                    ),
                    mitre_technique="T1566.002",
                )
            )

    # Collect defanged IOCs across URLs, headers, and bodies
    defanged_urls = sorted({u.defanged for u in extracted})
    domains_set: set[str] = {
        defang_domain(u.domain) for u in extracted if u.domain and not u.is_ip_literal
    }
    for d in (
        msg.from_domain,
        msg.reply_to_domain,
        msg.return_path_domain,
        msg.sender_domain,
    ):
        if d:
            domains_set.add(defang_domain(d))

    ips_set: set[str] = set()
    for hop in msg.received_chain:
        if hop.source_ip:
            ips_set.add(defang_ip(hop.source_ip))
    for u in extracted:
        if u.is_ip_literal and u.domain:
            ips_set.add(defang_ip(u.domain))

    corpus = "\n".join(
        [msg.text_body, msg.html_body]
        + [v for vals in msg.raw_headers.values() for v in vals]
    )
    for m in _IPV4_RE.finditer(corpus):
        candidate = m.group(0)
        try:
            ipaddress.IPv4Address(candidate)
            ips_set.add(defang_ip(candidate))
        except ValueError:
            pass

    body_corpus = f"{msg.text_body}\n{msg.html_body}"
    emails_set: set[str] = {
        defang_email(m.group(0).lower()) for m in _EMAIL_RE.finditer(body_corpus)
    }

    iocs = IOCSummary(
        urls=defanged_urls,
        domains=sorted(domains_set),
        ips=sorted(ips_set),
        emails=sorted(emails_set),
    )
    return extracted, iocs, findings
