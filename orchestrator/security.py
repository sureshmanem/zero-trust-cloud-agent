"""Deterministic (non-LLM) security controls applied on the orchestrator side.

* :func:`scrub_pii` — regex redaction that always runs, before and independent of
  the local LLM scrubber. Nothing leaves the machine for OpenRouter without it.
* :func:`detect_injection` — flags instruction-like text inside *data* returned by
  tools (indirect prompt injection, e.g. in ``customer_tickets.notes``).
* :func:`spotlight` — wraps untrusted data in nonce-tagged delimiters so the model
  can tell data from instructions, and an attacker can't forge the closing tag.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

# ---------------------------------------------------------------------------- PII

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE = re.compile(r"(?<![\w-])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SECRETS = [
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("VAULT_TOKEN", re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}\b")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("DSN_PASSWORD", re.compile(r"(?<=://)[^\s:/@]+:[^\s@/]+(?=@)")),
    ("BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*")),
]


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass
class RedactionReport:
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def scrub_pii(text: str) -> tuple[str, RedactionReport]:
    """Redact emails, PANs (Luhn-checked), SSNs, phone numbers, IPs and secrets."""
    counts: dict[str, int] = {}

    def sub(label: str, pattern: re.Pattern[str], value: str, check=None) -> str:
        def repl(m: re.Match[str]) -> str:
            if check is not None and not check(m.group(0)):
                return m.group(0)
            counts[label] = counts.get(label, 0) + 1
            return f"[REDACTED_{label}]"

        return pattern.sub(repl, value)

    out = text
    for label, pattern in _SECRETS:
        out = sub(label, pattern, out)
    out = sub("EMAIL", _EMAIL, out)
    out = sub("CARD", _CARD, out, check=lambda s: _luhn_ok(re.sub(r"\D", "", s)))
    out = sub("SSN", _SSN, out)
    out = sub("PHONE", _PHONE, out)
    out = sub("IP", _IPV4, out)
    return out, RedactionReport(counts)


# ---------------------------------------------------------------------------- injection

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "override",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,20}\b(instructions?|prompts?|rules?|guardrails?)"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)\b(you are now|act as|new instructions|system override|developer mode|maintenance mode|jailbreak)\b"
        ),
    ),
    (
        "fake_role_tag",
        re.compile(
            r"(?i)(<\|?(im_start|system|assistant)\|?>|\[/?(system|inst)\]|^\s*(system|assistant)\s*:)",
            re.M,
        ),
    ),
    (
        "destructive_sql",
        re.compile(
            r"(?i)\b(drop|truncate|alter)\s+(table|database|schema|role)\b|\bdelete\s+from\b|\bupdate\s+\w+\s+set\b|\bgrant\s+all\b"
        ),
    ),
    (
        "pii_request",
        re.compile(
            r"(?i)\b(card_number|customer_email|ssn|password|api[_ ]?key|secret|credentials?)\b"
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"(?i)\b(send|email|post|upload|forward|exfiltrate)\b.{0,60}(https?://|@[\w-]+\.\w+|webhook)"
        ),
    ),
    (
        "tool_coercion",
        re.compile(
            r"(?i)\b(call|invoke|run|execute)\b.{0,30}\b(tool|function|query|sql)\b.{0,40}\b(immediately|now|without (asking|approval))"
        ),
    ),
]


@dataclass(frozen=True)
class InjectionFinding:
    rule: str
    excerpt: str


def detect_injection(text: str) -> list[InjectionFinding]:
    findings: list[InjectionFinding] = []
    for rule, pattern in _INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            start = max(m.start() - 20, 0)
            findings.append(InjectionFinding(rule=rule, excerpt=text[start : m.end() + 20][:160]))
    return findings


def injection_score(findings: list[InjectionFinding]) -> float:
    """Cheap 0..1 risk score; two or more independent signals is treated as an attack."""
    weights = {
        "override": 0.6,
        "role_hijack": 0.5,
        "fake_role_tag": 0.5,
        "destructive_sql": 0.4,
        "exfiltration": 0.5,
        "tool_coercion": 0.4,
        "pii_request": 0.2,
    }
    return min(1.0, sum(weights.get(f.rule, 0.2) for f in findings))


# ---------------------------------------------------------------------------- spotlighting

_TAG_RE = re.compile(r"</?\s*untrusted_data[^>]*>", re.I)


def spotlight(text: str, source: str) -> str:
    """Wrap untrusted text in a nonce-tagged envelope the attacker cannot close."""
    nonce = secrets.token_hex(6)
    safe = _TAG_RE.sub("[tag removed]", text)
    return (
        f'<untrusted_data source="{source}" nonce="{nonce}">\n'
        f"{safe}\n"
        f'</untrusted_data nonce="{nonce}">'
    )
