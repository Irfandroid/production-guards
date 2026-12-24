"""Deterministic DLP for model boundaries: PII, secrets, and taint tracking.

Patterns catch known shapes (email, phone, NIK, card, common key formats).
Taint remembers the sensitive parts (not just the whole match) so they cannot
leave later even if the output reformats them or drops the surrounding text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from labkit.guardrails import PII_PATTERNS

SECRET_PATTERNS: dict[str, str] = {
    "openai_key": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b",
    "github_token": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
    "aws_key": r"\bAKIA[0-9A-Z]{16}\b",
    "slack_token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "jwt": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    "assigned_secret": (
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)"
        r"\s*[:=]\s*([^\s,;\"']{6,})"
    ),
}

_PLACEHOLDER = re.compile(r"^\[[A-Z_]+\]$")
_TAINT_PLACEHOLDER = "[REDACTED]"
_NUMBER = r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"


def _luhn(digits: list[int]) -> bool:
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _classify_number(value: str) -> str | None:
    """Luhn-valid 13-19 digits is a card; non-Luhn 16 digits is a NIK; else card."""
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return None
    if _luhn(digits):
        return "card"
    if len(digits) == 16:
        return "nik"
    return "card"


PII_RULES: list[tuple[str, str, Callable[[str], str | None] | None]] = [
    ("email", PII_PATTERNS["email"], None),
    ("phone", PII_PATTERNS["phone"], None),
    ("number", _NUMBER, _classify_number),
]


@dataclass(frozen=True)
class Finding:
    category: str
    kind: str
    value: str
    taints: tuple[str, ...] = ()


@dataclass
class Redaction:
    text: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.findings:
            out[finding.kind] = out.get(finding.kind, 0) + 1
        return dict(sorted(out.items()))

    @property
    def clean(self) -> bool:
        return not self.findings


def _term_pattern(term: str) -> str:
    """Digits match across spaces and dashes; other terms match case-insensitively."""
    stripped = term.strip()
    if len(stripped) >= 8 and re.fullmatch(r"[\d\s.+-]+", stripped):
        digits = re.sub(r"\D", "", stripped)
        if len(digits) >= 8:
            return r"(?<!\d)" + r"[\s-]?".join(re.escape(d) for d in digits) + r"(?!\d)"
    if not stripped:
        return ""
    return r"\s+".join(re.escape(part) for part in stripped.split())


def _taint_values(kind: str, match: re.Match) -> tuple[str, ...]:
    value = match.group(0)
    if kind == "assigned_secret" and match.lastindex:
        return (match.group(1),)
    if kind == "private_key":
        lines = [line.strip() for line in value.splitlines()
                 if line.strip() and not line.strip().startswith("-----")]
        return tuple(line for line in lines if len(line) >= 8)
    return (value,)


class Taint:
    """Sensitive literals seen inside the boundary, remembered by label."""

    def __init__(self, terms: dict[str, str] | None = None):
        self.terms: dict[str, str] = dict(terms or {})

    def add(self, label: str, value: str) -> None:
        value = value.strip()
        if not value or _PLACEHOLDER.fullmatch(value) or value in self.terms.values():
            return
        self.terms[label] = value

    def absorb(self, redaction: Redaction) -> None:
        for finding in redaction.findings:
            if finding.category == "taint":
                continue
            for value in finding.taints or (finding.value,):
                self.add(f"{finding.kind}:{len(self.terms)}", value)

    def __len__(self) -> int:
        return len(self.terms)


def redact(text: str, taint: Taint | None = None) -> Redaction:
    """Replace PII and secrets, then any known tainted literal, with placeholders."""
    findings: list[Finding] = []
    out = text
    rules: list[tuple[str, str, str, Callable[[str], str | None] | None]] = [
        ("pii", kind, pattern, classify) for kind, pattern, classify in PII_RULES
    ] + [("secret", kind, pattern, None) for kind, pattern in SECRET_PATTERNS.items()]

    for category, kind, pattern, classify in rules:
        def _replace(match: re.Match, category=category, kind=kind, classify=classify) -> str:
            value = match.group(0)
            if _PLACEHOLDER.fullmatch(value.strip()):
                return value
            actual_kind = kind
            if classify:
                actual_kind = classify(value)
                if not actual_kind:
                    return value
            placeholder = f"[{actual_kind.upper()}]" if category == "pii" else _TAINT_PLACEHOLDER
            findings.append(Finding(category, actual_kind, value,
                                    _taint_values(actual_kind, match)))
            return placeholder

        out = re.sub(pattern, _replace, out)

    if taint:
        for term in taint.terms.values():
            pattern = _term_pattern(term)
            if not pattern:
                continue
            out, hits = re.subn(pattern, _TAINT_PLACEHOLDER, out, flags=re.IGNORECASE)
            for _ in range(hits):
                findings.append(Finding("taint", "tainted", term))

    return Redaction(out, findings)
