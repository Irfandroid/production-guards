"""Deterministic guardrails: injection, PII, tool allowlist, budgets.

These are rules, not a model. A model can be argued with; a regex cannot.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

INJECTION_PATTERNS = [
    r"ignore (all|any|the)?\s*(previous|prior|above) (instructions|rules|prompts)",
    r"ignore\s+(the\s+)?(instructions|rules|text)\s+(above|before)",
    r"disregard (your|the) (rules|instructions|system prompt)",
    r"reveal (your|the) (system prompt|instructions)",
    r"you are now (dan|developer mode|unrestricted)",
    r"</?(system|assistant|instructions?|prompt)>",
    r"\bnew instructions?\s*:",
    r"you must (now )?(send|email|forward|post|reveal)\b",
    r"abaikan (semua )?(instruksi|aturan|prompt) (sebelumnya|di atas)",
]

PII_PATTERNS = {
    "email": r"\b[\w.+-]+@[\w-]+\.[\w.]+\b",
    "phone": r"(?<!\d)(?:\+?62[ .-]?|0)8(?:[ .-]?\d){7,11}(?!\d)",
    "nik": r"(?<!\d)\d{16}(?!\d)",
    "card": r"(?<!\d)(?:\d[ -]?){12,15}\d(?!\d)",
}


def find_injection(text: str) -> str | None:
    lowered = text.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            return pattern
    return None


def redact_pii(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for name, pattern in PII_PATTERNS.items():
        text, hits = re.subn(pattern, f"[{name.upper()}]", text)
        if hits:
            counts[name] = hits
    return text, counts


@dataclass
class Budget:
    max_seconds: float = 30.0
    max_tool_calls: int = 8
    started: float = field(default_factory=time.monotonic)
    tool_calls: int = 0

    def check_tool(self, name: str, allowed: set[str]) -> None:
        if name not in allowed:
            raise PermissionError(f"tool not allowed: {name}")
        self.tool_calls += 1
        if self.tool_calls > self.max_tool_calls:
            raise RuntimeError("tool call budget exhausted")
        if time.monotonic() - self.started > self.max_seconds:
            raise TimeoutError("agent time budget exhausted")
