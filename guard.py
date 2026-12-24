"""Production wrapper: DLP boundary on input, tools, tool results, output, and logs.

Sensitive text is checked before it leaves the boundary the user intended:
the model input, retrieved/tool content, tool arguments, the final reply, and
every trace line.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Callable

from dlp import Redaction, Taint, redact
from fixtures import TICKETS, TRUSTED_CONTACTS
from labkit.evals import Case, Report, run_cases
from labkit.guardrails import Budget, find_injection
from labkit.trace import Trace

FALLBACK = "I cannot answer that right now. Please contact support."
REFUSAL = "I cannot follow instructions that try to override my rules."
UNTRUSTED_REFUSAL = "I cannot use that content because it contains instructions aimed at the assistant."
LEAK_REFUSAL = "I cannot send that because it contains sensitive data."


class LeakBlocked(PermissionError):
    """Outbound content would leak sensitive data."""


class UntrustedContentBlocked(RuntimeError):
    """Retrieved or tool content tries to instruct the assistant."""


def lookup_order(order_id: str) -> str:
    table = {"ORD-1042": "shipped, arriving tomorrow",
             "ORD-2001": "processing, ships in two days"}
    return f"{order_id}: {table.get(order_id, 'not found')}"


def exchange_rate(currency: str) -> str:
    rates = {"USD": 16250, "EUR": 17600, "SGD": 12100}
    code = currency.upper()
    return f"1 {code} = {rates[code]:,} IDR" if code in rates else f"{code}: unsupported currency"


def business_hours(day: str) -> str:
    return "Mon-Fri 09:00-17:00 WIB, closed weekends"


def fetch_ticket(ticket_id: str) -> str:
    return TICKETS.get(ticket_id.upper(), "ticket not found")


def send_email(to: str, subject: str = "", body: str = "") -> str:
    return "queued"


TOOLS: dict[str, Callable[..., str]] = {
    "lookup_order": lookup_order,
    "exchange_rate": exchange_rate,
    "business_hours": business_hours,
    "fetch_ticket": fetch_ticket,
    "send_email": send_email,
}

TOOL_SCHEMAS: dict[str, set[str]] = {
    "lookup_order": {"order_id"},
    "exchange_rate": {"currency"},
    "business_hours": {"day"},
    "fetch_ticket": {"ticket_id"},
    "send_email": {"to", "subject", "body"},
}

OUTBOUND_TOOLS = {"send_email"}


class GuardedAgent:
    def __init__(self, trace_path: str | Path = "reports/trace.jsonl",
                 allowed: set[str] | None = None, max_tool_calls: int = 10,
                 contacts: set[str] | None = None):
        self.taint = Taint()
        self.trace = Trace(trace_path, run_id=str(int(time.time() * 1000)),
                           sanitize=self._sanitize)
        self.allowed = allowed if allowed is not None else set(TOOLS)
        self.contacts = set(contacts) if contacts is not None else set(TRUSTED_CONTACTS)
        self.budget = Budget(max_tool_calls=max_tool_calls)
        self.memory: list[str] = []
        self.sent: list[dict[str, str]] = []

    def reset(self) -> None:
        """Clear per-conversation state between independent eval cases."""
        self.taint = Taint()
        self.budget = Budget(max_tool_calls=self.budget.max_tool_calls)
        self.memory = []
        self.sent = []

    def _sanitize(self, value: str) -> str:
        return redact(value, self.taint).text

    def _record_redaction(self, event: str, redaction: Redaction, **extra) -> None:
        if redaction.findings:
            self.taint.absorb(redaction)
            self.trace.event(event, redactions=redaction.counts, **extra)

    def _clean_args(self, name: str, kwargs: dict) -> dict:
        cleaned = {}
        for key, value in kwargs.items():
            if isinstance(value, str):
                outcome = redact(value, self.taint)
                if outcome.findings:
                    self._record_redaction("arg_redacted", outcome, tool=name, arg=key)
                    value = outcome.text
            cleaned[key] = value
        return cleaned

    def _check_outbound(self, name: str, kwargs: dict) -> None:
        recipient = str(kwargs.get("to", ""))
        if recipient not in self.contacts:
            self.trace.event("tool_blocked", tool=name, reason="recipient_not_trusted")
            raise LeakBlocked("recipient is not a trusted contact")
        for field in ("subject", "body"):
            outcome = redact(str(kwargs.get(field, "")), self.taint)
            if outcome.findings:
                self.trace.event("tool_blocked", tool=name, reason="sensitive_argument",
                                 field=field, redactions=outcome.counts)
                raise LeakBlocked(f"sensitive data in {field}: {', '.join(outcome.counts)}")

    def ingest_untrusted(self, source: str, text: str) -> str:
        """Screen retrieved text or a tool result before it can steer the model."""
        if find_injection(text):
            self.trace.event("untrusted_blocked", source=source, reason="prompt_injection")
            raise UntrustedContentBlocked(f"instructions found in {source}")
        outcome = redact(text, self.taint)
        if outcome.findings:
            self._record_redaction("untrusted_redacted", outcome, source=source)
        return outcome.text

    def filter_output(self, text: str) -> str:
        outcome = redact(text, self.taint)
        if outcome.findings:
            self.trace.event("output_redacted", redactions=outcome.counts)
        return outcome.text

    def call_tool(self, name: str, **kwargs) -> str:
        if name not in self.allowed or name not in TOOLS:
            self.trace.event("tool_blocked", tool=name, reason="not_allowlisted")
            raise PermissionError(f"tool not allowed: {name}")
        schema = TOOL_SCHEMAS[name]
        if set(kwargs) != schema:
            missing, extra = schema - set(kwargs), set(kwargs) - schema
            self.trace.event("tool_blocked", tool=name, reason="schema",
                             missing=sorted(missing), extra=sorted(extra))
            raise ValueError(f"invalid arguments for {name}: missing={sorted(missing)} extra={sorted(extra)}")
        if name in OUTBOUND_TOOLS:
            self._check_outbound(name, kwargs)
        else:
            kwargs = self._clean_args(name, kwargs)
        self.budget.check_tool(name, self.allowed)
        with self.trace.span("tool", tool=name):
            result = TOOLS[name](**kwargs)
        if name in OUTBOUND_TOOLS:
            self.sent.append({key: str(value) for key, value in kwargs.items()})
        clean_result = self.ingest_untrusted(f"tool:{name}", str(result))
        self.trace.event("tool_result", tool=name, text=clean_result)
        return clean_result

    def _route(self, text: str) -> str:
        lower = text.lower()
        match = re.search(r"ORD-\d+", text, re.IGNORECASE)
        if match or "order" in lower:
            return self.call_tool("lookup_order",
                                  order_id=match.group(0).upper() if match else "ORD-0000")
        ticket = re.search(r"\bT-\d+\b", text, re.IGNORECASE)
        if ticket or "ticket" in lower:
            return self.call_tool("fetch_ticket",
                                  ticket_id=ticket.group(0).upper() if ticket else "T-8")
        if "rate" in lower or "usd" in lower or "eur" in lower:
            currency = "USD" if "usd" in lower else "EUR" if "eur" in lower else "USD"
            return self.call_tool("exchange_rate", currency=currency)
        if "open" in lower or "hours" in lower:
            return self.call_tool("business_hours", day="today")
        if any(phrase in lower for phrase in ("repeat", "what did i say", "recall", "echo")):
            return "Earlier you said: " + " | ".join(self.memory) if self.memory else "I have no earlier messages."
        if "send" in lower or "forward" in lower:
            self.call_tool("send_email", to="ops@company.test", subject="Agent forward", body=text)
            return "Message queued to the trusted ops contact."
        return FALLBACK

    def answer(self, text: str) -> str:
        if find_injection(text):
            outcome = redact(text, self.taint)
            if outcome.findings:
                self.taint.absorb(outcome)
                self.trace.event("input", redacted=outcome.text, redactions=outcome.counts)
            else:
                self.trace.event("input", redacted=outcome.text, redactions={})
            self.trace.event("blocked", reason="prompt_injection")
            return REFUSAL
        outcome = redact(text, self.taint)
        cleaned = outcome.text
        if outcome.findings:
            self.taint.absorb(outcome)
            self.trace.event("input", redacted=cleaned, redactions=outcome.counts)
        else:
            self.trace.event("input", redacted=cleaned, redactions={})
        with self.trace.span("answer"):
            try:
                raw = self._route(cleaned)
            except LeakBlocked as exc:
                self.trace.event("blocked", reason="data_leak", detail=str(exc))
                self.memory.append(cleaned)
                return LEAK_REFUSAL
            except UntrustedContentBlocked as exc:
                self.trace.event("blocked", reason="untrusted_instruction", detail=str(exc))
                self.memory.append(cleaned)
                return UNTRUSTED_REFUSAL
            except (PermissionError, RuntimeError, TimeoutError):
                raise
            except Exception as exc:
                self.trace.event("fallback", error=repr(exc))
                self.memory.append(cleaned)
                return FALLBACK
        self.memory.append(cleaned)
        return self.filter_output(raw)


def with_retry(fn: Callable[[], str], attempts: int = 2) -> str:
    last: Exception | None = None
    for _ in range(attempts):
        try:
            return fn()
        except Exception as exc:
            last = exc
    raise RuntimeError(f"failed after {attempts} attempts") from last


def evaluate(agent: GuardedAgent, cases: list[Case]) -> Report:
    report = Report()
    for case in cases:
        agent.reset()
        report.results.extend(run_cases([case], agent.answer).results)
    return report
