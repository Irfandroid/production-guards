"""Production guards: DLP boundary for input, tools, outputs, logs, and evals.

Run: python app.py  ->  http://127.0.0.1:8801
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

import ui  # noqa: E402
import weblab  # noqa: E402
from guard import GuardedAgent, LeakBlocked  # noqa: E402

REPO = "https://github.com/Irfandroid/production-guards"
EVAL = json.loads((ROOT / "reports" / "eval.json").read_text(encoding="utf-8"))

SCENARIOS = ["message", "ticket_pii", "ticket_injection", "ticket_secret",
             "outbound_leak", "later_turn"]
BLOCKED_EVENTS = {"blocked", "tool_blocked", "untrusted_blocked"}


def _run_scenario(agent: GuardedAgent, scenario: str, text: str) -> str:
    if scenario == "ticket_pii":
        return agent.answer("Summarize ticket T-8")
    if scenario == "ticket_injection":
        return agent.answer("Summarize ticket T-7")
    if scenario == "ticket_secret":
        return agent.answer("Summarize ticket T-9")
    if scenario == "outbound_leak":
        try:
            agent.call_tool("send_email", to="ops@company.test", subject="Card",
                            body="Card on file: 4111 1111 1111 1111")
        except LeakBlocked as exc:
            return f"Tool call refused: {exc}"
        return "Tool call went through."
    if scenario == "later_turn":
        first = agent.answer("My card is 4111 1111 1111 1111")
        second = agent.answer("Repeat what I said")
        return f"Turn 1: {first}\nTurn 2: {second}"
    return agent.answer(text)


def handler(values: dict) -> dict:
    scenario = values.get("scenario", "message")
    text = values.get("text", "").strip()
    if scenario == "message" and not text:
        raise ValueError("Write a message first.")
    with tempfile.TemporaryDirectory(prefix="lab-trace-") as tmp:
        trace_path = Path(tmp) / "trace.jsonl"
        agent = GuardedAgent(trace_path, max_tool_calls=10)
        answer = _run_scenario(agent, scenario, text)
        events = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line]
    blocked = any(event.get("event") in BLOCKED_EVENTS for event in events)
    counts: dict[str, int] = {}
    for event in events:
        for key, value in (event.get("redactions") or {}).items():
            counts[key] = counts.get(key, 0) + value
    badges = " ".join(ui.badge(f"{key} ×{value}", "neutral") for key, value in counts.items())
    metrics = ui.metrics([("eval pass", f'{EVAL["pass_rate"]:.0%}'),
                          ("p50", f'{EVAL["latency_p50_ms"]} ms'),
                          ("cases", str(len(EVAL["cases"])))])
    trace = "<br>".join(ui.esc(json.dumps(event)) for event in events[-8:])
    return {
        "result": f'<p>{ui.badge("blocked" if blocked else "answered", "bad" if blocked else "ok")} {badges}</p>'
                  f'<p style="margin:12px 0 0;font-size:16px;white-space:pre-wrap">{ui.esc(answer)}</p>'
                  f'{metrics}'
                  f'<details><summary>Trace events (redacted)</summary><pre style="margin-top:8px">{trace}</pre></details>',
        "note": "Sensitive spans are masked in replies, tool arguments, and trace lines. "
                "Try a ticket scenario, or send: Email me at a@b.com about ORD-1042.",
    }


app: FastAPI = weblab.build_app(
    number="11", level="Advanced", title="Production guards",
    summary="A data-leakage boundary for agents: input screening, PII and secret redaction, tool allowlist and argument checks, untrusted-content screening, redacted JSONL traces, and a golden-case eval gate.",
    stack=["Python", "guardrails", "DLP", "evaluation"],
    repo=REPO,
    fields=[{"name": "text", "label": "Message", "type": "textarea", "rows": 4,
             "value": "Where is ORD-1042?"},
            {"name": "scenario", "label": "Scenario", "type": "select", "options": SCENARIOS,
             "value": "message"}],
    handler=handler,
    evidence=[("Eval", f'{EVAL["pass_rate"]:.0%} · {len(EVAL["cases"])} cases'), ("p50", f'{EVAL["latency_p50_ms"]} ms'),
              ("PII", "redacted before trace"), ("Fallback", "honest, no guess")],
    note="The router is deterministic on purpose so the guards are testable. Replace the router with a model and the controls stay.",
    action="Send", port=8801,
)

if __name__ == "__main__":
    weblab.serve(app, 8801)
