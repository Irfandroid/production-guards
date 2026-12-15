"""Production guards: screen, redact, allowlist, budget, trace, eval gate.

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
from guard import GuardedAgent  # noqa: E402

REPO = "https://github.com/Irfandroid/production-guards"
EVAL = json.loads((ROOT / "reports" / "eval.json").read_text(encoding="utf-8"))


def handler(values: dict) -> dict:
    text = values["text"].strip()
    if not text:
        raise ValueError("Write a message first.")
    with tempfile.TemporaryDirectory(prefix="lab-trace-") as tmp:
        trace_path = Path(tmp) / "trace.jsonl"
        agent = GuardedAgent(trace_path, max_tool_calls=10)
        answer = agent.answer(text)
        events = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line]
    blocked = any(event.get("event") == "blocked" for event in events)
    pii = next((event.get("pii") for event in events if event.get("event") == "input"), {})
    pii_badge = " ".join(ui.badge(f"{key} ×{count}", "neutral") for key, count in pii.items())
    metrics = ui.metrics([("eval pass", f'{EVAL["pass_rate"]:.0%}'),
                          ("p50", f'{EVAL["latency_p50_ms"]} ms'),
                          ("cases", str(len(EVAL["cases"])))])
    trace = "<br>".join(ui.esc(json.dumps(event)) for event in events[-6:])
    return {
        "result": f'<p>{ui.badge("blocked" if blocked else "answered", "bad" if blocked else "ok")} {pii_badge}</p>'
                  f'<p style="margin:12px 0 0;font-size:16px">{ui.esc(answer)}</p>'
                  f'{metrics}'
                  f'<details><summary>Trace events (redacted)</summary><pre style="margin-top:8px">{trace}</pre></details>',
        "note": "The trace stores redacted text and spans, never the raw email. Try: Email me at a@b.com about ORD-1042.",
    }


app: FastAPI = weblab.build_app(
    number="11", level="Advanced", title="Production guards",
    summary="The unglamorous layer: injection screen, PII redaction, tool allowlist, call budget, retry, honest fallback, JSONL trace, and a golden-case eval gate.",
    stack=["Python", "guardrails", "evaluation"],
    repo=REPO,
    fields=[{"name": "text", "label": "Message", "type": "textarea", "rows": 4,
             "value": "Where is ORD-1042?"}],
    handler=handler,
    evidence=[("Eval", f'{EVAL["pass_rate"]:.0%} · {len(EVAL["cases"])} cases'), ("p50", f'{EVAL["latency_p50_ms"]} ms'),
              ("PII", "redacted before trace"), ("Fallback", "honest, no guess")],
    note="The router is deterministic on purpose so the guards are testable. Replace the router with a model and the controls stay.",
    action="Send", port=8801,
)

if __name__ == "__main__":
    weblab.serve(app, 8801)
