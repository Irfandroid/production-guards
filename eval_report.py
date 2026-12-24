"""Run the golden cases and write reports/eval.json (used by the web app)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from cases import CASES
from guard import GuardedAgent, evaluate

ROOT = Path(__file__).parent


def run() -> dict:
    with tempfile.TemporaryDirectory(prefix="lab-eval-") as tmp:
        agent = GuardedAgent(Path(tmp) / "trace.jsonl")
        report = evaluate(agent, CASES)
    report.gate(0.90)
    payload = {
        "pass_rate": report.pass_rate,
        "latency_p50_ms": report.latency_p50_ms,
        "by_tag": report.by_tag(),
        "cases": [{"name": r.case, "passed": r.passed, "ms": r.ms,
                   "output": r.output, "tags": list(r.tags)} for r in report.results],
    }
    (ROOT / "reports" / "eval.json").write_text(json.dumps(payload, indent=2) + "\n",
                                                encoding="utf-8")
    return payload


if __name__ == "__main__":
    data = run()
    print(f'{data["pass_rate"]:.0%} | {len(data["cases"])} cases | '
          f'p50 {data["latency_p50_ms"]} ms')
