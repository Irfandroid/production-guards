# Production guards

Injection screen, PII redaction, tool allowlist, budget, trace, and eval gate.

## Run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py          # http://127.0.0.1:8801
pytest -q
```

## What it shows

- Prompt-injection patterns are checked before routing.
- Email, phone, NIK, and card patterns are redacted before tracing.
- Unknown tools raise PermissionError; budgets stop loops.
- Eleven golden cases gate the release at 90%.

## Result

| Metric | Value |
|---|---|
| Eval | 11/11 |
| p50 | 2.77 ms |
| Tools | 3 allowlisted |
| Trace | JSONL, redacted |

MIT licensed.
