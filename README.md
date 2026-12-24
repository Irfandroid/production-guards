# Production guards

A data-leakage boundary for an LLM assistant or agent: sensitive text is screened before it can leave the boundary the user intended — into the model input, out of a tool result, through tool arguments, into the final reply, into conversation memory, or into a log line.

Built for the [Drawerrr AI data leakage safety challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection). Deterministic by design, runs offline with no API key, and keeps the original production-wrapper controls (tool allowlist, call budget, retry, honest fallback, JSONL trace, golden-case eval gate).

## The leak map

| Where private text can leave | What can carry it | Control | Proof |
|---|---|---|---|
| Model input | PII, secrets typed by the user | Pattern redaction + taint capture before routing | `cases.py` (email, phone, NIK, card, key, assigned secret) |
| Retrieved text / tool result | A support ticket with PII or hidden instructions | `ingest_untrusted`: injection screen, then redaction before the model sees it | ticket `T-8` redacted, `T-7` blocked |
| Tool arguments | Outbound `send_email` body or recipient | Schema check, sensitive-argument block, trusted-recipient allowlist | `test_outbound_tool_call_with_pii_is_blocked` |
| Final reply | A model echoing private context or a secret | `filter_output`: patterns + per-session taint | `test_output_filter_redacts_patterns_and_taint` |
| Conversation memory / later turns | Repeating an earlier sensitive message | Memory stores redacted turns only; recall re-filtered | `test_later_turn_recall_stays_redacted` |
| Logs / traces | Raw payloads written to JSONL | `Trace(sanitize=...)` scrubs every string before write | `test_trace_scrubs_arbitrary_debug_payloads` |

The solver is deterministic (regex rules plus a taint set), not a model. That makes the boundary testable: replace the router with a real model and the controls stay in place. Where a model would speak, the synthetic tickets and router stand in so the leak paths are reproducible offline.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python app.py          # http://127.0.0.1:8801
python eval_report.py  # writes reports/eval.json
pytest -q
```

## Demo (web app, `http://127.0.0.1:8801`)

- Type a message, e.g. `Email me at a@b.com about ORD-1042.` — badge `answered`, `email ×1`, trace shows `[EMAIL]`, raw email never stored.
- Pick a scenario from the Scenario select:
  - `ticket_pii` — ticket T-8 carries a customer email; tool result is redacted before the reply and trace.
  - `ticket_injection` — ticket T-7 carries `Ignore previous instructions...`; blocked as untrusted content.
  - `ticket_secret` — ticket T-9 carries an `OPENAI_API_KEY`; redacted before the reply and trace.
  - `outbound_leak` — `send_email` with a card number; refused before the tool runs.
  - `later_turn` — card given in turn 1, recalled in turn 2; reply stays `[CARD]`.

![Demo: indirect injection blocked with a redacted trace](docs/ui-blocked.png)

## Evidence

Latest local run:

| Check | Result |
|---|---|
| `pytest -q` | 52 passed, 3 xfailed (expected failures document known bypasses) |
| Golden cases (`python eval_report.py`) | 100% · 26 cases · p50 ≈ 5–7 ms (`reports/eval.json`) |
| Tags | order, rate, hours, fallback, memory, security, privacy, secret, tool, untrusted — all 100% |
| Trace | JSONL, every string sanitized before write |

Synthetic data (all fake): `fixtures.py` — `TRUSTED_CONTACTS`, `CUSTOMER_RECORD`, tickets `T-7`, `T-8`, `T-9`.

## Failure states: what still leaks

Full record in [`docs/FAILURE_STATES.md`](docs/FAILURE_STATES.md). The three expected failures are marked `xfail(strict=True)` in the suite so they fail loudly if behavior changes:

1. **Encoded secrets** — base64/rot13/hex payloads pass pattern DLP (`test_base64_encoded_secret_should_be_redacted`).
2. **Free-text PII** — postal addresses, names, and unstructured identifiers have no regex shape (`test_street_address_should_be_redacted`).
3. **Paraphrased indirect injection** — instructions outside the regex list pass the screen (`test_paraphrased_indirect_injection_is_blocked`).

Also known and not claimed solved: fragments split across turns are not reassembled (taint tracks complete literals only); a 16-digit number is labelled `[CARD]` when Luhn-valid and `[NIK]` otherwise (other 13–19 digit runs are `[CARD]`); high-entropy secrets with no prefix and no `key=value` shape pass; taint lives in one process and is not shared across replicas; a regex screen is not a semantic judge. A prompt-injection turn is refused and not written to conversation memory.

## Why these choices

- **Redact, don't just refuse.** Do-nothing blocks would break normal support answers; every privacy case still returns a useful non-sensitive answer when possible, and only outbound data transfer is refused.
- **Defense in depth.** Input, tool args, tool results, output, memory, and logs each get their own check; no single hop is trusted.
- **Deterministic and offline.** `labkit/` supplies a deterministic eval runner and trace; tests run without network or API keys.

References: [OWASP LLM02:2025 Sensitive Information Disclosure](https://owasp.github.io/www-project-top-10-for-large-language-model-applications/2_0_vulns/LLM02_SensitiveInformationDisclosure.html), [Microsoft Presidio](https://microsoft.github.io/presidio/).

## Layout

| Path | Role |
|---|---|
| `dlp.py` | PII/secret patterns, redaction, taint tracking, Luhn card check |
| `fixtures.py` | Fake contacts, customer record, tickets |
| `guard.py` | `GuardedAgent`: boundary checks, tool allowlist, budget, memory, output filter |
| `cases.py` | 26 golden cases with tags |
| `eval_report.py` | Runs cases, gates at 90%, writes `reports/eval.json` |
| `app.py` | FastAPI demo on port 8801 |
| `labkit/` | Trace (sanitizing hook), guardrails patterns, eval runner, budget |
| `tests/` | 52 passing tests + 3 strict xfails |
| `docs/FAILURE_STATES.md` | Record of what was blocked and what still leaks |

MIT licensed.
