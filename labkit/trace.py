"""Append-only JSONL traces. One line per span; no service, no dependency."""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable


def _scrub(value, sanitize: Callable[[str], str] | None):
    if sanitize is None:
        return value
    if isinstance(value, str):
        return sanitize(value)
    if isinstance(value, dict):
        return {key: _scrub(item, sanitize) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item, sanitize) for item in value]
    return value


class Trace:
    def __init__(self, path: str | Path, run_id: str = "run",
                 sanitize: Callable[[str], str] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.sanitize = sanitize

    def _write(self, event: dict) -> None:
        safe = _scrub(event, self.sanitize)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(safe, ensure_ascii=False) + "\n")

    @contextmanager
    def span(self, name: str, **attributes):
        started = time.perf_counter()
        self._write({"run": self.run_id, "event": "start", "name": name,
                     "at": time.time(), "attributes": attributes})
        status, error = "ok", None
        try:
            yield self
        except Exception as exc:  # trace the failure, then re-raise
            status, error = "error", repr(exc)
            raise
        finally:
            self._write({"run": self.run_id, "event": "end", "name": name,
                         "at": time.time(), "status": status, "error": error,
                         "ms": round((time.perf_counter() - started) * 1000, 3)})

    def event(self, name: str, **payload) -> None:
        self._write({"run": self.run_id, "event": name, "at": time.time(), **payload})

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line]
