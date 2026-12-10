"""Append-only JSON Lines audit log.

Arguments are recorded only as a SHA-256 hash of their canonical JSON form. That is
enough to prove what was approved and executed without storing personal data
(data minimisation). Raw tokens are never written.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .clock import Clock

FIELDS = (
    "ts",
    "request_id",
    "event",
    "user_oid",
    "client_id",
    "tool",
    "args_sha256",
    "decision",
    "rule_id",
    "reason",
    "downstream_audience",
    "flags",
    "approval_id",
    "approver_oid",
)


def args_sha256(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path, clock: Clock) -> None:
        self._path = path
        self._clock = clock
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, **event: Any) -> dict[str, Any]:
        record = {k: event.get(k) for k in FIELDS}
        record["ts"] = datetime.fromtimestamp(self._clock.now(), tz=UTC).isoformat()
        record["flags"] = list(event.get("flags") or [])
        line = json.dumps(record, sort_keys=False)
        with self._lock, self._path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return record
