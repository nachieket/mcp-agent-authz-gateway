"""Injectable clocks, so expiry rules can be tested deterministically."""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now(self) -> float: ...


class SystemClock:
    def now(self) -> float:
        return time.time()


class MutableClock:
    """Real time plus a manual offset. Tests call `advance()` to move time forward."""

    def __init__(self, start: float | None = None) -> None:
        self._base = time.time() if start is None else start
        self._started = time.monotonic()
        self._offset = 0.0

    def now(self) -> float:
        return self._base + (time.monotonic() - self._started) + self._offset

    def advance(self, seconds: float) -> None:
        self._offset += seconds
