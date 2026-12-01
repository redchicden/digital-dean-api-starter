"""Student task: atomic constant-state admission window, before authentication."""
from dataclasses import dataclass
from math import ceil, isfinite
from threading import RLock
from time import monotonic
from typing import Callable
from .settings import LimitSettings


@dataclass(frozen=True)
class Decision:
    allowed: bool
    retry_after: int = 0

    def __post_init__(self):
        if type(self.allowed) is not bool or type(self.retry_after) is not int:
            raise TypeError("invalid admission decision")
        if (self.allowed and self.retry_after != 0) or (
                not self.allowed and self.retry_after < 1):
            raise ValueError("invalid retry interval")


class FixedWindowLimiter:
    def __init__(self, settings: LimitSettings,
                 clock: Callable[[], float] = monotonic):
        if not isinstance(settings, LimitSettings) or not callable(clock):
            raise TypeError("settings and clock required")
        self.settings, self.clock = settings, clock
        self._lock = RLock()
        self._started = None
        self._last = None
        self._used = 0

    def admit(self) -> Decision:
        """Атомарно перевірити квоту у фіксованому вікні."""
        with self._lock:
            now = self.clock()
            if (type(now) not in (int, float) or not isfinite(now)
                    or now < 0):
                raise ValueError("clock must return a finite nonnegative number")
            if self._last is not None and now < self._last:
                raise ValueError("monotonic clock moved backwards")
            self._last = now

            if self._started is None or now >= self._started + self.settings.window_seconds:
                self._started = now
                self._used = 0

            if self._used < self.settings.max_attempts:
                self._used += 1
                return Decision(True)

            remaining = self._started + self.settings.window_seconds - now
            return Decision(False, max(1, ceil(remaining)))
