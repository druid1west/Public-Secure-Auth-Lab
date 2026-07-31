from __future__ import annotations

from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from threading import Lock


class LoginRateLimiter:
    """Small in-process limiter for the lab.

    Production deployments should replace this adapter with Redis or an API-gateway limiter.
    """

    def __init__(self) -> None:
        self._failures: dict[str, deque[datetime]] = defaultdict(deque)
        self._lock = Lock()

    def _prune(self, key: str, window_seconds: int, now: datetime) -> deque[datetime]:
        failures = self._failures[key]
        cutoff = now - timedelta(seconds=window_seconds)
        while failures and failures[0] <= cutoff:
            failures.popleft()
        return failures

    def is_blocked(self, key: str, *, maximum: int, window_seconds: int) -> bool:
        now = datetime.now(UTC)
        with self._lock:
            return len(self._prune(key, window_seconds, now)) >= maximum

    def record_failure(self, key: str, *, window_seconds: int) -> None:
        now = datetime.now(UTC)
        with self._lock:
            self._prune(key, window_seconds, now).append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear_all(self) -> None:
        with self._lock:
            self._failures.clear()


login_rate_limiter = LoginRateLimiter()
