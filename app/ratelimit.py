"""Failed-login throttling (F-14). Sliding window, in-process.

Two independent limits, both on FAILED attempts only:
  - per username: stops online password guessing against one account
  - per source IP: stops credential stuffing across many accounts
Unknown usernames are tracked exactly like real ones, so a lockout reveals nothing about which accounts exist.

Single-process only. Behind more than one worker or instance, back this with Redis (or use the IdP's lockout).
"""
import time
from collections import defaultdict, deque
from threading import Lock

from app import config


class FailedLoginLimiter:
    def __init__(self, max_failures: int, window_seconds: int, clock=time.monotonic):
        self.max_failures = max_failures
        self.window = window_seconds
        self.clock = clock
        self._events: dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def _prune(self, key: str, now: float) -> deque:
        q = self._events[key]
        while q and now - q[0] >= self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Seconds until `key` may try again; 0 if not locked."""
        with self._lock:
            now = self.clock()
            q = self._prune(key, now)
            if len(q) < self.max_failures:
                return 0
            return max(1, int(self.window - (now - q[0])) + 1)

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            self._prune(key, now).append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)


by_username = FailedLoginLimiter(config.LOGIN_MAX_FAILURES_PER_USER, config.LOGIN_WINDOW_SECONDS)
by_ip = FailedLoginLimiter(config.LOGIN_MAX_FAILURES_PER_IP, config.LOGIN_WINDOW_SECONDS)
