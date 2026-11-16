import threading
from typing import Dict, Optional
from contextlib import asynccontextmanager


class ConcurrencyLimitExceededError(ValueError):
    """Raised when application discovery concurrency exceeds active policy threshold."""
    pass


class InMemoryConcurrencyTracker:
    """Thread-safe active concurrency counter per application."""

    def __init__(self):
        self._counts: Dict[str, int] = {}
        self._lock = threading.Lock()

    def acquire(self, app_id: str, max_concurrency: int) -> bool:
        """Attempts to acquire a concurrency execution slot for the application."""
        with self._lock:
            current = self._counts.get(app_id, 0)
            if current >= max_concurrency:
                return False
            self._counts[app_id] = current + 1
            return True

    def release(self, app_id: str) -> None:
        """Releases an acquired execution slot for the application."""
        with self._lock:
            current = self._counts.get(app_id, 0)
            if current <= 1:
                self._counts.pop(app_id, None)
            else:
                self._counts[app_id] = current - 1

    def get_count(self, app_id: str) -> int:
        """Returns the current number of active concurrent executions for an application."""
        with self._lock:
            return self._counts.get(app_id, 0)

    def reset(self, app_id: Optional[str] = None) -> None:
        """Resets concurrency state (useful in test fixtures)."""
        with self._lock:
            if app_id:
                self._counts.pop(app_id, None)
            else:
                self._counts.clear()

    @asynccontextmanager
    async def limit(self, app_id: str, max_concurrency: int):
        """Asynchronous context manager enforcing concurrency limits."""
        if not self.acquire(app_id, max_concurrency):
            raise ConcurrencyLimitExceededError(
                f"Application {app_id} has reached its maximum authorized concurrency of {max_concurrency}."
            )
        try:
            yield
        finally:
            self.release(app_id)


# Global singleton instance
concurrency_tracker = InMemoryConcurrencyTracker()

