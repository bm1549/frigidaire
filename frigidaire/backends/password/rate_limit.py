# SPDX-License-Identifier: MIT
from __future__ import annotations

import asyncio
import logging
import random
import threading
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

if TYPE_CHECKING:
    import requests

# Named for the 1.x import path, which stays as an alias, so existing log filters keep matching.
_LOGGER = logging.getLogger("frigidaire.rate_limit")

RL_DEFAULT_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
TimeoutType = float | tuple[float, float]  # requests supports float or (connect, read)


class RateLimiter:
    """Thread-safe limiter that ensures at least `min_interval` seconds between calls.

    Blocking callers use :meth:`wait`; async callers take a slot with :meth:`reserve` and sleep
    for the delay it returns, so one limiter can space a sync client's and an async backend's
    writes for the same account.
    """

    def __init__(self, min_interval: float = 1.25, jitter: float = 0.0) -> None:
        self._min = max(0.0, float(min_interval))
        self._jitter = max(0.0, float(jitter))
        self._lock = threading.Lock()
        self._next_ok_at = 0.0  # monotonic timestamp (seconds)

    def wait(self) -> None:
        delay = self.reserve()
        if delay > 0:
            time.sleep(delay)

    def reserve(self) -> float:
        """Take the next free slot without blocking, and return the seconds to wait for it."""
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_ok_at)
            spacing = self._min + (random.uniform(0.0, self._jitter) if self._jitter else 0.0)
            self._next_ok_at = start + spacing
            return start - now

    def cool_down(self, extra_seconds: float) -> None:
        if extra_seconds <= 0:
            return
        with self._lock:
            self._next_ok_at = max(self._next_ok_at, time.monotonic() + float(extra_seconds))


# One limiter per account (the scope key), shared by every client of that account in the process.
SCOPED_LIMITERS: dict[str, RateLimiter] = {}


def _parse_retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)  # prefer seconds
    except Exception:
        return None


def wrap_session_request(
    request_func: Callable[..., requests.Response],
    limiter: RateLimiter,
    rl_methods: frozenset[str] | set[str] | None = None,
    max_retry_after: float = 60.0,
    max_retries_on_429: int = 4,
    default_timeout: TimeoutType | None = 15.0,
) -> Callable[..., requests.Response]:
    """Wrap requests.Session.request with rate limiting, 429 handling, and default timeout."""
    import time as _time

    methods = rl_methods if rl_methods is not None else RL_DEFAULT_METHODS

    def _wrapped(method: str, url: str, **kwargs: Any) -> requests.Response:
        m = (method or "").upper()
        if m in methods:
            limiter.wait()

        if default_timeout is not None and "timeout" not in kwargs:
            kwargs["timeout"] = default_timeout

        retries = 0
        backoff = 1.0
        while True:
            resp = request_func(method, url, **kwargs)
            status = getattr(resp, "status_code", None)
            if status in (429, 423):
                retry_after = _parse_retry_after_seconds(getattr(resp, "headers", {}).get("Retry-After"))
                delay = min(float(max_retry_after), retry_after or backoff)
                limiter.cool_down(delay)
                if retries >= max_retries_on_429:
                    _LOGGER.warning(
                        "Frigidaire API returned HTTP %s for %s %s; giving up after %d %s",
                        status,
                        m,
                        url,
                        retries,
                        "retry" if retries == 1 else "retries",
                    )
                    return resp
                # Warn once so throttling is visible even when the retry succeeds; keep the
                # rest at DEBUG so sustained throttling doesn't flood the log every poll.
                level = logging.WARNING if retries == 0 else logging.DEBUG
                _LOGGER.log(
                    level,
                    "Frigidaire API returned HTTP %s for %s %s; retrying in %.1fs (retry %d of %d)",
                    status,
                    m,
                    url,
                    delay,
                    retries + 1,
                    max_retries_on_429,
                )
                _time.sleep(delay)
                retries += 1
                backoff = min(float(max_retry_after), backoff * 2.0)
                continue
            return resp

    return _wrapped


class ThrottledResponse(Protocol):
    @property
    def status(self) -> int: ...

    @property
    def retry_after(self) -> str | None: ...


_R = TypeVar("_R", bound=ThrottledResponse)


async def send_throttled(
    send: Callable[[], Awaitable[_R]],
    method: str,
    url: str,
    limiter: RateLimiter,
    rl_methods: frozenset[str] | set[str] | None = None,
    max_retry_after: float = 60.0,
    max_retries_on_429: int = 4,
) -> _R:
    """The async counterpart of :func:`wrap_session_request`: rate limiting and 429/423 retries around ``send``."""
    m = (method or "").upper()
    methods = rl_methods if rl_methods is not None else RL_DEFAULT_METHODS
    if m in methods:
        delay = limiter.reserve()
        if delay > 0:
            await asyncio.sleep(delay)

    retries = 0
    backoff = 1.0
    while True:
        resp = await send()
        status = resp.status
        if status not in (429, 423):
            return resp
        retry_after = _parse_retry_after_seconds(resp.retry_after)
        delay = min(float(max_retry_after), retry_after or backoff)
        limiter.cool_down(delay)
        if retries >= max_retries_on_429:
            _LOGGER.warning(
                "Frigidaire API returned HTTP %s for %s %s; giving up after %d %s",
                status,
                m,
                url,
                retries,
                "retry" if retries == 1 else "retries",
            )
            return resp
        level = logging.WARNING if retries == 0 else logging.DEBUG
        _LOGGER.log(
            level,
            "Frigidaire API returned HTTP %s for %s %s; retrying in %.1fs (retry %d of %d)",
            status,
            m,
            url,
            delay,
            retries + 1,
            max_retries_on_429,
        )
        await asyncio.sleep(delay)
        retries += 1
        backoff = min(float(max_retry_after), backoff * 2.0)
