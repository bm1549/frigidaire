# SPDX-License-Identifier: MIT
"""Write throttling and 429/423 retries for the password backend."""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections.abc import Awaitable, Callable
from typing import Protocol, TypeVar

# Kept from 1.x, so existing log filters keep matching.
_LOGGER = logging.getLogger("frigidaire.rate_limit")

RL_DEFAULT_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class RateLimiter:
    """Ensures at least ``min_interval`` seconds (plus jitter) between the calls that take a slot.

    A caller takes the next free slot with :meth:`reserve` and sleeps for the delay it returns.
    Taking the slot first means concurrent callers queue up behind each other without a lock.
    """

    def __init__(self, min_interval: float = 1.25, jitter: float = 0.0) -> None:
        self._min = max(0.0, float(min_interval))
        self._jitter = max(0.0, float(jitter))
        self._next_ok_at = 0.0  # monotonic timestamp (seconds)

    def reserve(self) -> float:
        """Take the next free slot without blocking, and return the seconds to wait for it."""
        now = time.monotonic()
        start = max(now, self._next_ok_at)
        spacing = self._min + (random.uniform(0.0, self._jitter) if self._jitter else 0.0)
        self._next_ok_at = start + spacing
        return start - now

    def cool_down(self, extra_seconds: float) -> None:
        """Push the next free slot back to at least ``extra_seconds`` from now."""
        if extra_seconds <= 0:
            return
        self._next_ok_at = max(self._next_ok_at, time.monotonic() + float(extra_seconds))


# One limiter per account (the scope key), shared by every transport of that account in the process.
SCOPED_LIMITERS: dict[str, RateLimiter] = {}


def _parse_retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)  # prefer seconds
    except Exception:
        return None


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
    """Send with ``send``, throttled and retried.

    Methods in ``rl_methods`` (default: writes) first wait for a slot from ``limiter``. A 429 or
    423 is retried after its Retry-After (capped at ``max_retry_after``), or after a backoff that
    doubles from one second, at most ``max_retries_on_429`` times; each also cools the limiter
    down. The last 429 or 423 is returned for the caller to raise.
    """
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
        # Warn once so throttling is visible even when the retry succeeds; keep the rest at
        # DEBUG so sustained throttling does not flood the log every poll.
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
