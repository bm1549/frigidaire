"""Tests for RateLimiter and send_throttled."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from frigidaire.backends.password.rate_limit import RateLimiter, _parse_retry_after_seconds, send_throttled

# --- _parse_retry_after_seconds ---


@pytest.mark.parametrize(
    "value,expected",
    [("2", 2.0), ("0.5", 0.5), ("0", 0.0), ("", None), (None, None), ("not-a-number", None)],
)
def test_parse_retry_after(value: str | None, expected: float | None) -> None:
    assert _parse_retry_after_seconds(value) == expected


# --- RateLimiter ---


class FakeClock:
    """Replaces time.monotonic and asyncio.sleep: sleeping moves the clock instead of waiting."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleep_calls: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleep_calls.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    c = FakeClock()
    monkeypatch.setattr("frigidaire.backends.password.rate_limit.time.monotonic", c.monotonic)
    monkeypatch.setattr("frigidaire.backends.password.rate_limit.asyncio.sleep", c.sleep)
    return c


def test_first_slot_is_free(clock: FakeClock) -> None:
    assert RateLimiter(min_interval=1.0).reserve() == 0.0


def test_the_next_slot_is_min_interval_later(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=1.0)
    limiter.reserve()
    clock.now = 0.25
    assert limiter.reserve() == pytest.approx(0.75)


def test_concurrent_callers_queue_up(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=1.0)
    assert [limiter.reserve() for _ in range(3)] == [0.0, 1.0, 2.0]


def test_a_slot_after_the_interval_is_free(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=1.0)
    limiter.reserve()
    clock.now = 5.0
    assert limiter.reserve() == 0.0


def test_jitter_adds_up_to_its_bound(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=1.0, jitter=0.5)
    limiter.reserve()
    assert 1.0 <= limiter.reserve() <= 1.5


def test_cool_down_pushes_the_next_slot_back(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=0.0)
    limiter.cool_down(3.0)
    assert limiter.reserve() == pytest.approx(3.0)


def test_cool_down_never_brings_the_next_slot_forward(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=10.0)
    limiter.reserve()
    limiter.cool_down(1.0)
    limiter.cool_down(-5.0)
    assert limiter.reserve() == pytest.approx(10.0)


# --- send_throttled ---


@dataclass
class Resp:
    status: int
    retry_after: str | None = None


class Server:
    """Answers each send with the next response, counting the sends."""

    def __init__(self, *responses: Resp) -> None:
        self._responses = list(responses)
        self.sends = 0

    async def __call__(self) -> Resp:
        self.sends += 1
        return self._responses.pop(0)


async def test_a_success_passes_through(clock: FakeClock) -> None:
    server = Server(Resp(200))
    assert (await send_throttled(server, "GET", "https://x", RateLimiter(0.0))).status == 200
    assert server.sends == 1 and clock.sleep_calls == []


async def test_writes_wait_for_their_slot_and_reads_do_not(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=2.0)
    for method in ("PUT", "POST", "GET"):
        await send_throttled(Server(Resp(200)), method, "https://x", limiter)
    assert clock.sleep_calls == [2.0]


async def test_rl_methods_choose_what_is_throttled(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=2.0)
    for _ in range(2):
        await send_throttled(Server(Resp(200)), "GET", "https://x", limiter, rl_methods={"GET"})
    assert clock.sleep_calls == [2.0]


async def test_a_429_waits_for_retry_after_then_retries(clock: FakeClock) -> None:
    server = Server(Resp(429, "3"), Resp(200))
    assert (await send_throttled(server, "GET", "https://x", RateLimiter(0.0))).status == 200
    assert server.sends == 2 and clock.sleep_calls == [3.0]


async def test_a_423_is_retried_like_a_429(clock: FakeClock) -> None:
    server = Server(Resp(423), Resp(200))
    assert (await send_throttled(server, "GET", "https://x", RateLimiter(0.0))).status == 200
    assert clock.sleep_calls == [1.0]


async def test_without_retry_after_the_backoff_doubles(clock: FakeClock) -> None:
    server = Server(Resp(429), Resp(429), Resp(429), Resp(200))
    await send_throttled(server, "GET", "https://x", RateLimiter(0.0))
    assert clock.sleep_calls == [1.0, 2.0, 4.0]


async def test_the_last_429_is_returned_after_max_retries(clock: FakeClock) -> None:
    server = Server(Resp(429), Resp(429), Resp(429))
    assert (await send_throttled(server, "GET", "https://x", RateLimiter(0.0), max_retries_on_429=2)).status == 429
    assert server.sends == 3


async def test_retry_after_is_capped_by_max_retry_after(clock: FakeClock) -> None:
    server = Server(Resp(429, "9999"), Resp(200))
    await send_throttled(server, "GET", "https://x", RateLimiter(0.0), max_retry_after=5.0)
    assert clock.sleep_calls == [5.0]


async def test_a_429_cools_down_the_accounts_writes(clock: FakeClock) -> None:
    limiter = RateLimiter(min_interval=0.0)
    await send_throttled(Server(Resp(429, "4"), Resp(200)), "GET", "https://x", limiter)
    clock.now = 0.0
    assert limiter.reserve() == pytest.approx(4.0)


# --- logging ---


async def test_a_429_retry_is_logged_as_warning(clock: FakeClock, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="frigidaire.rate_limit"):
        await send_throttled(Server(Resp(429, "2"), Resp(200)), "GET", "https://api.example/appliances", RateLimiter(0))

    assert len(caplog.records) == 1
    assert caplog.records[0].name == "frigidaire.rate_limit"
    assert "HTTP 429" in caplog.text
    assert "GET https://api.example/appliances" in caplog.text
    assert "retrying in 2.0s" in caplog.text


async def test_giving_up_is_logged_as_warning(clock: FakeClock, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="frigidaire.rate_limit"):
        server = Server(Resp(429), Resp(429))
        await send_throttled(server, "PUT", "https://api.example/command", RateLimiter(0), max_retries_on_429=1)

    assert "giving up after 1 retry" in caplog.text
    assert caplog.text.count("HTTP 429") == 2


async def test_later_retries_are_logged_at_debug(clock: FakeClock, caplog: pytest.LogCaptureFixture) -> None:
    """Only the first retry warns; sustained throttling stays out of the user's log."""
    server = Server(Resp(429, "1"), Resp(429, "1"), Resp(429, "1"), Resp(200))
    with caplog.at_level("DEBUG", logger="frigidaire.rate_limit"):
        await send_throttled(server, "GET", "https://api.example/appliances", RateLimiter(0))

    records = [r for r in caplog.records if r.name == "frigidaire.rate_limit"]
    assert [r.levelname for r in records] == ["WARNING", "DEBUG", "DEBUG"]


async def test_a_success_logs_nothing(clock: FakeClock, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("DEBUG", logger="frigidaire.rate_limit"):
        await send_throttled(Server(Resp(200)), "GET", "https://api.example/appliances", RateLimiter(0))
    assert caplog.text == ""
