"""Fixtures for the password backend's tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
import responses
from aioresponses import aioresponses

from tests.password.helpers import HttpMock, reset_scoped_state


@pytest.fixture(autouse=True)
def _reset_scoped_state() -> None:
    """Each test gets a fresh limiter and re-auth lock scope so neither leaks across tests."""
    reset_scoped_state()


@pytest.fixture
def http() -> Iterator[HttpMock]:
    """Mock aiohttp for the async password backend; nothing reaches the network."""
    with aioresponses() as mock:
        yield HttpMock(mock)


@pytest.fixture
def no_requests() -> Iterator[None]:
    """Fail any request made through ``requests``: the async backend must not use it."""
    with responses.RequestsMock(assert_all_requests_are_fired=False):
        yield
