"""Fixtures for the password backend's tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from aioresponses import aioresponses

from tests.password.helpers import HttpMock, reset_scoped_state


@pytest.fixture(autouse=True)
def _reset_scoped_state() -> None:
    """Each test gets a fresh limiter and re-auth lock scope so neither leaks across tests."""
    reset_scoped_state()


@pytest.fixture
def http() -> Iterator[HttpMock]:
    """Mock aiohttp; nothing reaches the network."""
    with aioresponses() as mock:
        yield HttpMock(mock)
