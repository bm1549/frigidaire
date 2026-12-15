"""The password backend: login, records from the one list call, and errors, all on the event loop.

The async transport underneath is tested in test_async_transport.py; the sync transport of the 1.x
client in the other test_* modules. Command sequences are tested once, as plans, in
tests/test_planners.py.
"""

from __future__ import annotations

import threading
from pathlib import Path

import aiohttp
import pytest

from frigidaire import (
    AuthenticationError,
    Backend,
    FrigidaireException,
    JsonFileSessionStore,
    Mode,
    PasswordBackend,
    SessionCapError,
)
from frigidaire.backends.password import AsyncPasswordTransport
from frigidaire.testing import DEHUMIDIFIER, LEGACY_AC
from tests.password.helpers import (
    APPLIANCES_URL,
    CAPABILITIES_URL,
    COMMAND_URL,
    LOGIN_URLS,
    NO_RATE_LIMIT,
    REGIONAL_URL,
    USERS_CURRENT_URL,
    HttpMock,
    stub_full_login,
)

pytestmark = pytest.mark.usefixtures("no_requests")

PASSWORD = "test-password-do-not-leak"


def _backend(**overrides: object) -> PasswordBackend:
    kwargs: dict[str, object] = {"session_key": "valid-key", "regional_base_url": REGIONAL_URL, **NO_RATE_LIMIT}
    kwargs.update(overrides)
    return PasswordBackend("user@example.com", PASSWORD, **kwargs)  # type: ignore[arg-type]


def test_implements_the_protocol_without_live_updates() -> None:
    backend = _backend()
    assert isinstance(backend, Backend)
    assert backend.supports_live_updates is False


def test_repr_hides_the_password() -> None:
    assert PASSWORD not in repr(_backend())


async def test_connect_runs_the_full_login_and_reports_the_username(http: HttpMock) -> None:
    stub_full_login(http)
    backend = PasswordBackend("user@example.com", PASSWORD, **NO_RATE_LIMIT)  # type: ignore[arg-type]

    await backend.connect()

    assert isinstance(backend.transport, AsyncPasswordTransport)
    assert backend.transport.session_key == "FINAL-ACCESS-TOKEN"
    assert await backend.account_email() == "user@example.com"
    assert http.urls() == LOGIN_URLS
    await backend.close()


async def test_connect_reuses_a_stored_session(http: HttpMock, tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "s.json"))
    store.save("STORED-KEY", REGIONAL_URL)
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})

    backend = PasswordBackend("u@example.com", PASSWORD, session_store=store, **NO_RATE_LIMIT)  # type: ignore[arg-type]
    await backend.connect()

    assert backend.transport is not None
    assert backend.transport.session_key == "STORED-KEY"
    assert http.urls() == [USERS_CURRENT_URL]
    assert http.calls[0].headers["Authorization"] == "Bearer STORED-KEY"
    await backend.close()


async def test_a_new_login_is_written_to_the_store(http: HttpMock, tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "s.json"))
    stub_full_login(http)

    backend = PasswordBackend("u@example.com", PASSWORD, session_store=store, **NO_RATE_LIMIT)  # type: ignore[arg-type]
    await backend.connect()

    assert store.load() == ("FINAL-ACCESS-TOKEN", REGIONAL_URL)
    await backend.close()


async def test_connecting_again_validates_the_session_instead_of_logging_in(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    backend = _backend()
    await backend.connect()
    transport = backend.transport

    await backend.connect()

    assert backend.transport is transport
    assert http.urls() == [USERS_CURRENT_URL, USERS_CURRENT_URL]
    await backend.close()


async def test_rejected_password_raises_authentication_error_without_the_password(http: HttpMock) -> None:
    http.add("POST", LOGIN_URLS[3], json={"errorCode": 403042, "errorMessage": "Invalid LoginID"})
    stub_full_login(http)  # added after, so the rejection above answers accounts.login
    backend = PasswordBackend("user@example.com", PASSWORD, **NO_RATE_LIMIT)  # type: ignore[arg-type]

    with pytest.raises(AuthenticationError) as exc_info:
        await backend.connect()

    assert PASSWORD not in str(exc_info.value)
    assert backend.transport is None


async def test_a_failed_first_connect_closes_what_it_opened(http: HttpMock, monkeypatch: pytest.MonkeyPatch) -> None:
    http.add("POST", LOGIN_URLS[0], status=500)
    closed: list[AsyncPasswordTransport] = []
    real_close = AsyncPasswordTransport.close

    async def close(self: AsyncPasswordTransport) -> None:
        closed.append(self)
        await real_close(self)

    monkeypatch.setattr(AsyncPasswordTransport, "close", close)
    backend = PasswordBackend("user@example.com", PASSWORD, **NO_RATE_LIMIT)  # type: ignore[arg-type]

    with pytest.raises(FrigidaireException):
        await backend.connect()

    assert len(closed) == 1 and closed[0]._http is None
    assert backend.transport is None


async def test_methods_connect_first_when_needed(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC])
    capabilities_url = CAPABILITIES_URL.format("AC-LEGACY-1")
    http.add("GET", capabilities_url, json={})
    backend = _backend()

    records = await backend.fetch_records()

    assert [r["applianceId"] for r in records] == ["AC-LEGACY-1"]
    assert http.urls() == [USERS_CURRENT_URL, APPLIANCES_URL, capabilities_url]
    await backend.close()


async def test_requests_run_on_the_event_loop_thread(http: HttpMock, monkeypatch: pytest.MonkeyPatch) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json=[])
    threads: list[threading.Thread] = []
    real_request = aiohttp.ClientSession._request

    async def spy(self: aiohttp.ClientSession, *args: object, **kwargs: object) -> object:
        threads.append(threading.current_thread())
        return await real_request(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(aiohttp.ClientSession, "_request", spy)
    backend = _backend()

    await backend.fetch_records()

    assert threads and all(thread is threading.current_thread() for thread in threads)
    await backend.close()


async def test_fetch_record_filters_the_one_list_call(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC, DEHUMIDIFIER])
    backend = _backend()

    record = await backend.fetch_record("DH-1")

    assert record == DEHUMIDIFIER
    assert len(http.to(APPLIANCES_URL)) == 1
    await backend.close()


async def test_fetch_record_of_an_appliance_not_on_the_account_raises(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC])
    backend = _backend()
    with pytest.raises(FrigidaireException, match="not on the account"):
        await backend.fetch_record("DH-1")
    await backend.close()


async def test_send_puts_one_property(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    command_url = COMMAND_URL.format("AC-LEGACY-1")
    http.add("PUT", command_url, json={})
    backend = _backend()

    await backend.send("AC-LEGACY-1", "mode", Mode.COOL)

    assert [c.json() for c in http.to(command_url)] == [{"mode": "COOL"}]
    await backend.close()


async def test_session_cap_propagates_without_logging_in_again(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json={"error": "cas_3403"}, status=429)
    stub_full_login(http)
    backend = _backend()

    with pytest.raises(SessionCapError):
        await backend.fetch_records()

    assert all("accounts.login" not in url for url in http.urls())
    await backend.close()


async def test_listen_is_not_supported() -> None:
    with pytest.raises(NotImplementedError):
        await _backend().listen(lambda record: None, lambda: None, lambda: None)


async def test_close_releases_the_http_session_it_opened(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    backend = _backend()
    await backend.close()  # before connect: nothing to close
    await backend.connect()
    assert backend.transport is not None
    opened = backend.transport._http
    assert opened is not None and not opened.closed

    await backend.close()

    assert opened.closed


async def test_a_session_passed_in_is_used_and_left_open(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    async with aiohttp.ClientSession() as session:
        backend = _backend(session=session)
        await backend.connect()
        assert backend.transport is not None
        assert backend.transport._http is session

        await backend.close()

        assert not session.closed
