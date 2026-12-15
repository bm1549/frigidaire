"""The password transport on aiohttp: the login, sessions, retries, limits and parsing."""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
from pathlib import Path
from urllib.parse import parse_qs

import aiohttp
import pytest

from frigidaire import AuthenticationError, FrigidaireException, JsonFileSessionStore, LoginError, SessionCapError
from frigidaire.backends.password import transport as transport_module
from frigidaire.backends.password.protocol import CLIENT_SECRET, FRIGIDAIRE_API_KEY
from frigidaire.backends.password.rate_limit import SCOPED_LIMITERS
from frigidaire.backends.password.transport import PasswordTransport
from frigidaire.testing import LEGACY_AC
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

PASSWORD = "test-password-do-not-leak"


def _transport(**overrides: object) -> PasswordTransport:
    kwargs: dict[str, object] = {"session_key": "valid-key", "regional_base_url": REGIONAL_URL, **NO_RATE_LIMIT}
    kwargs.update(overrides)
    return PasswordTransport("user@example.com", PASSWORD, **kwargs)  # type: ignore[arg-type]


@pytest.fixture
async def transport() -> PasswordTransport:
    """A transport with a valid session, which nothing has been sent on yet."""
    t = _transport()
    yield t  # type: ignore[misc]
    await t.close()


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the async sleeps of retries and throttling instead of waiting."""
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    monkeypatch.setattr("frigidaire.backends.password.rate_limit.asyncio.sleep", fake_sleep)
    monkeypatch.setattr("frigidaire.backends.password.transport.asyncio.sleep", fake_sleep)
    return sleeps


def _form(body: str | None) -> dict[str, str]:
    assert body is not None
    return {k: v for k, (v,) in parse_qs(body, keep_blank_values=True).items()}


# --- login ---


async def test_the_login_sends_the_apps_six_requests(http: HttpMock) -> None:
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None)
    await t.authenticate()
    await t.close()

    assert http.urls() == LOGIN_URLS
    assert [c.method for c in http.calls] == ["POST", "GET", "POST", "POST", "POST", "POST"]
    token, providers, get_ids, login, get_jwt, exchange = http.calls

    assert token.json() == {
        "grantType": "client_credentials",
        "clientId": "FrigidaireOneApp",
        "clientSecret": CLIENT_SECRET,
        "scope": "",
    }
    assert token.headers["Authorization"] == "Bearer"
    assert token.headers["x-api-key"] == FRIGIDAIRE_API_KEY
    assert token.headers["Content-Type"] == "application/json"
    assert providers.headers["Authorization"] == "Bearer temp-bootstrap-token"
    assert "Content-Type" not in providers.headers

    for gigya in (get_ids, login, get_jwt):
        assert gigya.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert gigya.headers["User-Agent"].startswith("Dalvik/")
        assert _form(gigya.body)["apiKey"] == "gigya-api-key"
        assert _form(gigya.body)["nonce"]
    assert _form(login.body)["loginID"] == "user@example.com"
    assert _form(login.body)["password"] == PASSWORD
    assert (_form(login.body)["gmid"], _form(login.body)["ucid"]) == ("GMID", "UCID")
    assert _form(get_jwt.body)["oauth_token"] == "SESSION-TOK"
    assert _form(get_jwt.body)["sig"]

    assert exchange.json() == {
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "clientId": "FrigidaireOneApp",
        "idToken": "JWT-TOKEN",
        "scope": "",
    }
    assert t.session_key == "FINAL-ACCESS-TOKEN"
    assert t.regional_base_url == REGIONAL_URL


async def test_the_identity_provider_is_looked_up_for_the_country(http: HttpMock) -> None:
    url = f"{LOGIN_URLS[1].split('?')[0]}?brand=frigidaire&countryCode=CA"
    http.add("GET", url, json=[])
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None, country_code="CA")

    with pytest.raises(FrigidaireException, match="identity-providers response: empty"):
        await t.authenticate()

    assert http.urls()[1] == url
    await t.close()


async def test_the_login_carries_the_password_only_to_the_identity_provider(http: HttpMock) -> None:
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None)
    await t.authenticate()
    await t.close()

    carrying = [c.url for c in http.calls if c.body and PASSWORD in c.body]
    assert carrying == [LOGIN_URLS[3]]
    assert http.calls[1].headers["Authorization"] == "Bearer temp-bootstrap-token"


@pytest.mark.parametrize(
    ("error_code", "error"),
    # Invalid credentials and a disabled account are rejections; 206001 (registration pending,
    # HA issue #77) recovers on its own, so callers must retry rather than ask for a password.
    [(403042, AuthenticationError), (403041, AuthenticationError), (206001, LoginError)],
)
async def test_a_login_without_a_session_tells_rejected_credentials_from_other_states(
    http: HttpMock, error_code: int, error: type[Exception]
) -> None:
    http.add("POST", LOGIN_URLS[3], json={"errorCode": error_code})
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None)

    with pytest.raises(error) as exc_info:
        await t.authenticate()

    assert (type(exc_info.value) is AuthenticationError) == (error is AuthenticationError)
    assert PASSWORD not in str(exc_info.value)
    await t.close()


async def test_a_login_without_the_final_token_fails(http: HttpMock) -> None:
    http.add("POST", LOGIN_URLS[5], json={"nope": 1})
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None)

    with pytest.raises(FrigidaireException, match="accessToken was not in response"):
        await t.authenticate()
    await t.close()


async def test_an_invalid_session_falls_back_to_a_full_login(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, status=401)
    stub_full_login(http)
    t = _transport()

    await t.authenticate()

    assert http.urls() == [USERS_CURRENT_URL, *LOGIN_URLS]
    assert t.session_key == "FINAL-ACCESS-TOKEN"
    await t.close()


async def test_a_session_at_the_cap_is_never_replaced_by_a_new_login(http: HttpMock) -> None:
    http.add("GET", USERS_CURRENT_URL, json={"error": "cas_3403"}, status=429)
    stub_full_login(http)
    t = _transport()

    with pytest.raises(SessionCapError):
        await t.authenticate()

    assert http.urls() == [USERS_CURRENT_URL]
    await t.close()


async def test_a_session_without_a_regional_url_is_not_used(http: HttpMock) -> None:
    stub_full_login(http)
    t = _transport(regional_base_url=None)

    await t.authenticate()

    assert http.urls() == LOGIN_URLS
    await t.close()


# --- the session store ---


async def test_the_store_is_read_once_and_holds_the_session_in_use(http: HttpMock, tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "s.json"))
    store.save("STORED-KEY", REGIONAL_URL)
    loads: list[bool] = []
    real_load = store.load

    def load() -> tuple[str | None, str | None]:
        loads.append(True)
        return real_load()

    store.load = load  # type: ignore[method-assign]
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    t = _transport(session_key=None, regional_base_url=None, session_store=store)

    await t.authenticate()
    await t.authenticate()

    assert loads == [True]
    assert t.session_key == "STORED-KEY"
    assert real_load() == ("STORED-KEY", REGIONAL_URL)
    await t.close()


async def test_a_session_key_passed_in_overrides_the_store(http: HttpMock, tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "s.json"))
    store.save("STORED-KEY", REGIONAL_URL)
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    t = _transport(session_store=store)

    await t.authenticate()

    assert http.calls[0].headers["Authorization"] == "Bearer valid-key"
    assert store.load() == ("valid-key", REGIONAL_URL)
    await t.close()


async def test_a_failing_store_never_sinks_the_login(http: HttpMock, caplog: pytest.LogCaptureFixture) -> None:
    class BrokenStore:
        def load(self) -> tuple[str | None, str | None]:
            return None, None

        def save(self, session_key: str, regional_base_url: str | None) -> None:
            raise OSError("disk full")

    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None, session_store=BrokenStore())

    await t.authenticate()

    assert t.session_key == "FINAL-ACCESS-TOKEN"
    assert "Session store failed to save the session" in caplog.text
    await t.close()


# --- re-authentication ---


async def test_a_transient_failure_retries_on_the_same_session(http: HttpMock, transport: PasswordTransport) -> None:
    http.add("GET", APPLIANCES_URL, status=500, json={"error": "boom"}, repeat=False)
    http.add("GET", APPLIANCES_URL, json=[])
    stub_full_login(http)

    assert await transport.get_appliances_raw() == []
    assert http.urls() == [APPLIANCES_URL, APPLIANCES_URL]


async def test_a_persistent_failure_logs_in_again_once(http: HttpMock, transport: PasswordTransport) -> None:
    http.add("GET", APPLIANCES_URL, status=500, repeat=False)
    http.add("GET", APPLIANCES_URL, status=500, repeat=False)
    http.add("GET", APPLIANCES_URL, json=[])
    stub_full_login(http, "NEW-KEY")

    assert await transport.get_appliances_raw() == []

    assert http.urls() == [APPLIANCES_URL, APPLIANCES_URL, *LOGIN_URLS, APPLIANCES_URL]
    assert http.calls[-1].headers["Authorization"] == "Bearer NEW-KEY"


async def test_session_max_retries_zero_makes_one_attempt(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, status=500)
    t = _transport(session_max_retries=0)

    with pytest.raises(FrigidaireException):
        await t.get_appliances_raw()

    assert http.urls() == [APPLIANCES_URL]
    await t.close()


async def test_the_retry_backoff_waits_between_attempts(http: HttpMock, no_sleep: list[float]) -> None:
    http.add("GET", APPLIANCES_URL, status=500)
    stub_full_login(http)
    t = _transport(session_retry_backoff=2.0)

    with pytest.raises(FrigidaireException):
        await t.get_appliances_raw()

    assert no_sleep == [2.0, 4.0]
    await t.close()


async def test_a_command_at_the_cap_is_not_retried(http: HttpMock, transport: PasswordTransport) -> None:
    command_url = COMMAND_URL.format("AC1")
    http.add("PUT", command_url, json={"error": "cas_3403"}, status=429)
    stub_full_login(http)

    with pytest.raises(SessionCapError):
        await transport.send_command("AC1", "mode", "COOL")

    assert http.urls() == [command_url]


async def test_a_command_retried_after_logging_in_carries_the_new_session(
    http: HttpMock, transport: PasswordTransport
) -> None:
    command_url = COMMAND_URL.format("AC1")
    http.add("PUT", command_url, status=401, repeat=False)
    http.add("PUT", command_url, status=401, repeat=False)
    http.add("PUT", command_url, json={})
    stub_full_login(http, "NEW-KEY")

    await transport.send_command("AC1", "mode", "COOL")

    puts = http.to(command_url)
    assert [c.headers["Authorization"] for c in puts] == ["Bearer valid-key", "Bearer valid-key", "Bearer NEW-KEY"]
    assert [c.json() for c in puts] == [{"mode": "COOL"}] * 3


async def test_concurrent_failures_log_in_again_once(http: HttpMock, monkeypatch: pytest.MonkeyPatch) -> None:
    t = _transport(session_max_retries=1)
    both_failed = asyncio.Barrier(2) if hasattr(asyncio, "Barrier") else None
    waiting: list[asyncio.Future[None]] = []
    logins: list[str] = []

    async def fake_authenticate() -> None:
        logins.append("login")
        await asyncio.sleep(0)
        t.session_key = f"new-key-{len(logins)}"

    monkeypatch.setattr(t, "authenticate", fake_authenticate)

    async def operation() -> str:
        if t.session_key == "valid-key":
            # Both fail on the original key before either recovers.
            if both_failed is not None:
                await both_failed.wait()
            else:  # Python 3.10
                future: asyncio.Future[None] = asyncio.get_running_loop().create_future()
                waiting.append(future)
                if len(waiting) == 2:
                    for f in waiting:
                        f.set_result(None)
                await future
            raise FrigidaireException("Request failed", status_code=401)
        assert t.session_key is not None
        return t.session_key

    results = await asyncio.gather(t._with_reauth(operation), t._with_reauth(operation))

    assert logins == ["login"]
    assert results == ["new-key-1", "new-key-1"]
    await t.close()


# --- appliances and capabilities ---


async def test_malformed_records_are_skipped_by_id(
    http: HttpMock, transport: PasswordTransport, caplog: pytest.LogCaptureFixture
) -> None:
    http.add("GET", APPLIANCES_URL, json=[{"applianceId": "BROKEN", "secret": "x"}, {"capabilities": "x"}])

    assert await transport.get_appliances_raw() == []
    assert "Skipping malformed appliance record (applianceId='BROKEN')" in caplog.text
    assert "secret" not in caplog.text


async def test_a_list_that_is_not_a_list_fails(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, json={"not": "a list"})
    t = _transport(session_max_retries=0)

    with pytest.raises(FrigidaireException, match="expected a list"):
        await t.get_appliances_raw()
    await t.close()


async def test_capabilities_are_read_once_and_copied_into_every_fetch(
    http: HttpMock, transport: PasswordTransport
) -> None:
    capabilities = {"mode": {"access": "readwrite"}}
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC])
    http.add("GET", CAPABILITIES_URL.format("AC-LEGACY-1"), json=capabilities)

    first = await transport.get_appliances_raw()
    second = await transport.get_appliances_raw()

    assert first[0]["applianceData"]["capabilities"] == capabilities
    assert second[0]["applianceData"]["capabilities"] == capabilities
    assert first[0]["applianceData"]["capabilities"] is not second[0]["applianceData"]["capabilities"]
    assert len(http.to(CAPABILITIES_URL.format("AC-LEGACY-1"))) == 1


@pytest.mark.parametrize(("status", "asked_again"), [(404, False), (405, False), (400, False), (500, True)])
async def test_a_failed_capabilities_read_is_retried_only_when_it_may_pass(
    http: HttpMock, transport: PasswordTransport, status: int, asked_again: bool
) -> None:
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC])
    http.add("GET", CAPABILITIES_URL.format("AC-LEGACY-1"), status=status)
    stub_full_login(http)

    records = await transport.get_appliances_raw()
    await transport.get_appliances_raw()

    assert "capabilities" not in records[0]["applianceData"]
    assert len(http.to(CAPABILITIES_URL.format("AC-LEGACY-1"))) == (2 if asked_again else 1)
    assert not any(url in LOGIN_URLS for url in http.urls())


async def test_a_capabilities_answer_that_is_not_an_object_leaves_them_unknown(
    http: HttpMock, transport: PasswordTransport
) -> None:
    http.add("GET", APPLIANCES_URL, json=[LEGACY_AC])
    http.add("GET", CAPABILITIES_URL.format("AC-LEGACY-1"), json=["not", "an", "object"])

    records = await transport.get_appliances_raw()

    assert "capabilities" not in records[0]["applianceData"]


async def test_a_record_that_carries_capabilities_is_left_as_it_is(
    http: HttpMock, transport: PasswordTransport
) -> None:
    record = json.loads(json.dumps(LEGACY_AC))
    record["applianceData"]["capabilities"] = {"own": {}}
    http.add("GET", APPLIANCES_URL, json=[record])

    records = await transport.get_appliances_raw()

    assert records[0]["applianceData"]["capabilities"] == {"own": {}}
    assert http.urls() == [APPLIANCES_URL]


# --- HTTP ---


async def test_writes_share_the_accounts_throttle_with_sync_clients(http: HttpMock, no_sleep: list[float]) -> None:
    command_url = COMMAND_URL.format("AC1")
    http.add("PUT", command_url, json={})
    http.add("GET", APPLIANCES_URL, json=[])
    t = _transport(rate_limit_min_interval=10.0, rate_limit_jitter=0.0)

    assert SCOPED_LIMITERS["user@example.com"] is t._limiter
    await t.get_appliances_raw()  # reads are not throttled
    await t.send_command("AC1", "mode", "COOL")
    await t.send_command("AC1", "mode", "DRY")

    assert len(no_sleep) == 1 and 9.0 < no_sleep[0] <= 10.0
    await t.close()


async def test_a_429_is_retried_after_the_retry_after_header(http: HttpMock, no_sleep: list[float]) -> None:
    http.add("GET", APPLIANCES_URL, status=429, headers={"Retry-After": "7"}, repeat=False)
    http.add("GET", APPLIANCES_URL, json=[])
    t = _transport(max_retries_on_429=2)

    assert await t.get_appliances_raw() == []
    assert no_sleep == [7.0]
    await t.close()


async def test_a_429_gives_up_after_the_last_retry(
    http: HttpMock, no_sleep: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    http.add("GET", APPLIANCES_URL, status=429, json={"error": "slow down"})
    t = _transport(max_retries_on_429=2, session_max_retries=0)

    with pytest.raises(FrigidaireException) as exc_info:
        await t.get_appliances_raw()

    assert exc_info.value.status_code == 429
    assert no_sleep == [1.0, 2.0]
    assert "giving up after 2 retries" in caplog.text
    await t.close()


@pytest.mark.parametrize(
    ("body", "headers", "expected"),
    [
        (b"", None, {}),
        (gzip.compress(b'{"a": 1}'), {"Content-Encoding": "gzip"}, {"a": 1}),
        # What aiohttp hands over for a gzipped body: already decoded, the header still there.
        (b'{"a": 3}', {"Content-Encoding": "gzip"}, {"a": 3}),
        (b'{"a": 2}', None, {"a": 2}),
    ],
)
async def test_bodies_are_parsed_as_the_sync_transport_parses_them(
    http: HttpMock, transport: PasswordTransport, body: bytes, headers: dict[str, str] | None, expected: object
) -> None:
    http.add("GET", USERS_CURRENT_URL, body=body, headers=headers)

    assert (
        await transport.get_request(REGIONAL_URL, "/one-account-user/api/v1/users/current?countryDetails=true", {})
        == expected
    )


async def test_a_body_that_is_not_json_fails(http: HttpMock, transport: PasswordTransport) -> None:
    http.add("GET", USERS_CURRENT_URL, body=b"<html>")

    with pytest.raises(FrigidaireException) as exc_info:
        await transport.get_request(REGIONAL_URL, "/one-account-user/api/v1/users/current?countryDetails=true", {})

    assert "unexpected response" in str(exc_info.value.__cause__)


async def test_a_timeout_is_a_frigidaire_exception(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, exception=asyncio.TimeoutError())
    t = _transport(session_max_retries=0)

    with pytest.raises(FrigidaireException) as exc_info:
        await t.get_appliances_raw()

    assert isinstance(exc_info.value.__cause__, asyncio.TimeoutError)
    await t.close()


async def test_failures_are_logged_with_credentials_redacted(http: HttpMock, caplog: pytest.LogCaptureFixture) -> None:
    http.add("POST", LOGIN_URLS[3], status=500, body=b'{"sessionInfo": "leaked-token"}')
    stub_full_login(http)
    t = _transport(session_key=None, regional_base_url=None)

    with caplog.at_level(logging.DEBUG), pytest.raises(FrigidaireException) as exc_info:
        await t.authenticate()

    logged = "\n".join(r.getMessage() for r in caplog.records)
    for secret in (PASSWORD, "leaked-token", "temp-bootstrap-token"):
        assert secret not in logged
    assert PASSWORD not in str(exc_info.value)
    assert exc_info.value.status_code == 500
    await t.close()


async def test_requests_use_the_timeout_and_verify_certificates(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, json=[])
    t = _transport(timeout=7.0)

    await t.get_appliances_raw()

    (call,) = http.calls
    assert call.options["timeout"] == aiohttp.ClientTimeout(total=7.0)
    assert call.options.get("ssl", True) is not False
    await t.close()


async def test_without_a_timeout_the_sessions_own_applies(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, json=[])
    t = _transport(timeout=None)

    await t.get_appliances_raw()

    assert http.calls[0].options.get("timeout") is None
    await t.close()


async def test_closing_twice_and_using_after_close_work(http: HttpMock) -> None:
    http.add("GET", APPLIANCES_URL, json=[])
    t = _transport()
    await t.get_appliances_raw()
    await t.close()
    await t.close()

    assert await t.get_appliances_raw() == []
    await t.close()


def test_repr_hides_the_password() -> None:
    assert PASSWORD not in repr(_transport())


def test_the_module_imports_no_requests() -> None:
    assert "requests" not in vars(transport_module)
