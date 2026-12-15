"""Constants and helpers for the password backend's tests. Only tests under ``tests/password`` use them."""

from __future__ import annotations

import base64
import inspect
import json
from dataclasses import dataclass, field
from typing import Any, TypeVar
from unittest import mock

import responses
from aiohttp import ClientResponse
from aioresponses import aioresponses

from frigidaire.backends.password.async_transport import _SCOPED_ASYNC_REAUTH_LOCKS
from frigidaire.backends.password.sync_client import Frigidaire
from frigidaire.backends.password.transport import _SCOPED_LIMITERS, _SCOPED_REAUTH_LOCKS, PasswordTransport

_T = TypeVar("_T", bound=PasswordTransport)

# Default kwargs that disable rate limiting and 429 retries — tests should
# spread these into PasswordTransport() and PasswordBackend() constructors so they run instantly.
NO_RATE_LIMIT: dict[str, object] = {
    "rate_limit_min_interval": 0.0,
    "rate_limit_jitter": 0.0,
    "max_retries_on_429": 0,
}

GLOBAL_URL = "https://api.ocp.electrolux.one"
REGIONAL_URL = "https://api.us.ocp.electrolux.one"
IDENTITY_DOMAIN = "us1-id.gigya.com"

USERS_CURRENT_URL = f"{REGIONAL_URL}/one-account-user/api/v1/users/current?countryDetails=true"
APPLIANCES_URL = f"{REGIONAL_URL}/appliance/api/v2/appliances?includeMetadata=true"
COMMAND_URL = f"{REGIONAL_URL}/appliance/api/v2/appliances/{{}}/command"
CAPABILITIES_URL = f"{REGIONAL_URL}/appliance/api/v2/appliances/{{}}/capabilities"

# A throwaway base64 secret so accounts.getJWT signature generation succeeds in tests.
FAKE_SESSION_SECRET = base64.b64encode(b"\x00" * 16).decode()


def reset_scoped_state() -> None:
    """Forget every account's rate limiter and re-auth lock, so neither leaks across tests."""
    _SCOPED_LIMITERS.clear()
    _SCOPED_REAUTH_LOCKS.clear()
    _SCOPED_ASYNC_REAUTH_LOCKS.clear()


def make_authenticated_client(**overrides: object) -> PasswordTransport:
    """A password transport that skips the full auth flow by presenting a valid session_key.

    Rate limiting and 429 retries are disabled by default to keep tests fast and deterministic;
    callers exercising those features can pass them via overrides.

    Caller must be inside @responses.activate so the test_connection() GET is intercepted.
    """
    return _authenticated(PasswordTransport, overrides)


def make_sync_client(**overrides: object) -> Frigidaire:
    """The same, for the synchronous ``Frigidaire`` client."""
    return _authenticated(Frigidaire, overrides)


def _authenticated(cls: type[_T], overrides: dict[str, object]) -> _T:
    responses.add(responses.GET, USERS_CURRENT_URL, json={"id": "x"}, status=200)
    kwargs: dict[str, object] = {
        "username": "u",
        "password": "p",
        "session_key": "valid-key",
        "regional_base_url": REGIONAL_URL,
        **NO_RATE_LIMIT,
        **overrides,
    }
    return cls(**kwargs)  # type: ignore[arg-type]


# --- the async backend, on aiohttp ---


# aioresponses 0.7.9 builds responses without the stream_writer that aiohttp 3.14 requires.
_NEEDS_STREAM_WRITER = "stream_writer" in inspect.signature(ClientResponse.__init__).parameters


class _Response(ClientResponse):
    def __init__(self, method: str, url: Any, **kwargs: Any) -> None:
        if _NEEDS_STREAM_WRITER:
            kwargs.setdefault("stream_writer", mock.Mock(output_size=0))
        super().__init__(method, url, **kwargs)


@dataclass(frozen=True)
class Call:
    method: str
    url: str
    headers: dict[str, str]
    body: str | None
    options: dict[str, object] = field(default_factory=dict)
    """The other keyword arguments of the request, such as ``timeout`` and ``ssl``."""

    def json(self) -> object:
        assert self.body is not None
        return json.loads(self.body)


@dataclass
class HttpMock:
    """``aioresponses`` with every request logged in order, for the async password backend.

    A response added with ``repeat=False`` answers once, so a URL can be given a sequence of
    answers; with the default ``repeat=True`` it answers every request, and the first one added
    for a URL wins.
    """

    mock: aioresponses
    calls: list[Call] = field(default_factory=list)

    def add(
        self,
        method: str,
        url: str,
        *,
        json: object = None,
        status: int = 200,
        body: str | bytes = "",
        headers: dict[str, str] | None = None,
        repeat: bool = True,
        exception: Exception | None = None,
    ) -> None:
        def log(request_url: object, **kwargs: object) -> None:
            sent = kwargs.get("headers")
            data = kwargs.get("data")
            options = {k: v for k, v in kwargs.items() if k not in ("headers", "data")}
            self.calls.append(
                Call(method, str(request_url), dict(sent) if isinstance(sent, dict) else {}, data, options)  # type: ignore[arg-type]
            )

        self.mock.add(
            url,
            method,
            status=status,
            payload=json,
            body=body,
            headers=headers,
            repeat=repeat,
            exception=exception,
            callback=log,
            response_class=_Response,
        )

    def urls(self) -> list[str]:
        return [c.url for c in self.calls]

    def to(self, url: str) -> list[Call]:
        return [c for c in self.calls if c.url == url]


LOGIN_URLS = [
    f"{GLOBAL_URL}/one-account-authorization/api/v1/token",
    f"{GLOBAL_URL}/one-account-user/api/v1/identity-providers?brand=frigidaire&countryCode=US",
    f"https://socialize.{IDENTITY_DOMAIN}/socialize.getIDs",
    f"https://accounts.{IDENTITY_DOMAIN}/accounts.login",
    f"https://accounts.{IDENTITY_DOMAIN}/accounts.getJWT",
    f"{REGIONAL_URL}/one-account-authorization/api/v1/token",
]


def stub_full_login(http: HttpMock, final_token: str = "FINAL-ACCESS-TOKEN", *, repeat: bool = True) -> None:
    """The happy-path login chain, as ``test_authenticate._stub_full_auth`` sets it up for ``responses``."""
    http.add("POST", LOGIN_URLS[0], json={"accessToken": "temp-bootstrap-token"}, repeat=repeat)
    http.add(
        "GET",
        LOGIN_URLS[1],
        json=[{"domain": IDENTITY_DOMAIN, "apiKey": "gigya-api-key", "httpRegionalBaseUrl": REGIONAL_URL}],
        repeat=repeat,
    )
    http.add("POST", LOGIN_URLS[2], json={"gmid": "GMID", "ucid": "UCID"}, repeat=repeat)
    http.add(
        "POST",
        LOGIN_URLS[3],
        json={"sessionInfo": {"sessionToken": "SESSION-TOK", "sessionSecret": FAKE_SESSION_SECRET}},
        repeat=repeat,
    )
    http.add("POST", LOGIN_URLS[4], json={"id_token": "JWT-TOKEN"}, repeat=repeat)
    http.add("POST", LOGIN_URLS[5], json={"accessToken": final_token}, repeat=repeat)
