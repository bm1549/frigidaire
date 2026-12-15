"""The email-and-password transport on aiohttp, for ``PasswordBackend``.

It speaks the same protocol as the blocking :class:`~.transport.PasswordTransport` of the 1.x sync
client (see :mod:`.protocol`) and keeps the same rules: reuse a stored session before logging in,
retry on the existing session before re-authenticating, never log in again after the session cap
(cas_3403), throttle writes per account, read each appliance's capabilities list once. Every
request runs on the event loop; only the session store, which may touch files, runs on a worker
thread.
"""

from __future__ import annotations

import asyncio
import copy
import gzip
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TypeVar
from urllib.parse import urlencode

import aiohttp

from ...exceptions import FrigidaireException, SessionCapError
from ..base import CommandValue, JsonObject, JsonValue, Record, is_record
from .protocol import (
    _NO_CAPABILITIES_STATUSES,
    APPLIANCES_PATH,
    SESSION_CAP_ERROR_CODE,
    USERS_CURRENT_PATH,
    LoginState,
    capabilities_path,
    command_path,
    frigidaire_headers,
    login_flow,
    raise_request_error,
)
from .rate_limit import SCOPED_LIMITERS, RateLimiter, send_throttled
from .session_store import SessionStore

_T = TypeVar("_T")

_LOGGER = logging.getLogger(__name__)

# Re-authentication is serialised per account, as in the sync transport: when several requests
# fail at once, only the first mints a new session. These are asyncio locks, so they are not
# shared with sync clients; the write throttle (SCOPED_LIMITERS) is.
_SCOPED_ASYNC_REAUTH_LOCKS: dict[str, asyncio.Lock] = {}


@dataclass(frozen=True)
class _Response:
    status: int
    content_encoding: str | None
    retry_after: str | None
    content: bytes


def _parse_response(response: _Response) -> JsonValue:
    """The body of a successful response; raises on any other status, with the platform error code."""
    if response.status != 200:
        # Extract the platform error code (e.g. cas_3403) so callers can classify the failure.
        error_code: str | None = None
        try:
            body = json.loads(response.content)
            if isinstance(body, dict) and isinstance(body.get("error"), str):
                error_code = body["error"]
        except Exception:
            pass
        error_class = SessionCapError if error_code == SESSION_CAP_ERROR_CODE else FrigidaireException
        raise error_class(
            f"Request failed with status {response.status}: {response.content!r}",
            status_code=response.status,
            error_code=error_code,
        )

    parsed: JsonValue
    try:
        if response.content_encoding == "gzip":
            # aiohttp has already decoded a gzipped body; a body gzipped twice, or one the header
            # mislabels, is handled as the sync transport handles it.
            try:
                parsed = json.loads(gzip.decompress(response.content).decode("utf-8"))
            except gzip.BadGzipFile:
                parsed = json.loads(response.content)
        elif response.content == b"":
            # The server says it was JSON, but it was not
            parsed = {}
        else:
            parsed = json.loads(response.content)
    except Exception as e:
        _LOGGER.error(e)
        raise FrigidaireException(f"Received an unexpected response:\n{response.content!r}") from e
    return parsed


class AsyncPasswordTransport:
    """The async HTTP client for the Frigidaire 2.0 API, signed in with email and password.

    Takes the arguments of :class:`~.transport.PasswordTransport`, plus ``session``: an aiohttp
    session to send requests on, which this transport never closes. Without one, it opens its own
    on first use and closes it in :meth:`close`. Nothing is sent until :meth:`authenticate`.
    """

    def __init__(
        self,
        username: str,
        password: str,
        *,
        session: aiohttp.ClientSession | None = None,
        session_key: str | None = None,
        regional_base_url: str | None = None,
        session_store: SessionStore | None = None,
        timeout: float | None = 15.0,
        country_code: str = "US",
        rate_limit_min_interval: float = 1.25,
        rate_limit_jitter: float = 0.25,
        rate_limit_methods: frozenset[str] | set[str] | None = None,
        rate_limit_scope_key: str | None = None,
        max_retries_on_429: int = 4,
        max_retry_after: float = 60.0,
        session_max_retries: int = 2,
        session_retry_backoff: float = 0.0,
    ) -> None:
        self.username = username
        self.password = password
        self.country_code = country_code
        self.session_key: str | None = session_key
        self.regional_base_url = regional_base_url
        self._session_store = session_store
        self._load_from_store = session_key is None and session_store is not None
        self._session_max_retries = session_max_retries
        self._session_retry_backoff = session_retry_backoff

        self._http = session
        self._owns_http = session is None
        self._timeout = aiohttp.ClientTimeout(total=timeout) if timeout is not None else None

        scope = rate_limit_scope_key or username
        self._limiter = SCOPED_LIMITERS.setdefault(scope, RateLimiter(rate_limit_min_interval, rate_limit_jitter))
        self._reauth_lock = _SCOPED_ASYNC_REAUTH_LOCKS.setdefault(scope, asyncio.Lock())
        self._rate_limit_methods = rate_limit_methods
        self._max_retries_on_429 = max_retries_on_429
        self._max_retry_after = max_retry_after

        self._capabilities: dict[str, JsonObject | None] = {}

    def __repr__(self) -> str:
        return f"AsyncPasswordTransport(username={self.username!r})"

    # --- authentication ---

    async def authenticate(self) -> None:
        """Reuse the current session if the server still accepts it, otherwise log in.

        The first call loads the session from the store, unless a session key was given. Either
        way the store ends up holding the session in use.

        :raises AuthenticationError: if the credentials are rejected
        :raises SessionCapError: if the stored session hit the active-session cap; no new login is tried
        :raises FrigidaireException: if any step fails or returns an unexpected response
        """
        if self._load_from_store:
            assert self._session_store is not None
            self.session_key, self.regional_base_url = await asyncio.to_thread(self._session_store.load)
            self._load_from_store = False

        if not self.regional_base_url:
            self.session_key = None

        if self.session_key:
            _LOGGER.debug("Authentication requested but session key is present, testing session key")
            try:
                await self.get_request(self.regional_base_url, USERS_CURRENT_PATH, self._headers("GET"))
                _LOGGER.debug("Session key is still valid, doing nothing")
                await self._persist_session()
                return
            except SessionCapError:
                # Logging in again would mint yet another session; that is what hit the cap.
                raise
            except FrigidaireException:
                _LOGGER.debug("Session key is invalid, re-authenticating")
                self.session_key = None

        await self._log_in()
        _LOGGER.debug("Authentication successful, storing new session key")
        await self._persist_session()

    async def _log_in(self) -> None:
        state = LoginState(self.session_key, self.regional_base_url)
        flow = login_flow(self.username, self.password, self.country_code, state)
        try:
            request = next(flow)
            while True:
                if request.method == "GET":
                    response = await self.get_request(request.base_url, request.path, request.headers)
                else:
                    response = await self.post_request(
                        request.base_url, request.path, request.headers, request.data, request.form_encoding
                    )
                request = flow.send(response)
                self.session_key, self.regional_base_url = state.session_key, state.regional_base_url
        except StopIteration:
            pass
        finally:
            flow.close()
            self.session_key, self.regional_base_url = state.session_key, state.regional_base_url

    async def _persist_session(self) -> None:
        """Hand the session in use to the store. Best-effort: a failing store must never sink authentication."""
        if self._session_store is None or self.session_key is None:
            return
        try:
            await asyncio.to_thread(self._session_store.save, self.session_key, self.regional_base_url)
        except Exception:
            _LOGGER.exception("Session store failed to save the session")

    async def _with_reauth(self, fn: Callable[[], Awaitable[_T]]) -> _T:
        """Run ``fn``, retrying on the existing session before falling back to re-authentication.

        As in the sync transport: a transient failure does not mean the session is invalid, and
        every new session counts towards Electrolux's cap (cas_3403), so the same session is
        retried first and only the last attempt logs in again. cas_3403 is never retried.
        Re-authentication is serialised per account, and a request that failed while another was
        logging in reuses that new session instead of minting its own.
        """
        last_attempt = self._session_max_retries
        for attempt in range(last_attempt + 1):
            key_before = self.session_key
            try:
                return await fn()
            except SessionCapError:
                _LOGGER.debug("Session cap hit - try again later")
                raise
            except FrigidaireException:
                if attempt == last_attempt:
                    raise
                if attempt == last_attempt - 1:
                    async with self._reauth_lock:
                        if self.session_key == key_before:
                            _LOGGER.debug("Retry failed - attempting to re-authenticate")
                            self.session_key = None
                            await self.authenticate()
                        else:
                            _LOGGER.debug("Another request already re-authenticated - retrying with the new session")
                else:
                    _LOGGER.debug("Request failed - retrying on the existing session")
                if self._session_retry_backoff:
                    await asyncio.sleep(self._session_retry_backoff * (attempt + 1))
        raise AssertionError("unreachable")  # pragma: no cover

    def _headers(self, method: str) -> dict[str, str]:
        return frigidaire_headers(method, self.session_key)

    # --- appliances ---

    async def _fetch_raw_appliances(self) -> list[Record]:
        response = await self.get_request(self.regional_base_url, APPLIANCES_PATH, self._headers("GET"))
        if not isinstance(response, list):
            raise FrigidaireException(f"Unexpected appliances response: expected a list, got {type(response).__name__}")
        records = []
        for item in response:
            if is_record(item):
                records.append(item)
            else:
                # The id only: the record is a response body, and those stay out of logs.
                appliance_id = item.get("applianceId") if isinstance(item, dict) else None
                _LOGGER.warning("Skipping malformed appliance record (applianceId=%r)", appliance_id)
        return records

    async def get_appliances_raw(self) -> list[Record]:
        """Every appliance record on the account, with its reported state, in one request.

        Re-authenticates if the request keeps failing. The first fetch that sees an appliance
        also reads its capabilities list, as the sync transport does.
        """
        _LOGGER.debug("Listing appliances")
        return await self._attach_capabilities(await self._with_reauth(self._fetch_raw_appliances))

    async def _fetch_raw_capabilities(self, appliance_id: str) -> JsonObject:
        result = await self.get_request(self.regional_base_url, capabilities_path(appliance_id), self._headers("GET"))
        if not isinstance(result, dict):
            raise FrigidaireException(f"Unexpected capabilities response: {type(result).__name__}")
        return result

    async def _attach_capabilities(self, records: list[Record]) -> list[Record]:
        """Put each appliance's capabilities list in ``applianceData["capabilities"]``.

        Read once per appliance, best-effort, never retried and never re-authenticating; a 400,
        404 or 405 means the appliance has none and it is not asked again. See the sync
        transport's ``_attach_capabilities``.
        """
        for record in records:
            data = record.get("applianceData")
            appliance_id = record.get("applianceId")
            if not isinstance(data, dict) or not isinstance(appliance_id, str) or "capabilities" in data:
                continue
            if appliance_id not in self._capabilities:
                try:
                    self._capabilities[appliance_id] = await self._fetch_raw_capabilities(appliance_id)
                except FrigidaireException as exc:
                    permanent = exc.status_code in _NO_CAPABILITIES_STATUSES
                    if permanent:
                        self._capabilities[appliance_id] = None
                    _LOGGER.warning(
                        "Could not read the capabilities of appliance %s (status %s); %s",
                        appliance_id,
                        exc.status_code,
                        "it has none" if permanent else "will retry on the next fetch",
                    )
                    continue
            capabilities = self._capabilities[appliance_id]
            if capabilities is not None:
                data["capabilities"] = copy.deepcopy(capabilities)
        return records

    async def send_command(self, appliance_id: str, key: str, value: CommandValue) -> None:
        """Send one property to an appliance in one request. Re-authenticates if the request keeps failing."""
        data: dict[str, CommandValue] = {key: value}

        async def send() -> None:
            # Built on every attempt, so a retry after re-authentication carries the new session.
            await self.put_request(self.regional_base_url, command_path(appliance_id), self._headers("PUT"), data)

        await self._with_reauth(send)

    async def close(self) -> None:
        """Close the HTTP session if this transport opened it; a session passed in is left open."""
        if self._owns_http and self._http is not None:
            await self._http.close()
            self._http = None

    # --- HTTP ---

    def _session(self) -> aiohttp.ClientSession:
        if self._http is None:
            self._http = aiohttp.ClientSession()
        return self._http

    async def _send(self, method: str, url: str, headers: dict[str, str], body: str | None) -> _Response:
        async def once() -> _Response:
            async with self._session().request(
                method, url, data=body, headers=headers, timeout=self._timeout
            ) as response:
                return _Response(
                    response.status,
                    response.headers.get("Content-Encoding"),
                    response.headers.get("Retry-After"),
                    await response.read(),
                )

        return await send_throttled(
            once,
            method,
            url,
            self._limiter,
            self._rate_limit_methods,
            self._max_retry_after,
            self._max_retries_on_429,
        )

    async def get_request(self, url: str | None, path: str, headers: dict[str, str]) -> JsonValue:
        """GET ``url + path`` and return the parsed body."""
        try:
            return _parse_response(await self._send("GET", f"{url}{path}", headers, None))
        except Exception as e:
            raise_request_error(e, "GET", f"{url}{path}", headers, "", _LOGGER)

    async def post_request(
        self,
        url: str | None,
        path: str,
        headers: dict[str, str],
        data: Mapping[str, JsonValue],
        form_encoding: bool = False,
    ) -> JsonValue:
        """POST ``data`` to ``url + path``, as JSON or form-encoded, and return the parsed body."""
        try:
            body = urlencode(data) if form_encoding else json.dumps(data)
            return _parse_response(await self._send("POST", f"{url}{path}", headers, body))
        except Exception as e:
            raise_request_error(e, "POST", f"{url}{path}", headers, json.dumps(data), _LOGGER)

    async def put_request(
        self, url: str | None, path: str, headers: dict[str, str], data: Mapping[str, JsonValue]
    ) -> JsonValue:
        """PUT ``data`` as JSON to ``url + path`` and return the parsed body."""
        body = json.dumps(data)
        try:
            return _parse_response(await self._send("PUT", f"{url}{path}", headers, body))
        except Exception as e:
            raise_request_error(e, "PUT", f"{url}{path}", headers, body, _LOGGER)
