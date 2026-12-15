"""The API key backend: the official Electrolux Group developer API, through its SDK.

Everything specific to this sign-in method lives in this package, and this is the only module
that imports ``electrolux_group_developer_sdk``. Shared code never imports from it, so it can be
deleted without touching anything else.

The account is reached with three values from the Electrolux developer portal: an API key, an
access token and a refresh token. The SDK refreshes the access token shortly before it expires.
Refresh tokens are single-use, so every rotated pair is handed to ``on_tokens`` and must be
stored: the old refresh token no longer works.
"""

from __future__ import annotations

import asyncio
import contextlib
import email.utils
import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, TypeVar

import aiohttp
import jwt
from electrolux_group_developer_sdk.auth.auth_data import AuthData
from electrolux_group_developer_sdk.auth.invalid_credentials_exception import InvalidCredentialsException
from electrolux_group_developer_sdk.auth.invalid_token_exception import InvalidTokenException
from electrolux_group_developer_sdk.auth.token_manager import TokenManager
from electrolux_group_developer_sdk.auth.token_refresh_failed import TokenRefreshFailedException
from electrolux_group_developer_sdk.client import client_util
from electrolux_group_developer_sdk.client.appliance_client import ApplianceClient, apply_sse_update
from electrolux_group_developer_sdk.client.bad_credentials_exception import BadCredentialsException
from electrolux_group_developer_sdk.client.dto.appliance import Appliance as SdkAppliance
from electrolux_group_developer_sdk.client.dto.appliance_details import ApplianceDetails
from electrolux_group_developer_sdk.client.dto.appliance_state import ApplianceState
from electrolux_group_developer_sdk.config import TOKEN_REFRESH_URL

from ...exceptions import AuthenticationError, CommandRejectedError, FrigidaireException, QuotaExceededError
from ..base import CommandValue, ConnectionCallback, JsonObject, Record, RecordCallback
from .records import build_record

if TYPE_CHECKING:
    from ..base import Backend

__all__ = ["ApiKeyBackend", "TokenCallback"]

_LOGGER = logging.getLogger(__name__)

TokenCallback = Callable[[str, str], None]
"""Receives a rotated ``(access_token, refresh_token)`` pair."""

_T = TypeVar("_T")

# Exceptions in an SDK error's chain that mean the API key or tokens are no good.
_AUTH_ERRORS: tuple[type[BaseException], ...] = (
    BadCredentialsException,
    InvalidCredentialsException,
    InvalidTokenException,
    TokenRefreshFailedException,
    jwt.PyJWTError,  # an access token that is not a JWT
)


_REDACTED = "<redacted>"

# Every SDK module that logs. Filters on a parent logger do not see its children's records, so
# each gets the filter itself.
_SDK_LOGGERS = (
    "electrolux_group_developer_sdk.client.client_util",
    "electrolux_group_developer_sdk.client.appliance_client",
    "electrolux_group_developer_sdk.auth.token_manager",
)

# SDK messages whose arguments are a response body, a stream payload or the stream's URL.
_BODY_MESSAGES = ("Failed to decode SSE JSON", "Received SSE event without", "Connected to SSE stream at")


def _describe(exc: BaseException) -> str:
    """An exception as its type name and HTTP status: SDK exception text can be a response body."""
    if isinstance(exc, FrigidaireException):
        return str(exc)  # this library's own messages never carry bodies or secrets
    status = next((s for s in map(_status_of, _chain(exc)) if s is not None), None)
    return type(exc).__name__ if status is None else f"{type(exc).__name__} (HTTP {status})"


class _SdkLogRedactor(logging.Filter):
    """Keeps API response bodies, tokens and SDK exception text out of the SDK's own log lines.

    The SDK logs every response body at debug level: the token refresh response carries the new
    tokens, the others the account email, serial numbers and the stream's URL. It logs failures with
    exceptions whose text is the response body, including bodies of rejected credentials. Here
    response bodies and stream payloads become ``<redacted>`` and exceptions become their type name
    and HTTP status.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.msg
        if not isinstance(msg, str):
            return True
        if " Body: " in msg:  # "Request failed after 3 attempts. Status: 429, Body: ..." (an f-string)
            record.msg = msg.split(" Body: ", 1)[0] + " Body: " + _REDACTED
        args = record.args
        if not isinstance(args, tuple) or not args:
            return True
        if msg.startswith("Response from") and len(args) == 3:  # url, status, body
            args = (args[0], args[1], _REDACTED)
        elif msg.startswith("SSE HTTP error") and len(args) == 2:  # status, message (the body)
            args = (args[0], _REDACTED)
        elif msg.startswith(_BODY_MESSAGES):
            args = tuple(_REDACTED for _ in args)
        record.args = tuple(_describe(arg) if isinstance(arg, BaseException) else arg for arg in args)
        return True


_REDACTOR = _SdkLogRedactor()
for _name in _SDK_LOGGERS:
    _sdk_logger = logging.getLogger(_name)
    if _REDACTOR not in _sdk_logger.filters:
        _sdk_logger.addFilter(_REDACTOR)


def _refresh_error(exc: aiohttp.ClientResponseError) -> FrigidaireException:
    """The library error for an error answer from the token endpoint."""
    status = exc.status
    if status == 429:
        return QuotaExceededError(
            "The Electrolux API request quota is used up (refresh the access token)",
            retry_after=_retry_after([exc]),
            status_code=status,
        )
    if 400 <= status < 500:
        return AuthenticationError(
            f"The Electrolux API rejected the refresh token (HTTP {status}); new tokens are needed",
            status_code=status,
        )
    # A server error, or an answer that was not the JSON it claimed to be: try again later.
    return FrigidaireException(
        f"Could not refresh the Electrolux access token: {type(exc).__name__}, HTTP {status}", status_code=status
    )


class _TokenManager(TokenManager):
    """The SDK's token manager, with refreshes serialised and their failures told apart.

    A refresh token works once. Without the lock, two requests that find the access token
    expired at the same moment would both refresh, and the second would fail.

    The SDK's own refresh catches every error and reports a failed refresh the same way whatever
    the cause, so a network outage looked like rejected tokens. Here a refresh that got no answer
    raises ``FrigidaireException`` (try again later; the refresh token was not spent), and an error
    answer from the token endpoint raises ``AuthenticationError`` with its status (new tokens are
    needed), except 429 (``QuotaExceededError``) and server errors (``FrigidaireException``).
    """

    def __init__(
        self,
        access_token: str,
        refresh_token: str,
        api_key: str,
        on_token_update: Callable[[str, str, str], None] | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._refresh_lock = asyncio.Lock()
        super().__init__(access_token, refresh_token, api_key, on_token_update, session=session)

    async def get_auth_data(self) -> AuthData:
        async with self._refresh_lock:
            return await super().get_auth_data()

    async def refresh_token(self) -> bool:
        auth_data = self._auth_data
        if not auth_data or auth_data.refresh_token is None:
            raise InvalidCredentialsException("Missing refresh token")
        try:
            data = await client_util.request(
                method="POST",
                url=TOKEN_REFRESH_URL,
                json_body={"refreshToken": auth_data.refresh_token},
                session=self._session,
            )
        except aiohttp.ClientResponseError as exc:
            raise _refresh_error(exc) from None
        except Exception as exc:
            # No answer (connection, DNS, timeout), or an error answer whose body was not JSON,
            # which the SDK reports without its status.
            raise FrigidaireException(
                f"Could not refresh the Electrolux access token: {type(exc).__name__}, no HTTP status"
            ) from None
        try:
            access_token, refresh_token = data["accessToken"], data["refreshToken"]
        except (KeyError, TypeError):
            raise FrigidaireException("The Electrolux token endpoint answered without new tokens") from None
        self.update(access_token=access_token, refresh_token=refresh_token, api_key=auth_data.api_key)
        return True


def _chain(exc: BaseException) -> list[BaseException]:
    """The exception and every exception it was raised from or while handling."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in chain and len(chain) < 16:
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def _status_of(exc: BaseException) -> int | None:
    for attr in ("status", "status_code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _retry_after(chain: list[BaseException]) -> float | None:
    """The ``Retry-After`` hint of the first HTTP response in the chain that has one, in seconds."""
    for exc in chain:
        headers = getattr(exc, "headers", None)
        value = headers.get("Retry-After") if headers is not None and hasattr(headers, "get") else None
        if not value:
            continue
        try:
            return max(0.0, float(value))
        except (TypeError, ValueError):
            pass
        try:
            when = email.utils.parsedate_to_datetime(str(value))
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    return None


def _map_error(exc: BaseException, action: str) -> FrigidaireException:
    """The library error for an SDK failure.

    The SDK wraps HTTP errors in its own exceptions, sometimes keeping the status and sometimes
    only chaining the original error, and drops the status entirely when a response body is not
    JSON. So the whole chain is searched, and a missing status falls through to
    ``FrigidaireException``. Messages never include the SDK's, which can carry response bodies.
    """
    chain = _chain(exc)
    # This backend's own errors, such as a failed token refresh, can reach here wrapped in SDK ones.
    for error in chain:
        if isinstance(error, FrigidaireException):
            return error
    status = next((s for s in map(_status_of, chain) if s is not None), None)

    if status in (401, 403) or any(isinstance(e, _AUTH_ERRORS) for e in chain):
        return AuthenticationError(
            f"The Electrolux API rejected the API key or tokens ({action}); new ones are needed",
            status_code=status,
        )
    if status == 429:
        return QuotaExceededError(
            f"The Electrolux API request quota is used up ({action})",
            retry_after=_retry_after(chain),
            status_code=status,
        )
    if status == 406:
        return CommandRejectedError(
            f"The appliance refused the request in its current state ({action})", status_code=status
        )
    detail = f"HTTP {status}" if status is not None else "no HTTP status"
    return FrigidaireException(
        f"Electrolux API request failed ({action}): {type(chain[-1]).__name__}, {detail}", status_code=status
    )


async def _call(action: str, awaitable: Awaitable[_T]) -> _T:
    """Await an SDK call, raising only library errors."""
    try:
        return await awaitable
    except FrigidaireException:
        raise
    except Exception as exc:
        # Not chained: the SDK's exceptions can carry response bodies.
        raise _map_error(exc, action) from None


class ApiKeyBackend:
    """Signs in with an API key and token pair from the Electrolux developer portal.

    It has live updates: :meth:`listen` runs the SDK's event stream. Appliance info is fetched once
    per appliance and cached; a full fetch then costs one list call plus one state call per
    appliance.

    :param api_key: The developer portal API key.
    :param access_token: The access token (a JWT) issued with it.
    :param refresh_token: The refresh token issued with it. It works once.
    :param on_tokens: Called with ``(access_token, refresh_token)`` each time the tokens rotate,
        never at construction. Store the pair: the previous refresh token no longer works.
        Exceptions it raises are logged and otherwise ignored.
    :param user_agent: Prepended to the SDK's ``User-Agent``, to identify the caller.
    :param session: The aiohttp session to send requests and run the event stream on, which the
        backend never closes. Without one, the SDK opens a session for each request.
    """

    supports_live_updates = True

    stream_initial_backoff: float = 1.0
    """Seconds before the event stream's first reconnection attempt; doubles on each failure."""
    stream_max_backoff: float = 120.0
    """The most seconds between event stream reconnection attempts."""
    stream_confirm_after: float = 10.0
    """Seconds an event stream connection must stay open to count as connected without an event."""

    def __init__(
        self,
        api_key: str,
        access_token: str,
        refresh_token: str,
        *,
        on_tokens: TokenCallback | None = None,
        user_agent: str | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self._tokens = (access_token, refresh_token)
        self._on_tokens = on_tokens
        try:
            self._token_manager = _TokenManager(
                access_token, refresh_token, api_key, self._tokens_updated, session=session
            )
        except Exception as exc:
            raise _map_error(exc, "load the tokens") from None
        self._client = ApplianceClient(self._token_manager, external_user_agent=user_agent, session=session)
        self._appliances: dict[str, SdkAppliance] = {}  # list items, by id, in list order
        self._info: dict[str, ApplianceDetails] = {}  # info calls, by id, cached for good
        self._states: dict[str, ApplianceState] = {}  # the raw SDK state, by id
        self._on_record: RecordCallback | None = None
        self._on_stream_data: Callable[[], None] | None = None
        self._listeners: dict[str, Callable[[JsonObject], None]] = {}

    def __repr__(self) -> str:
        return "ApiKeyBackend()"

    @property
    def tokens(self) -> tuple[str, str]:
        """The ``(access_token, refresh_token)`` pair in use now."""
        return self._tokens

    def _tokens_updated(self, access_token: str, refresh_token: str, api_key: str) -> None:
        # The SDK also calls this with the initial tokens; only a changed pair is a rotation.
        if (access_token, refresh_token) == self._tokens:
            return
        self._tokens = (access_token, refresh_token)
        if self._on_tokens is None:
            return
        try:
            self._on_tokens(access_token, refresh_token)
        except Exception as exc:
            # Raising here would make the SDK discard the new tokens after the old refresh
            # token was already spent.
            _LOGGER.error(
                "The token callback failed (%s); the new tokens are in use but were not saved", type(exc).__name__
            )

    # --- Backend protocol ---

    async def connect(self) -> None:
        await _call("test the connection", self._client.test_connection())

    async def account_email(self) -> str:
        email_address = await _call("read the account email", self._client.get_user_email())
        return email_address.email

    async def fetch_records(self) -> list[Record]:
        """Every appliance on the account, skipping one whose state cannot be read this time.

        Raises when the account has appliances but none of their states could be read, so a
        caller sees a failed fetch rather than an empty account.
        """
        appliance_ids = await self._list()
        records = []
        failure: FrigidaireException | None = None
        for appliance_id in appliance_ids:
            await self._ensure_info(appliance_id)
            try:
                await self._fetch_state(appliance_id)
            except (AuthenticationError, QuotaExceededError):
                raise
            except FrigidaireException as exc:
                failure = exc
                _LOGGER.warning(
                    "Skipping appliance %s this time: its state could not be read; will retry (%s)", appliance_id, exc
                )
                continue
            records.append(self._record(appliance_id))
        if failure is not None and not records:
            raise FrigidaireException(
                f"Could not read the state of any appliance on the account ({failure})", status_code=failure.status_code
            )
        return records

    async def fetch_record(self, appliance_id: str) -> Record:
        if appliance_id not in self._appliances:
            await self._list()
            if appliance_id not in self._appliances:
                raise FrigidaireException(f"Appliance {appliance_id} is not on the account")
        await self._ensure_info(appliance_id)
        await self._fetch_state(appliance_id)
        return self._record(appliance_id)

    async def send(self, appliance_id: str, key: str, value: CommandValue) -> None:
        wire_value = value.value if isinstance(value, Enum) else value
        await _call(f"send {key} to {appliance_id}", self._client.send_command(appliance_id, {key: wire_value}))

    async def listen(
        self,
        on_record: RecordCallback,
        on_connect: ConnectionCallback,
        on_disconnect: ConnectionCallback,
    ) -> None:
        """Run the SDK's event stream until cancelled, reconnecting with backoff when it drops.

        Each event is applied to the appliance's raw state with the SDK's ``apply_sse_update`` and
        the rebuilt record goes to ``on_record``.

        A connection counts as connected, and ``on_connect`` is called, once it delivers its first
        event or has stayed open for :attr:`stream_confirm_after` seconds. The SDK reports a
        connection as open before it looks at the response, and does not expose the HTTP status,
        so a stream URL that answers with an HTTP error (such as 401 or 403) cannot be told apart
        from a stream that drops at once: neither counts as connected, and the SDK keeps
        reconnecting with backoff up to :attr:`stream_max_backoff` without any ``on_connect`` or
        ``on_disconnect``. ``on_disconnect`` is called only after an ``on_connect``, including on
        cancellation.

        Raises ``AuthenticationError`` when the API key or tokens are rejected, which shows when
        the stream fetches its configuration or refreshes the access token before each attempt;
        other failures reconnect.
        """
        if not self._states:
            await self.fetch_records()

        loop = asyncio.get_running_loop()
        auth_failure: asyncio.Future[AuthenticationError] = loop.create_future()
        connected = False
        confirm_timer: asyncio.TimerHandle | None = None

        def stop_confirming() -> None:
            nonlocal confirm_timer
            if confirm_timer is not None:
                confirm_timer.cancel()
                confirm_timer = None
            self._on_stream_data = None

        def confirmed() -> None:
            nonlocal connected
            stop_confirming()
            if not connected:
                connected = True
                on_connect()

        async def opened() -> None:
            nonlocal confirm_timer
            # Called before the SDK reads the response, an HTTP error included: only an event,
            # or a connection that stays open, confirms it.
            stop_confirming()
            confirm_timer = loop.call_later(self.stream_confirm_after, confirmed)
            self._on_stream_data = confirmed

        def closed(error: BaseException | None = None) -> None:
            nonlocal connected
            stop_confirming()
            if connected:
                connected = False
                on_disconnect()
            if error is None or isinstance(error, asyncio.CancelledError) or auth_failure.done():
                return
            mapped = _map_error(error, "live updates")
            if isinstance(mapped, AuthenticationError):
                auth_failure.set_result(mapped)

        self._on_record = on_record
        for appliance_id in self._states:
            self._add_listener(appliance_id)
        stream = asyncio.ensure_future(
            self._client.start_event_stream(
                [opened],
                [closed],
                initial_backoff=self.stream_initial_backoff,
                max_backoff=self.stream_max_backoff,
            )
        )
        try:
            waiters: set[asyncio.Future[None] | asyncio.Future[AuthenticationError]] = {stream, auth_failure}
            await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            if auth_failure.done():
                raise auth_failure.result()
            exc = stream.exception()
            if exc is not None:
                raise _map_error(exc, "live updates") from None
            raise FrigidaireException("The live update stream ended")
        finally:
            stream.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await stream
            stop_confirming()
            self._remove_listeners()
            self._on_record = None

    async def close(self) -> None:
        self._remove_listeners()
        self._on_record = None

    # --- internals ---

    async def _list(self) -> list[str]:
        """Refresh the appliance list; returns the ids in list order."""
        appliances = await _call("list the appliances", self._client.get_appliances())
        self._appliances = {a.applianceId: a for a in appliances}
        for appliance_id in set(self._states) - set(self._appliances):
            del self._states[appliance_id]
            self._remove_listener(appliance_id)
        for appliance_id in set(self._info) - set(self._appliances):
            del self._info[appliance_id]
        return list(self._appliances)

    async def _ensure_info(self, appliance_id: str) -> None:
        """Fetch and cache the appliance's info, once. A failure is retried on the next fetch."""
        if appliance_id in self._info:
            return
        try:
            details = await _call(f"read the info of {appliance_id}", self._client.get_appliance_details(appliance_id))
        except (AuthenticationError, QuotaExceededError):
            raise
        except FrigidaireException as exc:
            _LOGGER.warning("Could not read the info of appliance %s; will retry (%s)", appliance_id, exc)
            return
        self._info[appliance_id] = details

    async def _fetch_state(self, appliance_id: str) -> None:
        state = await _call(f"read the state of {appliance_id}", self._client.get_appliance_state(appliance_id))
        self._states[appliance_id] = state
        self._add_listener(appliance_id)

    def _record(self, appliance_id: str) -> Record:
        appliance = self._appliances[appliance_id]
        details = self._info.get(appliance_id)
        state = self._states[appliance_id]
        # model_dump(mode="json") turns the SDK's free-form fields (and the creation datetime)
        # into the JSON the record carries.
        info = details.model_dump(mode="json") if details is not None else None
        return build_record(
            appliance_id=appliance.applianceId,
            appliance_type=appliance.applianceType,
            appliance_name=appliance.applianceName,
            created=appliance.model_dump(mode="json")["created"],
            info=info,
            connection_state=state.connectionState,
            status=state.status,
            properties=state.model_dump(mode="json")["properties"],
        )

    def _apply_event(self, appliance_id: str, event: JsonObject) -> None:
        state = self._states.get(appliance_id)
        if state is None or appliance_id not in self._appliances:
            return
        self._states[appliance_id] = apply_sse_update(state, event)
        if self._on_record is not None:
            self._on_record(self._record(appliance_id))

    def _add_listener(self, appliance_id: str) -> None:
        """Listen for the appliance's events while :meth:`listen` runs."""
        if self._on_record is None or appliance_id in self._listeners:
            return

        def on_event(event: JsonObject) -> None:
            if self._on_stream_data is not None:
                self._on_stream_data()  # the first event confirms the connection
            self._apply_event(appliance_id, event)

        self._listeners[appliance_id] = on_event
        self._client.add_listener(appliance_id, on_event)

    def _remove_listener(self, appliance_id: str) -> None:
        callback = self._listeners.pop(appliance_id, None)
        if callback is not None:
            self._client.remove_listener(appliance_id, callback)

    def _remove_listeners(self) -> None:
        for appliance_id in list(self._listeners):
            self._remove_listener(appliance_id)


if TYPE_CHECKING:

    def _implements_backend(backend: ApiKeyBackend) -> Backend:
        return backend
