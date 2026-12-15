"""The email-and-password transport, reverse-engineered from the Frigidaire 2.0 app.

Blocking code on ``requests``: Gigya login, the session store, the active-session cap,
write throttling, retries and the re-authentication lock. The synchronous ``Frigidaire``
client of 1.x extends it; ``PasswordBackend`` uses its async twin in ``async_transport.py``.
What goes on the wire, the login flow included, is shared with that twin in ``protocol.py``.
"""

from __future__ import annotations

import copy
import gzip
import json
import logging
import threading
import time
from collections.abc import Callable, Mapping
from typing import NoReturn, TypeVar
from urllib.parse import urlencode

import requests
from requests import Response

from ...exceptions import FrigidaireException, SessionCapError
from ..base import CommandValue, JsonObject, JsonValue, Record, is_record
from .protocol import (
    _CREDENTIAL_ERROR_CODES as _CREDENTIAL_ERROR_CODES,
    _NO_CAPABILITIES_STATUSES,
    _REDACT_HEADERS as _REDACT_HEADERS,
    _REDACT_PAYLOAD_KEYS as _REDACT_PAYLOAD_KEYS,
    AUTH_USER_AGENT as AUTH_USER_AGENT,
    CLIENT_ID as CLIENT_ID,
    CLIENT_SECRET as CLIENT_SECRET,
    FRIGIDAIRE_API_KEY as FRIGIDAIRE_API_KEY,
    FRIGIDAIRE_USER_AGENT as FRIGIDAIRE_USER_AGENT,
    GLOBAL_API_URL as GLOBAL_API_URL,
    SESSION_CAP_ERROR_CODE as SESSION_CAP_ERROR_CODE,
    LoginState,
    _generate_nonce as _generate_nonce,
    _object as _object,
    _redact_headers as _redact_headers,
    _redact_payload as _redact_payload,
    _string as _string,
    auth_headers,
    frigidaire_headers,
    login_flow,
    raise_request_error,
)
from .rate_limit import SCOPED_LIMITERS, RateLimiter, wrap_session_request
from .session_store import SessionStore

T = TypeVar("T")

_LOGGER = logging.getLogger(__name__)

# Limiters are keyed by account so multiple Frigidaire instances for the same
# account share spacing — without this, a config-flow re-validation that runs
# alongside a live entry would compete and trip cas_3403. The async transport shares them too.
_SCOPED_LIMITERS = SCOPED_LIMITERS

# Re-authentication is serialised per account for the same reason the limiter is
# shared: when several threads fail at once, only the first should mint a new
# session; the rest wait and reuse it.
_SCOPED_REAUTH_LOCKS: dict[str, threading.Lock] = {}


class PasswordTransport:
    """
    The blocking HTTP client for the Frigidaire 2.0 API, signed in with email and password.
    This was reverse-engineered from the Frigidaire 2.0 App.
    """

    def __init__(
        self,
        username: str,
        password: str,
        *,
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
    ):
        """
        Initializes a new instance of the Frigidaire API and authenticates against it
        :param username: The username to log in to Frigidaire. Generally, this is an email
        :param password: The password to log in to Frigidaire
        :param session_key: A previously authenticated session key. Overrides the session store.
        :param regional_base_url: Regional base URL for the API user account
                            (e.g., https://api.us.ocp.electrolux.one for U.S. accounts).
        :param session_store: Where to load the session from and persist it to. The store always
                            ends up holding the session the client is using, so a still-valid
                            token survives restarts instead of lingering server-side until
                            Electrolux's active-session cap (cas_3403) locks the account.
        :param timeout: Per-request HTTP timeout in seconds (default 15.0). None disables the default.
        :param country_code: Country code from which to derive regional base URL. Defaults to "US".
        :param rate_limit_min_interval: Minimum seconds between mutating requests (default 1.25).
        :param rate_limit_jitter: Random jitter added to spacing to smooth bursts (default 0.25).
        :param rate_limit_methods: HTTP methods to throttle (default POST/PUT/PATCH/DELETE).
        :param rate_limit_scope_key: Key for sharing a limiter across instances (default: username).
        :param max_retries_on_429: Max retries on 429/423 before giving up (default 4).
        :param max_retry_after: Cap on the server's Retry-After header in seconds (default 60.0).
        :param session_max_retries: How many times to re-run a failed operation before giving up
                            (default 2): the first extra attempt retries on the existing session,
                            the last re-authenticates first. The session cap (cas_3403) is never
                            retried. 0 disables session retries entirely.
        :param session_retry_backoff: Seconds to sleep before each session retry, scaled by attempt
                            number (default 0.0 = no delay).
        """
        self.username = username
        self.password = password
        self.country_code = country_code
        self._session_store = session_store
        self._session_max_retries = session_max_retries
        self._session_retry_backoff = session_retry_backoff

        if session_key is None and session_store is not None:
            session_key, regional_base_url = session_store.load()
        self.session_key: str | None = session_key
        self.regional_base_url = regional_base_url

        self._session = requests.Session()
        scope = rate_limit_scope_key or username
        limiter = _SCOPED_LIMITERS.setdefault(scope, RateLimiter(rate_limit_min_interval, rate_limit_jitter))
        self._reauth_lock = _SCOPED_REAUTH_LOCKS.setdefault(scope, threading.Lock())
        self._session.request = wrap_session_request(  # type: ignore[method-assign]
            self._session.request,
            limiter,
            rate_limit_methods,
            max_retry_after,
            max_retries_on_429,
            default_timeout=timeout,
        )

        self.authenticate()

    # --- authentication ---

    def get_headers_frigidaire(self, method: str, include_bearer_token: bool) -> dict[str, str]:
        return frigidaire_headers(method, self.session_key if include_bearer_token else None)

    @staticmethod
    def get_headers_auth(method: str) -> dict[str, str]:
        return auth_headers(method)

    def _test_connection(self) -> None:
        """Raises unless the current session key is accepted by the regional API."""
        self.get_request(
            self.regional_base_url,
            "/one-account-user/api/v1/users/current?countryDetails=true",
            self.get_headers_frigidaire("GET", include_bearer_token=True),
        )

    def authenticate(self) -> None:
        """
        Authenticates with the Frigidaire API.

        Reuses the current session key if the server still accepts it, otherwise runs the full
        login flow. Either way the session store (if any) ends up holding the session in use.

        :raises AuthenticationError: if the credentials are rejected
        :raises FrigidaireException: if any step fails or returns an unexpected response
        """

        if not self.regional_base_url:
            self.session_key = None

        if self.session_key:
            _LOGGER.debug("Authentication requested but session key is present, testing session key")
            try:
                self._test_connection()
                _LOGGER.debug("Session key is still valid, doing nothing")
                self._persist_session()
                return None
            except SessionCapError:
                # Logging in again would mint yet another session; that is what hit the cap.
                raise
            except FrigidaireException:
                _LOGGER.debug("Session key is invalid, re-authenticating")
                self.session_key = None

        self._log_in()

        _LOGGER.debug("Authentication successful, storing new session key")
        self._persist_session()

    def _log_in(self) -> None:
        """Run the full login flow, sending each of its requests. Updates the session as it goes."""
        state = LoginState(self.session_key, self.regional_base_url)
        flow = login_flow(self.username, self.password, self.country_code, state)
        try:
            request = next(flow)
            while True:
                if request.method == "GET":
                    response = self.get_request(request.base_url, request.path, request.headers)
                else:
                    response = self.post_request(
                        request.base_url, request.path, request.headers, request.data, request.form_encoding
                    )
                request = flow.send(response)
                self.session_key, self.regional_base_url = state.session_key, state.regional_base_url
        except StopIteration:
            pass
        finally:
            flow.close()
            self.session_key, self.regional_base_url = state.session_key, state.regional_base_url

    def _persist_session(self) -> None:
        """Hand the session in use to the store. Best-effort: a failing store must never sink authentication."""
        if self._session_store is None or self.session_key is None:
            return
        try:
            self._session_store.save(self.session_key, self.regional_base_url)
        except Exception:
            _LOGGER.exception("Session store failed to save the session")

    def _re_authenticate(self) -> None:
        self.session_key = None
        self.authenticate()

    def _with_reauth(self, fn: Callable[[], T]) -> T:
        """Run fn(), retrying on the existing session before falling back to re-authentication.

        Re-authenticating mints a new server-side session, and Electrolux caps active
        sessions (cas_3403). Because tokens stay valid for a long time, an abandoned
        session lingers and these accumulate until the account is locked out. A transient
        failure (timeout, 5xx) does not mean our session is invalid, so we first retry the
        same request on the existing session and only re-authenticate if that also fails.
        cas_3403 is never retried or re-authenticated — that only makes things worse.

        Re-authentication is serialised by a per-account lock: a thread that failed while
        another was minting a new session reuses that session instead of minting its own.
        """
        last_attempt = self._session_max_retries
        for attempt in range(last_attempt + 1):
            key_before = self.session_key
            try:
                return fn()
            except SessionCapError:
                _LOGGER.debug("Session cap hit - try again later")
                raise
            except FrigidaireException:
                if attempt == last_attempt:
                    raise
                if attempt == last_attempt - 1:
                    with self._reauth_lock:
                        if self.session_key == key_before:
                            _LOGGER.debug("Retry failed - attempting to re-authenticate")
                            self._re_authenticate()
                        else:
                            _LOGGER.debug("Another request already re-authenticated - retrying with the new session")
                else:
                    _LOGGER.debug("Request failed - retrying on the existing session")
                if self._session_retry_backoff:
                    time.sleep(self._session_retry_backoff * (attempt + 1))
        raise AssertionError("unreachable")  # pragma: no cover

    # --- appliances ---

    def _fetch_raw_appliances(self) -> list[Record]:
        response = self.get_request(
            self.regional_base_url,
            "/appliance/api/v2/appliances?includeMetadata=true",
            self.get_headers_frigidaire("GET", include_bearer_token=True),
        )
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

    def get_appliances_raw(self) -> list[Record]:
        """
        Fetch every appliance record on the account, with its current reported state, in one
        request. Will authenticate if the request fails. The first fetch that sees an appliance
        also reads its capabilities list; see :meth:`_attach_capabilities`.
        :return: The raw records, unparsed
        """
        _LOGGER.debug("Listing appliances")
        return self._attach_capabilities(self._with_reauth(self._fetch_raw_appliances))

    def _fetch_raw_capabilities(self, appliance_id: str) -> JsonObject | None:
        """One appliance's capabilities list, in one request, or ``None`` when it has none."""
        result = self.get_request(
            self.regional_base_url,
            f"/appliance/api/v2/appliances/{appliance_id}/capabilities",
            self.get_headers_frigidaire("GET", include_bearer_token=True),
        )
        if not isinstance(result, dict):
            raise FrigidaireException(f"Unexpected capabilities response: {type(result).__name__}")
        return result

    def _attach_capabilities(self, records: list[Record]) -> list[Record]:
        """Put each appliance's capabilities list in ``applianceData["capabilities"]``.

        The list does not change, so it is read once per appliance and kept for the life of this
        transport. Best-effort: a failed read leaves the key out, so ``Appliance.capabilities`` is
        ``None`` ("unknown"), and never fails the fetch. A read that failed for a reason that may
        pass (a timeout, a 5xx, the session cap) is tried again on the next fetch; a 400, 404 or
        405 means the appliance has no list, and is not asked again. Reads are never retried and
        never re-authenticate: the appliance list was just fetched on this session, and every new
        session counts towards the account's cap (cas_3403). A record that already carries
        capabilities is left as it is.
        """
        cache: dict[str, JsonObject | None] = self.__dict__.setdefault("_capabilities", {})
        for record in records:
            data = record.get("applianceData") if isinstance(record, dict) else None
            appliance_id = record.get("applianceId") if isinstance(record, dict) else None
            if not isinstance(data, dict) or not isinstance(appliance_id, str) or "capabilities" in data:
                continue
            if appliance_id not in cache:
                try:
                    cache[appliance_id] = self._fetch_raw_capabilities(appliance_id)
                except FrigidaireException as exc:
                    permanent = exc.status_code in _NO_CAPABILITIES_STATUSES
                    if permanent:
                        cache[appliance_id] = None
                    _LOGGER.warning(
                        "Could not read the capabilities of appliance %s (status %s); %s",
                        appliance_id,
                        exc.status_code,
                        "it has none" if permanent else "will retry on the next fetch",
                    )
                    continue
            capabilities = cache[appliance_id]
            if capabilities is not None:
                data["capabilities"] = copy.deepcopy(capabilities)
        return records

    def send_command(self, appliance_id: str, key: str, value: CommandValue) -> None:
        """
        Sends one property to an appliance in one request. Will authenticate if the request fails.
        :param appliance_id: The appliance to send the property to
        :param key: The property name
        :param value: The property value
        """
        path = f"/appliance/api/v2/appliances/{appliance_id}/command"
        data: dict[str, CommandValue] = {key: value}

        def send() -> None:
            # Built on every attempt, so a retry after re-authentication carries the new session.
            headers = self.get_headers_frigidaire("PUT", include_bearer_token=True)
            self.put_request(self.regional_base_url, path, headers, data)

        self._with_reauth(send)

    def close(self) -> None:
        """Release the HTTP connection pool."""
        self._session.close()

    # --- HTTP ---

    @staticmethod
    def parse_response(response: Response) -> JsonValue:
        """
        Parses a response from the Frigidaire API
        :param response: The raw response from the requests lib
        :return: The data in the response, if the response was successful and there is data present
        """
        if response.status_code != 200:
            # Extract the platform error code (e.g. cas_3403) so callers can classify the
            # failure structurally instead of scanning the traceback string.
            error_code: str | None = None
            try:
                body = response.json()
                if isinstance(body, dict):
                    error_code = body.get("error")
            except Exception:
                pass
            error_class = SessionCapError if error_code == SESSION_CAP_ERROR_CODE else FrigidaireException
            raise error_class(
                f"Request failed with status {response.status_code}: {response.content!r}",
                status_code=response.status_code,
                error_code=error_code,
            )

        response_dict: JsonValue
        try:
            if response.headers.get("Content-Encoding") == "gzip":
                # Hack: Often, the server indicates "Content-Encoding: gzip" but does not send gzipped data
                try:
                    data = gzip.decompress(response.content)
                    response_dict = json.loads(data.decode("utf-8"))
                except gzip.BadGzipFile:
                    response_dict = response.json()
            elif response.content == b"":
                # The server says it was JSON, but it was not
                response_dict = {}
            else:
                response_dict = response.json()
        except Exception as e:
            _LOGGER.error(e)
            raise FrigidaireException(f"Received an unexpected response:\n{response.content!r}") from e

        return response_dict

    @staticmethod
    def handle_request_exception(
        e: Exception, method: str, fullpath: str, headers: dict[str, str], payload: str
    ) -> NoReturn:
        raise_request_error(e, method, fullpath, headers, payload, _LOGGER)

    def get_request(self, url: str | None, path: str, headers: dict[str, str]) -> JsonValue:
        """
        Makes a get request to the Frigidaire API and parses the result
        :param url: Base URL for the request (no slashes)
        :param path: The path to the resource, including query params
        :param headers: Headers to include in the request
        :return: The contents of 'data' in the resulting json
        """
        try:
            response = self._session.get(f"{url}{path}", headers=headers)
            return self.parse_response(response)
        except Exception as e:
            self.handle_request_exception(e, "GET", f"{url}{path}", headers, "")

    def post_request(
        self,
        url: str | None,
        path: str,
        headers: dict[str, str],
        data: Mapping[str, JsonValue],
        form_encoding: bool = False,
    ) -> JsonValue:
        """
        Makes a post request to the Frigidaire API and parses the result
        :param url: Base URL for the request (no slashes)
        :param path: The path to the resource, including query params
        :param headers: Headers to include in the request
        :param data: The data to include in the body of the request
        :param form_encoding: Whether to form-encode data. If false, encodes as json
        :return: The contents of 'data' in the resulting json
        """
        try:
            encoded_data = urlencode(data) if form_encoding else json.dumps(data)
            response = self._session.post(f"{url}{path}", data=encoded_data, headers=headers)
            return self.parse_response(response)
        except Exception as e:
            self.handle_request_exception(e, "POST", f"{url}{path}", headers, json.dumps(data))

    def put_request(
        self, url: str | None, path: str, headers: dict[str, str], data: Mapping[str, JsonValue]
    ) -> JsonValue:
        """
        Makes a put request to the Frigidaire API and parses the result
        :param url: Base URL for the request (no slashes)
        :param headers: Headers to include in the request
        :param path: The path to the resource, including query params
        :param data: The data to include in the body of the request
        :return: The contents of 'data' in the resulting json
        """
        encoded_data = json.dumps(data)
        try:
            response = self._session.put(f"{url}{path}", data=encoded_data, headers=headers)
            return self.parse_response(response)
        except Exception as e:
            self.handle_request_exception(e, "PUT", f"{url}{path}", headers, encoded_data)
