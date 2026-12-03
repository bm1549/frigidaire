"""The email-and-password transport, reverse-engineered from the Frigidaire 2.0 app.

Blocking code on ``requests``: Gigya login, the session store, the active-session cap,
write throttling, retries and the re-authentication lock. ``PasswordBackend`` runs it
on a worker thread, and the synchronous ``Frigidaire`` client of 1.x extends it.
"""

from __future__ import annotations

import copy
import gzip
import json
import logging
import random
import threading
import time
from collections.abc import Callable, Mapping
from typing import NoReturn, TypeVar
from urllib.parse import urlencode

import requests
import urllib3
from requests import Response

from ...exceptions import AuthenticationError, FrigidaireException, LoginError, SessionCapError
from ..base import CommandValue, JsonObject, JsonValue, Record, is_record
from .rate_limit import RateLimiter, wrap_session_request
from .session_store import SessionStore
from .signature_generator import get_signature

T = TypeVar("T")


def _object(value: JsonValue, what: str) -> JsonObject:
    """``value`` if it is a JSON object; raises otherwise. Never puts the body in the message."""
    if not isinstance(value, dict):
        raise FrigidaireException(f"Unexpected {what} response: expected an object, got {type(value).__name__}")
    return value


def _string(response: JsonObject, key: str, what: str) -> str:
    """A string field of a response; raises when it is missing or not a string."""
    value = response.get(key)
    if not isinstance(value, str):
        raise FrigidaireException(f"Unexpected {what} response: no {key}")
    return value


_LOGGER = logging.getLogger(__name__)

# Frigidaire uses a self-signed certificate, which forces us to disable SSL verification
# To keep our logs free of spam, we disable warnings on insecure requests
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

GLOBAL_API_URL = "https://api.ocp.electrolux.one"

FRIGIDAIRE_API_KEY = "3BAfxFtCTdGbJ74udWvSe6ZdPugP8GcKz3nSJVfg"
CLIENT_SECRET = (
    "26SGRupOJaxv4Y1npjBsScjJPuj7f8YTdGxJak3nhAnowCStsBAEzKtrEHsgbqUyh90"
    "KFsoty7xXwMNuLYiSEcLqhGQryBM26i435hncaLqj5AuSvWaGNRTACi7ba5yu"
)
CLIENT_ID = "FrigidaireOneApp"
FRIGIDAIRE_USER_AGENT = "Ktor client"
AUTH_USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 12; sdk_gphone64_x86_64 Build/SE1A.220826.008)"

SESSION_CAP_ERROR_CODE = "cas_3403"

# Gigya login errorCodes that mean the credentials are rejected: invalid loginID or
# password, and account disabled. Anything else is treated as transient.
_CREDENTIAL_ERROR_CODES = frozenset({403042, 403041})

# Statuses that mean an appliance has no capabilities list, so it is not asked for one again.
_NO_CAPABILITIES_STATUSES = frozenset({400, 404, 405})

# Limiters are keyed by account so multiple Frigidaire instances for the same
# account share spacing — without this, a config-flow re-validation that runs
# alongside a live entry would compete and trip cas_3403.
_SCOPED_LIMITERS: dict[str, RateLimiter] = {}

# Re-authentication is serialised per account for the same reason the limiter is
# shared: when several threads fail at once, only the first should mint a new
# session; the rest wait and reuse it.
_SCOPED_REAUTH_LOCKS: dict[str, threading.Lock] = {}

# Header names whose values are credentials; matched case-insensitively.
_REDACT_HEADERS = frozenset({"authorization", "x-api-key"})

# Top-level JSON keys whose values are credentials in auth-flow request bodies.
_REDACT_PAYLOAD_KEYS = frozenset(
    {"password", "clientSecret", "apiKey", "oauth_token", "idToken", "id_token", "sig", "accessToken"}
)


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: ("<redacted>" if k.lower() in _REDACT_HEADERS else v) for k, v in headers.items()}


def _redact_payload(payload: str) -> str:
    if not payload:
        return payload
    try:
        data = json.loads(payload)
    except (json.JSONDecodeError, TypeError):
        return payload
    if not isinstance(data, dict):
        return payload
    return json.dumps({k: ("<redacted>" if k in _REDACT_PAYLOAD_KEYS else v) for k, v in data.items()})


def _generate_nonce() -> str:
    """
    Generate a one-off random token to preserve the security of encrypted communication
    """
    return f"{str(int(time.time()))}_-{str(random.getrandbits(32))}"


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
        to_return = {
            "x-api-key": FRIGIDAIRE_API_KEY,
            "Authorization": "Bearer"
            if not (self.session_key and include_bearer_token)
            else f"Bearer {self.session_key}",
            "Accept": "application/json",
            "Accept-Charset": "UTF-8",
            "User-Agent": FRIGIDAIRE_USER_AGENT,
        }
        if method.upper() != "GET":
            to_return["Content-Type"] = "application/json"
        return to_return

    @staticmethod
    def get_headers_auth(method: str) -> dict[str, str]:
        to_return = {"User-Agent": AUTH_USER_AGENT, "Accept-Encoding": "gzip", "connection": "close"}
        if method.upper() != "GET":
            to_return["Content-Type"] = "application/x-www-form-urlencoded"
        return to_return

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

        data: dict[str, str] = {
            "grantType": "client_credentials",
            "clientId": CLIENT_ID,
            "clientSecret": CLIENT_SECRET,
            "scope": "",
        }
        session_key_response = self._post_dict(
            GLOBAL_API_URL,
            "/one-account-authorization/api/v1/token",
            self.get_headers_frigidaire("POST", include_bearer_token=False),
            data,
        )
        self.session_key = _string(session_key_response, "accessToken", "token")

        identity_providers_response = self._get_list_of_dicts(
            GLOBAL_API_URL,
            f"/one-account-user/api/v1/identity-providers?brand=frigidaire&countryCode={self.country_code}",
            self.get_headers_frigidaire("GET", include_bearer_token=True),
        )
        if not identity_providers_response:
            raise FrigidaireException("Unexpected identity-providers response: empty")
        identity_provider = identity_providers_response[0]
        identity_domain = _string(identity_provider, "domain", "identity-providers")
        identity_api_key = _string(identity_provider, "apiKey", "identity-providers")
        self.regional_base_url = _string(identity_provider, "httpRegionalBaseUrl", "identity-providers")

        data = {
            "apiKey": identity_api_key,
            "format": "json",
            "httpStatusCodes": "false",
            "nonce": _generate_nonce(),
            "sdk": "Android_6.2.1",
            "targetEnv": "mobile",
        }
        get_ids_response = self._post_dict(
            f"https://socialize.{identity_domain}",
            "/socialize.getIDs",
            self.get_headers_auth("POST"),
            data,
            form_encoding=True,
        )

        auth_gmid = _string(get_ids_response, "gmid", "getIDs")
        auth_ucid = _string(get_ids_response, "ucid", "getIDs")

        data = {
            "apiKey": identity_api_key,
            "format": "json",
            "gmid": auth_gmid,
            "httpStatusCodes": "false",
            "loginID": self.username,
            "nonce": _generate_nonce(),
            "password": self.password,
            "sdk": "Android_6.2.1",
            "targetEnv": "mobile",
            "ucid": auth_ucid,
        }
        login_response = self._post_dict(
            f"https://accounts.{identity_domain}",
            "/accounts.login",
            self.get_headers_auth("POST"),
            data,
            form_encoding=True,
        )

        session_info = login_response.get("sessionInfo")
        if (
            not isinstance(session_info, dict)
            or not isinstance(session_info.get("sessionToken"), str)
            or not isinstance(session_info.get("sessionSecret"), str)
        ):
            # The identity provider answers 200 with an errorCode and no sessionInfo. Only the
            # codes that mean the credentials themselves are rejected are AuthenticationError;
            # transient account states (e.g. 206001 "pending registration") must stay retryable.
            # The body is not included in the message: it echoes account details.
            error_code = login_response.get("errorCode")
            error_class = AuthenticationError if error_code in _CREDENTIAL_ERROR_CODES else LoginError
            raise error_class(f"Failed to authenticate, sessionInfo was not in response (errorCode={error_code})")

        auth_session_token = _string(session_info, "sessionToken", "login")
        auth_session_secret = _string(session_info, "sessionSecret", "login")

        data = {
            "apiKey": identity_api_key,
            "fields": "country",
            "format": "json",
            "gmid": auth_gmid,
            "httpStatusCodes": "false",
            "nonce": _generate_nonce(),
            "oauth_token": auth_session_token,
            "sdk": "Android_6.2.1",
            "targetEnv": "mobile",
            "timestamp": str(int(time.time())),
            "ucid": auth_ucid,
        }
        sig = get_signature(auth_session_secret, "POST", f"https://accounts.{identity_domain}/accounts.getJWT", data)
        if sig is None:
            raise FrigidaireException("Failed to compute request signature for accounts.getJWT")
        data["sig"] = sig
        jwt_response = self._post_dict(
            f"https://accounts.{identity_domain}",
            "/accounts.getJWT",
            self.get_headers_auth("POST"),
            data,
            form_encoding=True,
        )

        auth_jwt = _string(jwt_response, "id_token", "getJWT")

        data = {
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "clientId": CLIENT_ID,
            "idToken": auth_jwt,
            "scope": "",
        }
        frigidaire_auth_response = self._post_dict(
            self.regional_base_url,
            "/one-account-authorization/api/v1/token",
            self.get_headers_frigidaire("POST", include_bearer_token=False),
            data,
        )

        access_token = frigidaire_auth_response.get("accessToken")
        if not isinstance(access_token, str):
            raise FrigidaireException("Failed to authenticate, accessToken was not in response")

        _LOGGER.debug("Authentication successful, storing new session key")
        self.session_key = access_token
        self._persist_session()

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

    def _post_dict(
        self,
        url: str | None,
        path: str,
        headers: dict[str, str],
        data: Mapping[str, JsonValue],
        form_encoding: bool = False,
    ) -> JsonObject:
        return _object(self.post_request(url, path, headers, data, form_encoding), path)

    def _get_list_of_dicts(self, url: str | None, path: str, headers: dict[str, str]) -> list[JsonObject]:
        response = self.get_request(url, path, headers)
        if not isinstance(response, list):
            raise FrigidaireException(f"Unexpected {path} response: expected a list, got {type(response).__name__}")
        return [_object(item, path) for item in response]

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
        # Don't log `e` directly: parse_response wraps response bodies into the
        # exception message, and auth-endpoint bodies contain tokens. Callers
        # who need it can inspect __cause__ on the raised exception.
        safe_headers = _redact_headers(headers)
        safe_payload = _redact_payload(payload)
        error_str = (
            f"Error processing request ({type(e).__name__}):\n"
            f"{method} {fullpath}\nheaders={safe_headers}\npayload={safe_payload}\n"
        )
        _LOGGER.warning(error_str)
        # Preserve the exception class and structured fields so callers can still
        # recognise the failure (e.g. the cas_3403 session cap).
        error_class = type(e) if isinstance(e, FrigidaireException) else FrigidaireException
        raise error_class(
            error_str,
            status_code=getattr(e, "status_code", None),
            error_code=getattr(e, "error_code", None),
        ) from e

    def get_request(self, url: str | None, path: str, headers: dict[str, str]) -> JsonValue:
        """
        Makes a get request to the Frigidaire API and parses the result
        :param url: Base URL for the request (no slashes)
        :param path: The path to the resource, including query params
        :param headers: Headers to include in the request
        :return: The contents of 'data' in the resulting json
        """
        try:
            response = self._session.get(f"{url}{path}", headers=headers, verify=False)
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
            response = self._session.post(f"{url}{path}", data=encoded_data, headers=headers, verify=False)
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
            response = self._session.put(f"{url}{path}", data=encoded_data, headers=headers, verify=False)
            return self.parse_response(response)
        except Exception as e:
            self.handle_request_exception(e, "PUT", f"{url}{path}", headers, encoded_data)
