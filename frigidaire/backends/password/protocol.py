"""What the email-and-password backend puts on the wire, without doing any I/O.

The blocking :class:`~.transport.PasswordTransport` (the 1.x sync client) and the async
:class:`~.async_transport.AsyncPasswordTransport` (``PasswordBackend``) both speak this protocol, so
the constants, headers, redaction and the login flow live here once. :func:`login_flow` is a
generator: it yields each :class:`ApiRequest`, the transport sends it and sends back the parsed
body, and the flow records what it learns in a :class:`LoginState`.
"""

from __future__ import annotations

import json
import logging
import random
import time
from collections.abc import Generator, Mapping
from dataclasses import dataclass, field
from typing import NoReturn

from ...exceptions import AuthenticationError, FrigidaireException, LoginError
from ..base import JsonObject, JsonValue
from .signature_generator import get_signature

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

# Header names whose values are credentials; matched case-insensitively.
_REDACT_HEADERS = frozenset({"authorization", "x-api-key"})

# Top-level JSON keys whose values are credentials in auth-flow request bodies.
_REDACT_PAYLOAD_KEYS = frozenset(
    {"password", "clientSecret", "apiKey", "oauth_token", "idToken", "id_token", "sig", "accessToken"}
)

USERS_CURRENT_PATH = "/one-account-user/api/v1/users/current?countryDetails=true"
APPLIANCES_PATH = "/appliance/api/v2/appliances?includeMetadata=true"


def capabilities_path(appliance_id: str) -> str:
    return f"/appliance/api/v2/appliances/{appliance_id}/capabilities"


def command_path(appliance_id: str) -> str:
    return f"/appliance/api/v2/appliances/{appliance_id}/command"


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


def _list_of_objects(value: JsonValue, what: str) -> list[JsonObject]:
    if not isinstance(value, list):
        raise FrigidaireException(f"Unexpected {what} response: expected a list, got {type(value).__name__}")
    return [_object(item, what) for item in value]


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


def frigidaire_headers(method: str, bearer: str | None) -> dict[str, str]:
    """Headers for the Frigidaire API; ``bearer`` is the session key, or ``None`` before there is one."""
    to_return = {
        "x-api-key": FRIGIDAIRE_API_KEY,
        "Authorization": f"Bearer {bearer}" if bearer else "Bearer",
        "Accept": "application/json",
        "Accept-Charset": "UTF-8",
        "User-Agent": FRIGIDAIRE_USER_AGENT,
    }
    if method.upper() != "GET":
        to_return["Content-Type"] = "application/json"
    return to_return


def auth_headers(method: str) -> dict[str, str]:
    """Headers for the Gigya identity provider."""
    to_return = {"User-Agent": AUTH_USER_AGENT, "Accept-Encoding": "gzip", "connection": "close"}
    if method.upper() != "GET":
        to_return["Content-Type"] = "application/x-www-form-urlencoded"
    return to_return


def raise_request_error(
    e: Exception, method: str, fullpath: str, headers: dict[str, str], payload: str, logger: logging.Logger
) -> NoReturn:
    """Log a failed request with its credentials redacted, and raise it as a FrigidaireException.

    ``e`` itself is never logged: response bodies end up in exception messages, and auth-endpoint
    bodies contain tokens. Callers who need it can inspect ``__cause__`` on the raised exception.
    The exception class and structured fields are kept, so callers can still recognise the
    failure (e.g. the cas_3403 session cap).
    """
    safe_headers = _redact_headers(headers)
    safe_payload = _redact_payload(payload)
    error_str = f"Error processing request ({type(e).__name__}):\n{method} {fullpath}\n"
    error_str += f"headers={safe_headers}\npayload={safe_payload}\n"
    logger.warning(error_str)
    error_class = type(e) if isinstance(e, FrigidaireException) else FrigidaireException
    raise error_class(
        error_str,
        status_code=getattr(e, "status_code", None),
        error_code=getattr(e, "error_code", None),
    ) from e


@dataclass(frozen=True)
class ApiRequest:
    """One request of the login flow. ``data`` is sent as JSON, or form-encoded with ``form_encoding``."""

    method: str
    base_url: str | None
    path: str
    headers: dict[str, str]
    data: Mapping[str, JsonValue] = field(default_factory=dict)
    form_encoding: bool = False


@dataclass
class LoginState:
    """What the login flow has learned so far. It updates these as it goes, as the transport's
    own attributes were updated before the flow moved here, so a flow that fails part-way leaves
    the same state behind."""

    session_key: str | None
    regional_base_url: str | None


LoginFlow = Generator[ApiRequest, JsonValue, None]


def login_flow(username: str, password: str, country_code: str, state: LoginState) -> LoginFlow:
    """The full email-and-password login: client token, identity provider, Gigya login, JWT, token exchange.

    Yields each request and expects its parsed body back. On success ``state.session_key`` holds
    the new session and ``state.regional_base_url`` the account's regional API.

    :raises AuthenticationError: if the credentials are rejected
    :raises FrigidaireException: if any step returns an unexpected response
    """
    path = "/one-account-authorization/api/v1/token"
    data: dict[str, str] = {
        "grantType": "client_credentials",
        "clientId": CLIENT_ID,
        "clientSecret": CLIENT_SECRET,
        "scope": "",
    }
    session_key_response = _object(
        (yield ApiRequest("POST", GLOBAL_API_URL, path, frigidaire_headers("POST", None), data)), path
    )
    state.session_key = _string(session_key_response, "accessToken", "token")

    path = f"/one-account-user/api/v1/identity-providers?brand=frigidaire&countryCode={country_code}"
    identity_providers_response = _list_of_objects(
        (yield ApiRequest("GET", GLOBAL_API_URL, path, frigidaire_headers("GET", state.session_key))), path
    )
    if not identity_providers_response:
        raise FrigidaireException("Unexpected identity-providers response: empty")
    identity_provider = identity_providers_response[0]
    identity_domain = _string(identity_provider, "domain", "identity-providers")
    identity_api_key = _string(identity_provider, "apiKey", "identity-providers")
    state.regional_base_url = _string(identity_provider, "httpRegionalBaseUrl", "identity-providers")

    data = {
        "apiKey": identity_api_key,
        "format": "json",
        "httpStatusCodes": "false",
        "nonce": _generate_nonce(),
        "sdk": "Android_6.2.1",
        "targetEnv": "mobile",
    }
    path = "/socialize.getIDs"
    get_ids_response = _object(
        (yield ApiRequest("POST", f"https://socialize.{identity_domain}", path, auth_headers("POST"), data, True)), path
    )
    auth_gmid = _string(get_ids_response, "gmid", "getIDs")
    auth_ucid = _string(get_ids_response, "ucid", "getIDs")

    data = {
        "apiKey": identity_api_key,
        "format": "json",
        "gmid": auth_gmid,
        "httpStatusCodes": "false",
        "loginID": username,
        "nonce": _generate_nonce(),
        "password": password,
        "sdk": "Android_6.2.1",
        "targetEnv": "mobile",
        "ucid": auth_ucid,
    }
    path = "/accounts.login"
    login_response = _object(
        (yield ApiRequest("POST", f"https://accounts.{identity_domain}", path, auth_headers("POST"), data, True)), path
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
    path = "/accounts.getJWT"
    jwt_response = _object(
        (yield ApiRequest("POST", f"https://accounts.{identity_domain}", path, auth_headers("POST"), data, True)), path
    )
    auth_jwt = _string(jwt_response, "id_token", "getJWT")

    data = {
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "clientId": CLIENT_ID,
        "idToken": auth_jwt,
        "scope": "",
    }
    path = "/one-account-authorization/api/v1/token"
    frigidaire_auth_response = _object(
        (yield ApiRequest("POST", state.regional_base_url, path, frigidaire_headers("POST", None), data)), path
    )

    access_token = frigidaire_auth_response.get("accessToken")
    if not isinstance(access_token, str):
        raise FrigidaireException("Failed to authenticate, accessToken was not in response")
    state.session_key = access_token
