"""The pieces of the email-and-password protocol that do no I/O: the app's constants, request
headers, response narrowing and credential redaction. :mod:`.transport` sends the requests."""

from __future__ import annotations

import json
import logging
import random
import time
from typing import NoReturn

from ...exceptions import FrigidaireException
from ..base import JsonObject, JsonValue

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
