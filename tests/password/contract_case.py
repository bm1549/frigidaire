"""The password backend's case for the shared backend contract tests."""

from __future__ import annotations

from aioresponses import aioresponses

from frigidaire import PasswordBackend
from tests.contract import CAPABILITIES, IDS, RECORDS, Case, CaseFactory
from tests.password.helpers import (
    APPLIANCES_URL,
    CAPABILITIES_URL,
    COMMAND_URL,
    NO_RATE_LIMIT,
    REGIONAL_URL,
    USERS_CURRENT_URL,
    HttpMock,
    reset_scoped_state,
)


def _password() -> Case:
    reset_scoped_state()
    mock = aioresponses()
    mock.start()
    http = HttpMock(mock)
    http.add("GET", USERS_CURRENT_URL, json={"id": "x"})
    http.add("GET", APPLIANCES_URL, json=RECORDS)
    for appliance_id in IDS:
        http.add("PUT", COMMAND_URL.format(appliance_id), json={})
        http.add("GET", CAPABILITIES_URL.format(appliance_id), json=CAPABILITIES)
    backend = PasswordBackend(
        "user@example.com",
        "secret",
        session_key="valid-key",
        regional_base_url=REGIONAL_URL,
        **NO_RATE_LIMIT,  # type: ignore[arg-type]
    )

    def sent() -> list[tuple[str, str, object]]:
        result = []
        for call in http.calls:
            if call.method == "PUT":
                appliance_id = call.url.split("/appliances/")[1].split("/")[0]
                body = call.json()
                assert isinstance(body, dict)
                ((key, value),) = body.items()
                result.append((appliance_id, key, value))
        return result

    def cleanup() -> None:
        mock.stop()
        reset_scoped_state()

    return Case(backend, sent, cleanup)


CASES: dict[str, CaseFactory] = {"password": _password}
