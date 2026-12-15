"""Structured exceptions: callers classify failures by type, not by string matching.

How the transport raises them is tested in test_async_transport.py and test_password_backend.py.
"""

from __future__ import annotations

import logging

import pytest

from frigidaire import AuthenticationError, FrigidaireException, LoginError, SessionCapError
from frigidaire.backends.password.protocol import raise_request_error
from frigidaire.backends.password.transport import _parse_response, _Response


def test_session_cap_is_a_typed_exception() -> None:
    with pytest.raises(SessionCapError) as exc_info:
        _parse_response(_Response(429, None, None, b'{"error":"cas_3403"}'))
    assert isinstance(exc_info.value, FrigidaireException)
    assert exc_info.value.status_code == 429
    assert exc_info.value.error_code == "cas_3403"


def test_other_failures_carry_status_and_error_code() -> None:
    with pytest.raises(FrigidaireException) as exc_info:
        _parse_response(_Response(500, None, None, b'{"error":"boom"}'))
    assert type(exc_info.value) is FrigidaireException
    assert (exc_info.value.status_code, exc_info.value.error_code) == (500, "boom")


def test_raise_request_error_preserves_subclass() -> None:
    cause = SessionCapError("orig", status_code=429, error_code="cas_3403")
    with pytest.raises(SessionCapError) as exc_info:
        raise_request_error(cause, "GET", "http://x/y", {}, "", logging.getLogger(__name__))
    assert exc_info.value.error_code == "cas_3403"
    assert exc_info.value.__cause__ is cause


def test_authentication_error_is_a_login_error() -> None:
    """Config flows can catch LoginError for any rejected login; runtime reauth keys off the subclass."""
    assert issubclass(AuthenticationError, LoginError)
    assert issubclass(LoginError, FrigidaireException)
