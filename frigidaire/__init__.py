"""Python API for Frigidaire air conditioners and dehumidifiers.

Public exports only. ``AsyncFrigidaire(backend)`` is the client, over any :class:`Backend`:
``PasswordBackend`` (email and password) or ``ApiKeyBackend`` (the official API, beta)::

    client = AsyncFrigidaire(PasswordBackend("email", "password"))
    await client.connect()
    appliances = await client.get_appliances()
"""

from __future__ import annotations

from .backends.api_key import ApiKeyBackend
from .backends.base import ApplianceData, Backend, CommandValue, JsonObject, JsonValue, Properties, Record
from .client import AsyncFrigidaire
from .exceptions import (
    AuthenticationError,
    CommandRejectedError,
    FrigidaireException,
    LoginError,
    QuotaExceededError,
    SessionCapError,
)
from .model import (
    Action,
    Alert,
    Appliance,
    ApplianceState,
    CaseInsensitiveEnum,
    Component,
    ConnectionState,
    Destination,
    Detail,
    DisplayLight,
    FanSpeed,
    FilterState,
    Mode,
    Power,
    Setting,
    SleepMode,
    Unit,
    VerticalSwing,
)

# isort: split
# --- The email-and-password backend. This import and the names in __all__ below go when
# backends/password is deleted.
from .backends.password import JsonFileSessionStore, PasswordBackend, SessionStore

__all__ = [
    "Action",
    "Alert",
    "ApiKeyBackend",
    "Appliance",
    "ApplianceData",
    "ApplianceState",
    "AsyncFrigidaire",
    "AuthenticationError",
    "Backend",
    "CaseInsensitiveEnum",
    "CommandRejectedError",
    "CommandValue",
    "Component",
    "ConnectionState",
    "Destination",
    "Detail",
    "DisplayLight",
    "FanSpeed",
    "FilterState",
    "FrigidaireException",
    "JsonObject",
    "JsonValue",
    "LoginError",
    "Mode",
    "Power",
    "Properties",
    "QuotaExceededError",
    "Record",
    "SessionCapError",
    "Setting",
    "SleepMode",
    "Unit",
    "VerticalSwing",
    # the password backend
    "JsonFileSessionStore",
    "PasswordBackend",
    "SessionStore",
]
