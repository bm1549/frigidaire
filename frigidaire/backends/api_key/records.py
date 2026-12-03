"""Builds internal records from the official API's list, info and state responses.

This module takes plain values that the backend reads off the SDK's models, so it never imports the SDK.
The record follows :mod:`frigidaire.backends.base`::

    {
        "applianceId": "...",                      # from the list item
        "applianceData": {
            "modelName": "AC",                     # the list item's applianceType
            "applianceName": "Bedroom AC",         # the list item's applianceName
            "created": "2024-01-01T00:00:00Z",     # the list item's creation time, ISO 8601
            "applianceInfo": {...},                # the info call's applianceInfo, when known
            "capabilities": {...},                 # the info call's capabilities, when known
        },
        "properties": {"reported": {...}},         # the state call's reported properties
        "connectionState": "Connected",            # from the state call
        "status": "enabled",                       # from the state call
    }
"""

from __future__ import annotations

import copy

from ..base import ApplianceData, JsonObject, JsonValue, Record


def build_record(
    *,
    appliance_id: str,
    appliance_type: str,
    appliance_name: str,
    created: JsonValue,
    info: JsonObject | None,
    connection_state: str,
    status: str,
    properties: JsonValue,
) -> Record:
    """One appliance's internal record, as a fresh copy.

    :param appliance_id: The list item's ``applianceId``.
    :param appliance_type: The list item's ``applianceType``, which becomes ``modelName``.
    :param appliance_name: The list item's ``applianceName``.
    :param created: The list item's creation time, as JSON (an ISO 8601 string).
    :param info: The info call as JSON (``applianceInfo``, ``capabilities``), or ``None`` when it
        is not known yet.
    :param connection_state: The state call's ``connectionState``.
    :param status: The state call's ``status``.
    :param properties: The state call's ``properties``, as JSON.
    """
    appliance_data: ApplianceData = {
        "modelName": appliance_type,
        "applianceName": appliance_name,
        "created": created,
    }
    if info is not None:
        appliance_data["applianceInfo"] = copy.deepcopy(info.get("applianceInfo"))
        appliance_data["capabilities"] = copy.deepcopy(info.get("capabilities"))

    reported = properties.get("reported") if isinstance(properties, dict) else None

    return {
        "applianceId": appliance_id,
        "applianceData": appliance_data,
        "properties": {"reported": copy.deepcopy(reported) if isinstance(reported, dict) else {}},
        "connectionState": connection_state,
        "status": status,
    }
