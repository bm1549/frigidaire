"""The password backend reads each appliance's capabilities list once, best-effort."""

from __future__ import annotations

import logging

import pytest
import responses

from frigidaire.testing import DEHUMIDIFIER, LEGACY_AC, TELICA_CAPABILITIES, with_capabilities
from tests.password.helpers import (
    APPLIANCES_URL,
    CAPABILITIES_URL,
    USERS_CURRENT_URL,
    make_authenticated_client,
    make_sync_client,
)

AC_URL = CAPABILITIES_URL.format(LEGACY_AC["applianceId"])
DH_URL = CAPABILITIES_URL.format(DEHUMIDIFIER["applianceId"])


def _gets(url: str) -> int:
    return sum(1 for c in responses.calls if c.request.method == "GET" and c.request.url == url)


@responses.activate
def test_read_once_per_appliance_and_attached_to_every_fetch() -> None:
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC, DEHUMIDIFIER], status=200)
    responses.add(responses.GET, AC_URL, json=TELICA_CAPABILITIES, status=200)
    responses.add(responses.GET, DH_URL, json={}, status=200)

    for _ in range(3):
        records = transport.get_appliances_raw()
        assert [r["applianceData"]["capabilities"] for r in records] == [TELICA_CAPABILITIES, {}]

    assert _gets(AC_URL) == _gets(DH_URL) == 1


@responses.activate
def test_sync_client_snapshots_carry_them() -> None:
    client = make_sync_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC], status=200)
    responses.add(responses.GET, AC_URL, json=TELICA_CAPABILITIES, status=200)

    (appliance,) = client.get_appliances()

    assert appliance.capabilities == TELICA_CAPABILITIES
    assert "QUIET" in (appliance.capability_values("fanSpeedSetting") or ())


@responses.activate
def test_records_are_copies_of_the_kept_list() -> None:
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC], status=200)
    responses.add(responses.GET, AC_URL, json=TELICA_CAPABILITIES, status=200)

    transport.get_appliances_raw()[0]["applianceData"]["capabilities"]["mode"].clear()

    assert transport.get_appliances_raw()[0]["applianceData"]["capabilities"] == TELICA_CAPABILITIES


@pytest.mark.parametrize(
    "failure", [{"status": 500, "json": {}}, {"status": 401, "json": {}}, {"status": 200, "json": []}]
)
@responses.activate
def test_a_failure_that_may_pass_leaves_them_unknown_and_is_retried(failure: dict, caplog) -> None:
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC], status=200)
    responses.add(responses.GET, AC_URL, **failure)

    with caplog.at_level(logging.WARNING):
        (record,) = transport.get_appliances_raw()
    assert "capabilities" not in record["applianceData"]
    assert "will retry" in caplog.text

    responses.replace(responses.GET, AC_URL, json=TELICA_CAPABILITIES, status=200)
    (record,) = transport.get_appliances_raw()
    assert record["applianceData"]["capabilities"] == TELICA_CAPABILITIES


@pytest.mark.parametrize("status", [400, 404, 405])
@responses.activate
def test_an_appliance_without_a_list_is_not_asked_again(status: int) -> None:
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC], status=200)
    responses.add(responses.GET, AC_URL, json={}, status=status)

    for _ in range(3):
        (record,) = transport.get_appliances_raw()
        assert "capabilities" not in record["applianceData"]

    assert _gets(AC_URL) == 1


@responses.activate
def test_a_failed_read_never_retries_or_re_authenticates() -> None:
    """A new session counts towards the account's cap; the list was just read on this one."""
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[LEGACY_AC], status=200)
    responses.add(responses.GET, AC_URL, json={}, status=401)
    key = transport.session_key

    transport.get_appliances_raw()

    assert [c.request.url for c in responses.calls] == [USERS_CURRENT_URL, APPLIANCES_URL, AC_URL]
    assert transport.session_key == key


@responses.activate
def test_a_record_that_carries_a_list_is_left_as_it_is() -> None:
    transport = make_authenticated_client()
    responses.add(responses.GET, APPLIANCES_URL, json=[with_capabilities(LEGACY_AC, {"mode": {}})], status=200)

    (record,) = transport.get_appliances_raw()

    assert record["applianceData"]["capabilities"] == {"mode": {}}
    assert _gets(AC_URL) == 0
