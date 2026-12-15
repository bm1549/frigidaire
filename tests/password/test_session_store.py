"""JSON-file session persistence. How the transport loads and saves it: test_async_transport.py."""

from pathlib import Path

import pytest

from frigidaire import JsonFileSessionStore
from tests.password.helpers import REGIONAL_URL


def test_missing_file_loads_nothing(tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "frigidaire.json"))
    assert store.load() == (None, None)


def test_empty_file_loads_nothing(tmp_path: Path) -> None:
    path = tmp_path / "frigidaire.json"
    path.write_text("")
    assert JsonFileSessionStore(str(path)).load() == (None, None)


def test_round_trip(tmp_path: Path) -> None:
    store = JsonFileSessionStore(str(tmp_path / "frigidaire.json"))
    store.save("key-1", REGIONAL_URL)
    assert store.load() == ("key-1", REGIONAL_URL)


def test_unreadable_file_loads_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "frigidaire.json"
    path.write_text("{not json")
    assert JsonFileSessionStore(str(path)).load() == (None, None)
    assert "Ignoring unreadable session file" in caplog.text
