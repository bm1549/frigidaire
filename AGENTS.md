# Working in this repo

Consumed only by bm1549/home-assistant-frigidaire. This library owns everything about the appliances; keep Home Assistant concepts out of it.

## Setup and checks

```
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/pytest -q && .venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy frigidaire
```

Python 3.10 compatible: no `match`, no `StrEnum`, `from __future__ import annotations` everywhere.

## Layout

- `model.py`: wire vocabulary as `CaseInsensitiveEnum`s (firmware reports `RUNNING` or `running`), `Detail` keys, `Appliance` snapshot accessors (including `capabilities`, read from `applianceData.capabilities`: `None` means unknown, never "supports nothing"), `Action` builders, `parse_appliances`, and the `plan_set_*` command planners: pure functions of a snapshot that return the ordered actions encoding the ordering quirks (power-on first, setpoint last, Dry before a humidity target, AC "auto" is ECO, or SMART where the capabilities list SMART and not ECO, humidity snapped to 5%). Every command sequence lives here once. Shared by every backend and both clients.
- `client.py`: `AsyncFrigidaire`, the async client over one backend: `connect`, `get_appliances`, `refresh`, `listen`, and `set_*` commands that send the planners' plans, one property per `send`.
- `backends/base.py`: the `Backend` protocol, the internal record format every backend returns and its types (`Record`, `JsonValue`, `CommandValue`, `is_record`).
- `backends/password/`: the email-and-password backend, deletable as a unit. `PasswordBackend` runs `PasswordTransport` (`transport.py`, on aiohttp): the Gigya login, HTTP, the re-auth lock, retries; it takes an optional aiohttp `session` it never closes, and only the session store runs on a worker thread. `protocol.py` holds what needs no I/O: the app's constants, headers, response narrowing, redaction and `raise_request_error`. `rate_limit.py` is write throttling (`RateLimiter.reserve()`, one per account in `SCOPED_LIMITERS`) and 429/423 retries (`send_throttled`). The transport reads each appliance's capabilities list once, best-effort, with no retry or re-auth, and attaches it to every record; `session_store.py` holds `JsonFileSessionStore` (the store always holds the session in use).
- `backends/api_key/`: `ApiKeyBackend` (beta, new in 1.2) on the official Electrolux SDK, the only module that imports it, deletable as a unit. It takes an optional aiohttp `session` it never closes, passed to the SDK's token manager and client. Token refresh with a lock, telling an unanswered refresh (`FrigidaireException`, refresh token unspent) from a rejected one (`AuthenticationError` with status) and 429 (`QuotaExceededError`); rotated pairs to `on_tokens`; the event stream behind `listen`, counted connected only once it delivers or stays open `stream_confirm_after`; SDK log redaction. `records.py` builds internal records from the SDK's list, info and state calls.
- `exceptions.py`: `LoginError` > `AuthenticationError` (rejected credentials: Gigya 403042/403041, or for the API key an HTTP 401/403 or a refresh the token endpoint rejected), `SessionCapError` (cas_3403, password only), `QuotaExceededError` (429, with `retry_after`), `CommandRejectedError` (406).
- `__init__.py`: public exports only; the one shared module that imports the backends.
- `testing.py`: `FakeBackend` (canned records, records what it sends, drives `listen` with `push`/`reconnect`), `FakeAsyncFrigidaire` and real sample records. It imports no backend. The HA repo's tests depend on it.
- Shared code never imports `backends/password` or `backends/api_key`. Their tests live in `tests/password/` and `tests/api_key/`, each with its own helpers, conftest and `contract_case.py` (the password tests mock aiohttp with `HttpMock`, an ordered log over `aioresponses`), which `tests/test_backend_contract.py` finds by name; deleting a backend means deleting its package, its test package, and its exports. Planners are tested once in `tests/test_planners.py`; `tests/test_client.py` checks the client sends exactly the plans (`tests/plans.py`).

## Backward compatibility

Consumed only by the HA integration, so the public API is what it uses: `AsyncFrigidaire`, the backends and their keyword arguments, `JsonFileSessionStore`/`SessionStore`, the exceptions, the model, and `frigidaire.testing`. Removing or renaming any of these is a breaking change (see Rules). 2.0 removed the synchronous `Frigidaire` client of 1.x, `FakeFrigidaire` and the 1.0 alias modules; do not bring back a blocking path.

## Rules

- The package ships `py.typed` and `mypy frigidaire` runs strict (`pyproject.toml`). Records are `Record` (TypedDicts in `backends/base.py`), free-form wire values `JsonValue`/`JsonObject`, command values `CommandValue`. No `Any` and no `cast` for data: JSON becomes a `Record` only through `is_record`, and other responses are narrowed with `isinstance` (see `_object`/`_string` in the password transport).
- Accessors return `None` when a model does not report a value. Never raise on an unknown wire value; add it to the enum and a test.
- New reported key: add to `Detail`, add an accessor, cover it with a sample from a real payload (issues #25, #43; HA issues #49, #87, #121).
- Never log in again in response to `SessionCapError`. Never log auth response bodies, tokens or API keys; the API key backend also keeps SDK response bodies and exception text out of logs.
- Every push to main publishes to PyPI with a patch bump and opens a bump PR in the HA repo. Put `[major]` or `[minor]` in the merge commit subject for a larger bump; breaking changes need `[major]`.
- Commit messages: one subject line, no body, no trailers.
