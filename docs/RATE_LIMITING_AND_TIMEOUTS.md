# Rate Limiting & Default Timeouts

Email-and-password sign-in (`PasswordBackend`) throttles mutating requests and applies a default HTTP timeout. Both are on by default.

- **Write call smoothing:** Mutating HTTP verbs (`POST`, `PUT`, `PATCH`, `DELETE`) are spaced out to avoid server lockouts (`cas_3403`).
- **Retry-After aware:** `429/423` responses back off, honoring `Retry-After` (capped).
- **Default HTTP timeout:** Per-request timeout defaults to `15s`.

## Quickstart

```python
from frigidaire import AsyncFrigidaire, PasswordBackend

client = AsyncFrigidaire(PasswordBackend("username", "password"))
await client.connect()
print(await client.get_appliances())
```

## Customization

All tunables are optional kwargs on `PasswordBackend(...)`:

- `timeout`: per-request HTTP timeout in seconds; default `15.0`. `None` leaves the aiohttp session's own timeout.
- `rate_limit_min_interval`: seconds between write requests; default `1.25`
- `rate_limit_jitter`: random jitter added to spacing; default `0.25`
- `rate_limit_methods`: set of verbs to limit; default `{"POST","PUT","PATCH","DELETE"}`
- `rate_limit_scope_key`: share a limiter (and the re-authentication lock) across instances by key (default: the account username)
- `max_retry_after`: cap for honoring server `Retry-After`; default `60.0`
- `max_retries_on_429`: max retries for `429/423`; default `4`

**Example:**

```python
backend = PasswordBackend(
    "username",
    "password",
    timeout=20.0,
    rate_limit_min_interval=1.5,
    rate_limit_jitter=0.3,
    max_retry_after=90.0,
    max_retries_on_429=5,
    # rate_limit_methods={"POST","PUT","PATCH","DELETE"},
    # rate_limit_scope_key="household-42",
)
```

## Notes

- The rate limiter is **in-process** and keyed by `rate_limit_scope_key` (defaults to the account username), so every `PasswordBackend` for the same account in one process shares it, for example a config-flow re-validation running alongside a live entry.
- Writes take the next free slot before they wait for it, so concurrent writes queue up behind each other.
- Reads (`GET`) are not rate-limited by default.
