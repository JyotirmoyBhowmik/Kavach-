from __future__ import annotations

import asyncio
import errno
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TypeVar

T = TypeVar("T")

_PERMANENT_ERROR_NAMES: frozenset[str] = frozenset(
    {
        "ProgrammingError",
        "IntegrityError",
        "DataError",
        "DatabaseError",
        "InvalidPasswordError",
        "InsufficientPrivilegeError",
        "InvalidAuthorizationSpecificationError",
        "SyntaxError",
        "ValueError",
        "TypeError",
        "KeyError",
        "PermissionError",
        "FileNotFoundError",
    }
)

_TRANSIENT_ERROR_NAMES: frozenset[str] = frozenset(
    {
        "CannotConnectNowError",
        "ConnectionDoesNotExistError",
        "ConnectionFailureError",
        "PostgresConnectionError",
        "ServerDisconnectedError",
        "TooManyConnectionsError",
        "InterfaceError",
        "OperationalError",
        "DisconnectionError",
        "DBAPIError",
    }
)

_TRANSIENT_ERRNOS: frozenset[int] = frozenset(
    {
        errno.ECONNREFUSED,
        errno.ECONNRESET,
        errno.ECONNABORTED,
        errno.EPIPE,
        errno.ETIMEDOUT,
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
    }
)

_TRANSIENT_MESSAGE_SUBSTRINGS: tuple[str, ...] = (
    "the database system is starting up",
    "the database system is shutting down",
    "the database system is in recovery mode",
    "connection was closed in the middle of operation",
    "server closed the connection unexpectedly",
    "could not connect to server",
    "connection refused",
    "connection reset",
    "connection closed",
    "endpoint is disabled",
    "compute is waking",
    "remaining connection slots",
    "too many clients",
    "network is unreachable",
    "temporary failure in name resolution",
    "timed out",
    "timeout",
    "ssl syscall error: eof",
    "connection terminated unexpectedly",
)


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    """Walk ``__cause__``, ``__context__``, and SQLAlchemy ``.orig`` without cycles."""
    seen: set[int] = set()
    queue: list[BaseException] = [exc]
    chain: list[BaseException] = []
    while queue:
        current = queue.pop(0)
        obj_id = id(current)
        if obj_id in seen:
            continue
        seen.add(obj_id)
        chain.append(current)
        for attr in ("orig", "__cause__", "__context__"):
            nested = getattr(current, attr, None)
            if isinstance(nested, BaseException) and id(nested) not in seen:
                queue.append(nested)
    return chain


def is_transient_db_connect_error(exc: BaseException) -> bool:
    """Return True if ``exc`` represents a transient cold-start or connection error.

    Designed for serverless PostgreSQL providers (such as Neon Free) that scale
    compute to zero after idle periods and briefly refuse or close the initial
    connection while waking up. Permanent SQL, auth, integrity, and RLS errors
    always return False so they fail immediately without retry amplification.
    """
    chain = _iter_exception_chain(exc)

    # First check explicit permanent classes on the top-level or wrapped errors
    # (unless an outer SQLAlchemy OperationalError/InterfaceError wraps a known wake error).
    top_name = type(exc).__name__
    if top_name in _PERMANENT_ERROR_NAMES:
        return False

    for item in chain:
        name = type(item).__name__
        if name in (
            "InvalidPasswordError",
            "InsufficientPrivilegeError",
            "InvalidAuthorizationSpecificationError",
            "ProgrammingError",
            "IntegrityError",
            "DataError",
        ):
            return False

    for item in chain:
        if isinstance(
            item,
            (
                ConnectionRefusedError,
                ConnectionResetError,
                ConnectionAbortedError,
                BrokenPipeError,
                TimeoutError,
                asyncio.TimeoutError,
            ),
        ):
            return True

        if isinstance(item, OSError) and item.errno in _TRANSIENT_ERRNOS:
            return True

        name = type(item).__name__
        msg = str(item).lower()

        if name in _TRANSIENT_ERROR_NAMES:
            # Generic DBAPIError is only retried if message matches a transient pattern
            # or SQLAlchemy explicitly marked connection_invalidated=True.
            if name == "DBAPIError":
                if getattr(item, "connection_invalidated", False):
                    return True
                if any(snippet in msg for snippet in _TRANSIENT_MESSAGE_SUBSTRINGS):
                    return True
                continue
            if name == "OperationalError" or name == "InterfaceError":
                # Do not retry clearly permanent syntax/auth OperationalErrors
                if "password authentication failed" in msg or "permission denied" in msg:
                    return False
                return True
            return True

        if any(snippet in msg for snippet in _TRANSIENT_MESSAGE_SUBSTRINGS):
            return True

    return False


async def run_with_cold_start_retry(
    operation: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 3,
    base_delay_seconds: float = 0.35,
    max_delay_seconds: float = 2.5,
    max_elapsed_seconds: float = 8.0,
    jitter_ratio: float = 0.2,
    on_retry: Callable[[int, BaseException, float], Awaitable[None] | None] | None = None,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    rng_fn: Callable[[float, float], float] = random.uniform,
) -> T:
    """Execute an async database operation with bounded exponential backoff on cold starts.

    Guarantees:
    - Never retries permanent errors (auth, SQL syntax, RLS, integrity).
    - Never exceeds ``max_attempts`` or sleeps past ``max_elapsed_seconds``.
    - Applies symmetric jitter to avoid thundering herds when many requests wake Neon together.
    """
    attempts = max(1, int(max_attempts))
    base_delay = max(0.0, float(base_delay_seconds))
    max_delay = max(base_delay, float(max_delay_seconds))
    max_elapsed = max(0.0, float(max_elapsed_seconds))
    jitter = max(0.0, min(0.5, float(jitter_ratio)))

    started = clock_fn()
    last_exc: BaseException | None = None

    for attempt in range(1, attempts + 1):
        try:
            return await operation()
        except Exception as exc:
            last_exc = exc
            if attempt >= attempts or not is_transient_db_connect_error(exc):
                raise

            elapsed = max(0.0, clock_fn() - started)
            remaining = max_elapsed - elapsed
            if remaining <= 0.0:
                raise

            raw_delay = min(max_delay, base_delay * (2 ** (attempt - 1)))
            if jitter > 0.0 and raw_delay > 0.0:
                spread = raw_delay * jitter
                raw_delay = max(0.0, raw_delay + rng_fn(-spread, spread))
            delay = min(raw_delay, remaining)

            if on_retry is not None:
                hook_result = on_retry(attempt, exc, delay)
                if hook_result is not None:
                    await hook_result

            if delay > 0.0:
                await sleep_fn(delay)

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Cold-start retry loop exited without result or exception.")


@dataclass
class InlineJobBudget:
    """Tracks wall-clock execution budget for inline serverless jobs.

    Ensures work slices stop cleanly with headroom before Vercel Hobby's
    hard serverless execution limit (clamped to <= 55 seconds).
    """

    total_budget_seconds: float = 40.0
    reserve_seconds: float = 0.25
    clock_fn: Callable[[], float] = time.monotonic
    _started: float = field(init=False)
    _clamped_total: float = field(init=False)

    def __post_init__(self) -> None:
        self._clamped_total = max(0.5, min(float(self.total_budget_seconds), 55.0))
        self.reserve_seconds = max(0.0, min(float(self.reserve_seconds), self._clamped_total * 0.5))
        self._started = self.clock_fn()

    @property
    def clamped_total_seconds(self) -> float:
        return self._clamped_total

    def elapsed_seconds(self) -> float:
        return max(0.0, self.clock_fn() - self._started)

    def remaining_seconds(self) -> float:
        return max(0.0, self._clamped_total - self.elapsed_seconds())

    def can_start_step(self, min_step_seconds: float = 0.2) -> bool:
        return (self.remaining_seconds() - self.reserve_seconds) >= max(0.0, float(min_step_seconds))

    def slice_budget(
        self,
        *,
        max_step_seconds: float | None = None,
        remaining_slots: int = 1,
        min_step_seconds: float = 0.25,
    ) -> float:
        usable = max(0.0, self.remaining_seconds() - self.reserve_seconds)
        if usable <= 0.0:
            return 0.0
        slots = max(1, int(remaining_slots))
        even_share = self._clamped_total / slots
        candidate = min(usable, even_share)
        if max_step_seconds is not None:
            candidate = min(candidate, max(0.0, float(max_step_seconds)))
        return max(min(min_step_seconds, usable), candidate)
