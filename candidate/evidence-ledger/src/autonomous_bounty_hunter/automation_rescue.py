"""Safe retry classification for ABH's existing durable job queue.

This module does not issue requests, sleep, or create a second queue. It
classifies a failure and delegates the state transition to SQLiteJobQueue.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


_RETRYABLE_TRANSPORT_ERRORS = frozenset({
    "timeout",
    "connection_reset",
    "temporary_network",
})


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Bounded retry policy; max_attempts includes the initial attempt."""

    max_attempts: int = 3
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 30.0
    retryable_status_codes: frozenset[int] = field(
        default_factory=lambda: frozenset({408, 425, 429, 500, 502, 503, 504})
    )

    def __post_init__(self) -> None:
        if isinstance(self.max_attempts, bool) or not isinstance(self.max_attempts, int):
            raise ValueError("max_attempts must be an integer")
        if not 1 <= self.max_attempts <= 20:
            raise ValueError("max_attempts must be between 1 and 20")
        for name in ("base_delay_seconds", "max_delay_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a finite non-negative number")
            if not math.isfinite(value) or value < 0 or value > 86400:
                raise ValueError(f"{name} must be finite and between 0 and 86400")
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("max_delay_seconds cannot be below base_delay_seconds")
        codes = frozenset(self.retryable_status_codes)
        if any(isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599 for code in codes):
            raise ValueError("retryable_status_codes must contain HTTP status integers")
        object.__setattr__(self, "retryable_status_codes", codes)


@dataclass(frozen=True, slots=True)
class RetryDecision:
    retry: bool
    failed_attempt: int
    delay_seconds: float
    reason: str


@dataclass(frozen=True, slots=True)
class RetryApplication:
    decision: RetryDecision
    queue_status: str


def decide_retry(
    failed_attempt: int,
    policy: RetryPolicy = RetryPolicy(),
    *,
    status_code: int | None = None,
    error_kind: str | None = None,
    retry_after_seconds: float | None = None,
) -> RetryDecision:
    """Classify a failure without sleeping or performing another request."""
    if isinstance(failed_attempt, bool) or not isinstance(failed_attempt, int) or failed_attempt < 1:
        raise ValueError("failed_attempt must be a positive integer")
    if status_code is not None and (
        isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599
    ):
        raise ValueError("status_code must be a valid HTTP status integer")
    if retry_after_seconds is not None and (
        isinstance(retry_after_seconds, bool)
        or not isinstance(retry_after_seconds, (int, float))
        or not math.isfinite(retry_after_seconds)
        or retry_after_seconds < 0
    ):
        raise ValueError("retry_after_seconds must be finite and non-negative")

    if failed_attempt >= policy.max_attempts:
        return RetryDecision(False, failed_attempt, 0.0, "attempt_limit_reached")

    if status_code is not None:
        retryable = status_code in policy.retryable_status_codes
        reason = "retryable_http_status" if retryable else "non_retryable_http_status"
    else:
        retryable = error_kind in _RETRYABLE_TRANSPORT_ERRORS
        reason = "retryable_transport_error" if retryable else "non_retryable_error"

    if not retryable:
        return RetryDecision(False, failed_attempt, 0.0, reason)

    if retry_after_seconds is not None:
        delay = min(float(retry_after_seconds), float(policy.max_delay_seconds))
    else:
        delay = min(
            float(policy.base_delay_seconds) * (2 ** min(failed_attempt - 1, 30)),
            float(policy.max_delay_seconds),
        )
    return RetryDecision(True, failed_attempt, delay, reason)


def fail_job_with_policy(
    queue: Any,
    job_id: str,
    worker_id: str,
    lease_token: str,
    *,
    error_code: str,
    policy: RetryPolicy | None = None,
    status_code: int | None = None,
    error_kind: str | None = None,
    retry_after_seconds: float | None = None,
    now: datetime | None = None,
) -> RetryApplication:
    """Classify then fail a currently leased ABH job using its existing queue.

    The queue remains authoritative for lease ownership and max_attempts.
    Delays are rounded up because SQLiteJobQueue stores integer seconds.
    """
    job = queue.get(job_id)
    requested_policy = policy or RetryPolicy(max_attempts=job.max_attempts)
    effective_policy = RetryPolicy(
        max_attempts=min(requested_policy.max_attempts, job.max_attempts),
        base_delay_seconds=requested_policy.base_delay_seconds,
        max_delay_seconds=requested_policy.max_delay_seconds,
        retryable_status_codes=requested_policy.retryable_status_codes,
    )
    decision = decide_retry(
        job.attempts,
        effective_policy,
        status_code=status_code,
        error_kind=error_kind,
        retry_after_seconds=retry_after_seconds,
    )
    delay = math.ceil(decision.delay_seconds) if decision.retry else 0
    status = queue.fail(
        job_id,
        worker_id,
        lease_token,
        error_code=error_code,
        retryable=decision.retry,
        retry_delay_seconds=delay,
        now=now,
    )
    return RetryApplication(decision, status)
