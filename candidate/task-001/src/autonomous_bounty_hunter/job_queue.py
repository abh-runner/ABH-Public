"""Durable, bounded SQLite job queue with leases and dead-letter handling.

The queue stores references and non-secret task metadata only. It never runs
jobs itself; a separately isolated worker claims and executes them.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping


class QueueError(RuntimeError):
    """Base queue error."""


class LeaseLostError(QueueError):
    """The worker no longer owns a live lease for this job."""


class IdempotencyConflictError(QueueError):
    """An idempotency key was reused with a different job definition."""


class InvalidJobError(ValueError):
    """The submitted job is malformed or contains prohibited secret-like data."""


@dataclass(frozen=True, slots=True)
class Job:
    job_id: str
    job_type: str
    payload: dict[str, object]
    idempotency_key: str
    status: str
    attempts: int
    max_attempts: int
    available_at: datetime
    lease_owner: str | None = None
    lease_expires_at: datetime | None = None
    lease_token: str | None = None
    last_error_code: str | None = None


@dataclass(frozen=True, slots=True)
class EnqueueResult:
    job: Job
    created: bool


_SECRET_KEY = re.compile(
    r"(?:secret|password|passwd|token|api[_-]?key|authorization|private[_-]?key|"
    r"credential|cookie|bank[_-]?account|iban)",
    re.IGNORECASE,
)


def _utc(value: datetime | None, field: str) -> datetime:
    result = value or datetime.now(timezone.utc)
    if not isinstance(result, datetime) or result.tzinfo is None or result.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware")
    return result.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _safe_payload(value: object, path: str = "payload") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise InvalidJobError(f"{path} keys must be strings")
            if _SECRET_KEY.search(key):
                raise InvalidJobError(f"{path} contains a prohibited secret-like field")
            _safe_payload(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _safe_payload(child, f"{path}[{index}]")
    elif value is None or isinstance(value, (str, int, float, bool)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            raise InvalidJobError(f"{path} contains a non-finite number")
    else:
        raise InvalidJobError(f"{path} contains a non-JSON value")


class SQLiteJobQueue:
    """A single-database durable queue safe for multiple local worker processes."""

    def __init__(self, database: str | Path, *, busy_timeout_ms: int = 5000) -> None:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.connection = sqlite3.connect(str(database), timeout=busy_timeout_ms / 1000)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
        self.connection.execute("PRAGMA journal_mode = WAL")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS queue_jobs (
                job_id TEXT PRIMARY KEY,
                job_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL CHECK(status IN ('PENDING','LEASED','COMPLETED','DEAD')),
                attempts INTEGER NOT NULL CHECK(attempts >= 0),
                max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 20),
                available_at TEXT NOT NULL,
                lease_owner TEXT,
                lease_token_hash TEXT,
                lease_expires_at TEXT,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                CHECK (
                    (status = 'LEASED' AND lease_owner IS NOT NULL
                     AND lease_token_hash IS NOT NULL AND lease_expires_at IS NOT NULL)
                    OR
                    (status != 'LEASED' AND lease_owner IS NULL
                     AND lease_token_hash IS NULL AND lease_expires_at IS NULL)
                )
            );
            CREATE INDEX IF NOT EXISTS idx_queue_ready
                ON queue_jobs(status, available_at, created_at);
            CREATE INDEX IF NOT EXISTS idx_queue_lease
                ON queue_jobs(status, lease_expires_at);
        """)

    def _row_to_job(self, row: sqlite3.Row, lease_token: str | None = None) -> Job:
        return Job(
            job_id=row["job_id"],
            job_type=row["job_type"],
            payload=json.loads(row["payload_json"]),
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            attempts=row["attempts"],
            max_attempts=row["max_attempts"],
            available_at=datetime.fromisoformat(row["available_at"]),
            lease_owner=row["lease_owner"],
            lease_expires_at=datetime.fromisoformat(row["lease_expires_at"]) if row["lease_expires_at"] else None,
            lease_token=lease_token,
            last_error_code=row["last_error_code"],
        )

    def _get(self, job_id: str) -> Job:
        row = self.connection.execute("SELECT * FROM queue_jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(job_id)
        return self._row_to_job(row)

    def enqueue(
        self,
        job_type: str,
        payload: Mapping[str, object],
        *,
        idempotency_key: str,
        max_attempts: int = 3,
        available_at: datetime | None = None,
        now: datetime | None = None,
    ) -> EnqueueResult:
        if not isinstance(job_type, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{1,79}", job_type):
            raise InvalidJobError("job_type must be a lowercase identifier")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise InvalidJobError("idempotency_key is required")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 20:
            raise InvalidJobError("max_attempts must be between 1 and 20")
        if not isinstance(payload, Mapping):
            raise InvalidJobError("payload must be a mapping")
        _safe_payload(payload)
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(encoded.encode("utf-8")) > 65536:
            raise InvalidJobError("payload exceeds 64 KiB")
        current = _utc(now, "now")
        ready = _utc(available_at, "available_at") if available_at is not None else current
        job_id = secrets.token_hex(16)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.connection.execute("""
                INSERT OR IGNORE INTO queue_jobs
                (job_id,job_type,payload_json,idempotency_key,status,attempts,max_attempts,
                 available_at,created_at,updated_at)
                VALUES(?,?,?,?, 'PENDING',0,?,?,?,?)
            """, (job_id, job_type, encoded, idempotency_key, max_attempts,
                  _stamp(ready), _stamp(current), _stamp(current)))
            row = self.connection.execute(
                "SELECT * FROM queue_jobs WHERE idempotency_key=?", (idempotency_key,)
            ).fetchone()
            created = row["job_id"] == job_id
            if not created and (row["job_type"] != job_type or row["payload_json"] != encoded):
                raise IdempotencyConflictError(
                    "idempotency_key already belongs to a different job definition"
                )
            self.connection.commit()
            return EnqueueResult(self._row_to_job(row), created)
        except Exception:
            self.connection.rollback()
            raise

    def _reap_expired(self, now: datetime) -> None:
        stamp = _stamp(now)
        self.connection.execute("""
            UPDATE queue_jobs
            SET status=CASE WHEN attempts >= max_attempts THEN 'DEAD' ELSE 'PENDING' END,
                lease_owner=NULL, lease_token_hash=NULL, lease_expires_at=NULL,
                last_error_code='lease_expired', updated_at=?
            WHERE status='LEASED' AND lease_expires_at <= ?
        """, (stamp, stamp))

    def claim(
        self,
        worker_id: str,
        *,
        now: datetime | None = None,
        lease_seconds: int = 120,
        job_type: str | None = None,
    ) -> Job | None:
        if job_type is not None and (not isinstance(job_type, str) or not job_type.strip()):
            raise ValueError("job_type must be a non-empty string")
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        current = _utc(now, "now")
        expires = current + timedelta(seconds=lease_seconds)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self._reap_expired(current)
            if job_type is None:
                row = self.connection.execute("""
                    SELECT * FROM queue_jobs
                    WHERE status='PENDING' AND available_at <= ?
                    ORDER BY available_at, created_at, job_id LIMIT 1
                """, (_stamp(current),)).fetchone()
            else:
                row = self.connection.execute("""
                    SELECT * FROM queue_jobs
                    WHERE status='PENDING' AND available_at <= ? AND job_type=?
                    ORDER BY available_at, created_at, job_id LIMIT 1
                """, (_stamp(current), job_type)).fetchone()
            if row is None:
                self.connection.commit()
                return None
            token = secrets.token_urlsafe(32)
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            updated = self.connection.execute("""
                UPDATE queue_jobs SET status='LEASED', attempts=attempts+1,
                    lease_owner=?, lease_token_hash=?, lease_expires_at=?, updated_at=?
                WHERE job_id=? AND status='PENDING'
            """, (worker_id, digest, _stamp(expires), _stamp(current), row["job_id"]))
            if updated.rowcount != 1:
                raise QueueError("job claim lost despite write lock")
            claimed = self.connection.execute(
                "SELECT * FROM queue_jobs WHERE job_id=?", (row["job_id"],)
            ).fetchone()
            self.connection.commit()
            return self._row_to_job(claimed, token)
        except Exception:
            self.connection.rollback()
            raise

    def _assert_lease(self, job_id: str, worker_id: str, lease_token: str, now: datetime) -> sqlite3.Row:
        row = self.connection.execute("SELECT * FROM queue_jobs WHERE job_id=?", (job_id,)).fetchone()
        digest = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()
        if (
            row is None or row["status"] != "LEASED"
            or row["lease_owner"] != worker_id
            or not secrets.compare_digest(row["lease_token_hash"] or "", digest)
            or row["lease_expires_at"] <= _stamp(now)
        ):
            raise LeaseLostError("worker does not hold a live lease")
        return row

    def heartbeat(
        self, job_id: str, worker_id: str, lease_token: str, *,
        now: datetime | None = None, lease_seconds: int = 120,
    ) -> datetime:
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        current = _utc(now, "now")
        expires = current + timedelta(seconds=lease_seconds)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self._assert_lease(job_id, worker_id, lease_token, current)
            self.connection.execute(
                "UPDATE queue_jobs SET lease_expires_at=?,updated_at=? WHERE job_id=?",
                (_stamp(expires), _stamp(current), job_id),
            )
            self.connection.commit()
            return expires
        except Exception:
            self.connection.rollback()
            raise

    def complete(
        self, job_id: str, worker_id: str, lease_token: str, *,
        now: datetime | None = None,
    ) -> None:
        current = _utc(now, "now")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self._assert_lease(job_id, worker_id, lease_token, current)
            self.connection.execute("""
                UPDATE queue_jobs SET status='COMPLETED',lease_owner=NULL,
                    lease_token_hash=NULL,lease_expires_at=NULL,updated_at=?
                WHERE job_id=?
            """, (_stamp(current), job_id))
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def fail(
        self, job_id: str, worker_id: str, lease_token: str, *,
        error_code: str, retryable: bool, retry_delay_seconds: int = 0,
        now: datetime | None = None,
    ) -> str:
        if not isinstance(error_code, str) or not re.fullmatch(r"[a-z0-9_.-]{1,80}", error_code):
            raise ValueError("error_code must be a safe identifier")
        if not isinstance(retryable, bool):
            raise TypeError("retryable must be a boolean")
        if isinstance(retry_delay_seconds, bool) or not isinstance(retry_delay_seconds, int) or not 0 <= retry_delay_seconds <= 86400:
            raise ValueError("retry_delay_seconds must be between 0 and 86400")
        current = _utc(now, "now")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self._assert_lease(job_id, worker_id, lease_token, current)
            retry = retryable and row["attempts"] < row["max_attempts"]
            status = "PENDING" if retry else "DEAD"
            available = current + timedelta(seconds=retry_delay_seconds) if retry else current
            self.connection.execute("""
                UPDATE queue_jobs SET status=?,available_at=?,last_error_code=?,
                    lease_owner=NULL,lease_token_hash=NULL,lease_expires_at=NULL,updated_at=?
                WHERE job_id=?
            """, (status, _stamp(available), error_code, _stamp(current), job_id))
            self.connection.commit()
            return status
        except Exception:
            self.connection.rollback()
            raise

    def get(self, job_id: str) -> Job:
        return self._get(job_id)

    def counts(self) -> dict[str, int]:
        rows = self.connection.execute(
            "SELECT status,COUNT(*) AS total FROM queue_jobs GROUP BY status"
        ).fetchall()
        return {row["status"]: row["total"] for row in rows}

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "SQLiteJobQueue":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
