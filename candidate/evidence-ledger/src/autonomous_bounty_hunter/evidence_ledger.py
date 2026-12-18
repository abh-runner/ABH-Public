"""Append-only evidence records and status history.

The ledger stores provenance, not truth: recording a source never verifies a
claim. Status changes are separate immutable events. The caller owns the
SQLite connection and transaction; this module never commits or closes it.
"""
from __future__ import annotations

import math
import sqlite3
import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from .models import EvidenceReference
from .safe_text import sanitize_evidence

MAX_TASK_ID = 128
MAX_EVIDENCE_ID = 128
MAX_CLAIM = 2000
MAX_SOURCE_NAME = 200
MAX_EVIDENCE_TYPE = 80
MAX_EXCERPT = 1000
MAX_REASON = 1000
MAX_LIST_LIMIT = 500


class EvidenceError(ValueError):
    """Invalid evidence input or forbidden ledger transition."""


class EvidenceStatus(StrEnum):
    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    STALE = "STALE"
    REVOKED = "REVOKED"


_ALLOWED_TRANSITIONS = {
    EvidenceStatus.UNVERIFIED: frozenset({
        EvidenceStatus.VERIFIED, EvidenceStatus.REJECTED,
        EvidenceStatus.STALE, EvidenceStatus.REVOKED,
    }),
    EvidenceStatus.VERIFIED: frozenset({
        EvidenceStatus.STALE, EvidenceStatus.REVOKED,
    }),
    EvidenceStatus.REJECTED: frozenset({EvidenceStatus.REVOKED}),
    EvidenceStatus.STALE: frozenset({EvidenceStatus.REVOKED}),
    EvidenceStatus.REVOKED: frozenset(),
}


def _utc(value: datetime | None, field: str) -> datetime:
    if value is None:
        value = datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise EvidenceError(field + "_must_be_timezone_aware")
    return value.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return _utc(value, "timestamp").isoformat(timespec="microseconds")


def _identifier(value: str, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError(field + "_required")
    result = value.strip()
    if len(result) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in result):
        raise EvidenceError(field + "_invalid")
    return result


def _safe_text(value: str, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError(field + "_required")
    if len(value) > limit:
        raise EvidenceError(field + "_too_long")
    if any((ord(ch) < 32 and ch not in "\n\t") or ord(ch) == 127 for ch in value):
        raise EvidenceError(field + "_contains_control_characters")
    result = sanitize_evidence(value, limit=limit)
    if not result:
        raise EvidenceError(field + "_empty_after_sanitization")
    return result


def _confidence(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError("confidence_must_be_a_finite_number_between_zero_and_one")
    result = float(value)
    if not math.isfinite(result) or not 0.0 <= result <= 1.0:
        raise EvidenceError("confidence_must_be_a_finite_number_between_zero_and_one")
    return result


def _status(value: EvidenceStatus | str) -> EvidenceStatus:
    if isinstance(value, EvidenceStatus):
        return value
    if not isinstance(value, str):
        raise EvidenceError("status_invalid")
    try:
        return EvidenceStatus(value)
    except ValueError as exc:
        raise EvidenceError("status_invalid") from exc


def _as_dict(cursor: sqlite3.Cursor, row: tuple[Any, ...] | sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {column[0]: row[index] for index, column in enumerate(cursor.description or ())}


class EvidenceLedger:
    """SQLite evidence ledger with immutable records and append-only status events."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("connection_must_be_sqlite_connection")
        self.connection = connection
        self._initialize()

    def _initialize(self) -> None:
        # Execute DDL one statement at a time. sqlite3.executescript() implicitly
        # commits an open transaction, which would violate caller ownership.
        statements = (
            """
            CREATE TABLE IF NOT EXISTS evidence_records (
                evidence_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                claim TEXT NOT NULL,
                source_name TEXT NOT NULL,
                source_uri TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                excerpt TEXT NOT NULL,
                confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
                observed_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_evidence_records_task_observed
                ON evidence_records(task_id, observed_at DESC)
            """,
            """
            CREATE TABLE IF NOT EXISTS evidence_status_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('UNVERIFIED', 'VERIFIED', 'REJECTED', 'STALE', 'REVOKED')
                ),
                reason TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_evidence_status_latest
                ON evidence_status_events(evidence_id, sequence DESC)
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_records_initial_status
            AFTER INSERT ON evidence_records
            BEGIN
                INSERT INTO evidence_status_events(
                    evidence_id, status, reason, observed_at, created_at
                ) VALUES (
                    NEW.evidence_id, 'UNVERIFIED', 'initial_status',
                    NEW.observed_at, NEW.created_at
                );
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_status_events_validate_insert
            BEFORE INSERT ON evidence_status_events
            BEGIN
                SELECT CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM evidence_records
                        WHERE evidence_id = NEW.evidence_id
                    ) THEN RAISE(ABORT, 'evidence_not_found')
                END;
                SELECT CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM evidence_status_events
                        WHERE evidence_id = NEW.evidence_id
                    ) AND NEW.status != 'UNVERIFIED'
                    THEN RAISE(ABORT, 'initial_status_must_be_unverified')
                END;
                SELECT CASE
                    WHEN EXISTS (
                        SELECT 1
                        FROM evidence_status_events AS previous
                        WHERE previous.evidence_id = NEW.evidence_id
                          AND previous.sequence = (
                              SELECT MAX(sequence)
                              FROM evidence_status_events
                              WHERE evidence_id = NEW.evidence_id
                          )
                          AND (
                              previous.observed_at > NEW.observed_at
                              OR NOT (
                                  (previous.status = 'UNVERIFIED'
                                      AND NEW.status IN ('VERIFIED', 'REJECTED', 'STALE', 'REVOKED'))
                                  OR (previous.status = 'VERIFIED'
                                      AND NEW.status IN ('STALE', 'REVOKED'))
                                  OR (previous.status IN ('REJECTED', 'STALE')
                                      AND NEW.status = 'REVOKED')
                              )
                          )
                    ) THEN RAISE(ABORT, 'invalid_status_transition_or_time')
                END;
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_records_no_duplicate_id
            BEFORE INSERT ON evidence_records
            WHEN EXISTS (
                SELECT 1 FROM evidence_records WHERE evidence_id = NEW.evidence_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'evidence_records_are_append_only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_status_events_no_replace
            BEFORE INSERT ON evidence_status_events
            WHEN NEW.sequence > 0 AND EXISTS (
                SELECT 1 FROM evidence_status_events WHERE sequence = NEW.sequence
            )
            BEGIN
                SELECT RAISE(ABORT, 'evidence_status_events_are_append_only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_records_no_update
            BEFORE UPDATE ON evidence_records
            BEGIN
                SELECT RAISE(ABORT, 'evidence_records_are_append_only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_records_no_delete
            BEFORE DELETE ON evidence_records
            BEGIN
                SELECT RAISE(ABORT, 'evidence_records_are_append_only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_status_events_no_update
            BEFORE UPDATE ON evidence_status_events
            BEGIN
                SELECT RAISE(ABORT, 'evidence_status_events_are_append_only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS evidence_status_events_no_delete
            BEFORE DELETE ON evidence_status_events
            BEGIN
                SELECT RAISE(ABORT, 'evidence_status_events_are_append_only');
            END
            """,
        )
        for statement in statements:
            self.connection.execute(statement)

    def add(
        self,
        *,
        task_id: str,
        claim: str,
        source_name: str,
        source_uri: str,
        observed_at: datetime,
        confidence: float = 0.5,
        excerpt: str = "",
        evidence_type: str = "source",
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        """Append one unverified evidence record; never upgrades claim confidence."""
        task = _identifier(task_id, "task_id", MAX_TASK_ID)
        identifier = _identifier(evidence_id, "evidence_id", MAX_EVIDENCE_ID) if evidence_id is not None else uuid.uuid4().hex
        claim_text = _safe_text(claim, "claim", MAX_CLAIM)
        source = _safe_text(source_name, "source_name", MAX_SOURCE_NAME)
        kind = _safe_text(evidence_type, "evidence_type", MAX_EVIDENCE_TYPE)
        snippet = "" if excerpt == "" else _safe_text(excerpt, "excerpt", MAX_EXCERPT)
        observed = _utc(observed_at, "observed_at")
        # Reuse the canonical domain URL policy, including credential, private-IP,
        # localhost, and sensitive-query rejection. This does not prove DNS safety.
        reference = EvidenceReference(
            source_name=source,
            uri=source_uri,
            evidence_type=kind,
            observed_at=observed,
        )
        created = datetime.now(timezone.utc)
        self.connection.execute(
            """
            INSERT INTO evidence_records(
                evidence_id, task_id, claim, source_name, source_uri, evidence_type,
                excerpt, confidence, observed_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identifier, task, claim_text, reference.source_name, reference.uri,
                reference.evidence_type, snippet, _confidence(confidence),
                _stamp(reference.observed_at), _stamp(created),
            ),
        )
        result = self.get(identifier)
        if result is None:
            raise EvidenceError("evidence_insert_not_visible")
        return result

    def get(self, evidence_id: str) -> dict[str, Any] | None:
        identifier = _identifier(evidence_id, "evidence_id", MAX_EVIDENCE_ID)
        cursor = self.connection.execute(
            """
            SELECT record.*, event.status, event.reason AS status_reason,
                   event.observed_at AS status_observed_at
            FROM evidence_records AS record
            JOIN evidence_status_events AS event
              ON event.sequence = (
                  SELECT MAX(latest.sequence)
                  FROM evidence_status_events AS latest
                  WHERE latest.evidence_id = record.evidence_id
              )
            WHERE record.evidence_id = ?
            """,
            (identifier,),
        )
        return _as_dict(cursor, cursor.fetchone())

    def list_for_task(self, task_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        task = _identifier(task_id, "task_id", MAX_TASK_ID)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIST_LIMIT:
            raise EvidenceError("limit_must_be_between_one_and_five_hundred")
        cursor = self.connection.execute(
            """
            SELECT record.*, event.status, event.reason AS status_reason,
                   event.observed_at AS status_observed_at
            FROM evidence_records AS record
            JOIN evidence_status_events AS event
              ON event.sequence = (
                  SELECT MAX(latest.sequence)
                  FROM evidence_status_events AS latest
                  WHERE latest.evidence_id = record.evidence_id
              )
            WHERE record.task_id = ?
            ORDER BY record.observed_at DESC, record.evidence_id ASC
            LIMIT ?
            """,
            (task, limit),
        )
        return [_as_dict(cursor, row) or {} for row in cursor.fetchall()]

    def history(self, evidence_id: str) -> list[dict[str, Any]]:
        identifier = _identifier(evidence_id, "evidence_id", MAX_EVIDENCE_ID)
        cursor = self.connection.execute(
            """
            SELECT sequence, evidence_id, status, reason, observed_at, created_at
            FROM evidence_status_events
            WHERE evidence_id = ?
            ORDER BY sequence ASC
            """,
            (identifier,),
        )
        return [_as_dict(cursor, row) or {} for row in cursor.fetchall()]


    def record_opportunity_evidence(
        self,
        *,
        task_id: str,
        claim: str,
        source_name: str,
        evidence: Any,
        confidence: float = 0.5,
        evidence_type: str = "opportunity_gate",
    ) -> list[dict[str, Any]]:
        """Persist source provenance from the existing opportunity-trust contract.

        This adapter deliberately records every item as UNVERIFIED. A PASS/FAIL
        label in an input object is not itself a durable verification decision;
        a caller must append an explicit status transition after its own gate.
        """
        from .opportunity_trust import Evidence as OpportunityEvidence

        if not isinstance(evidence, OpportunityEvidence):
            raise EvidenceError("opportunity_evidence_type_invalid")
        if not evidence.source_urls:
            raise EvidenceError("opportunity_evidence_sources_required")
        normalized = evidence.observed_at[:-1] + "+00:00" if evidence.observed_at.endswith("Z") else evidence.observed_at
        try:
            observed = datetime.fromisoformat(normalized)
        except (TypeError, ValueError) as exc:
            raise EvidenceError("opportunity_evidence_timestamp_invalid") from exc
        if observed.tzinfo is None or observed.utcoffset() is None:
            raise EvidenceError("opportunity_evidence_timestamp_invalid")
        return [
            self.add(
                task_id=task_id,
                claim=claim,
                source_name=source_name,
                source_uri=source_url,
                evidence_type=evidence_type,
                excerpt=evidence.reason,
                observed_at=observed,
                confidence=confidence,
            )
            for source_url in evidence.source_urls
        ]


    def set_status(
        self,
        evidence_id: str,
        status: EvidenceStatus | str,
        *,
        reason: str,
        observed_at: datetime,
    ) -> dict[str, Any]:
        """Append a permitted status transition without rewriting prior history."""
        identifier = _identifier(evidence_id, "evidence_id", MAX_EVIDENCE_ID)
        target = _status(status)
        explanation = _safe_text(reason, "reason", MAX_REASON)
        observed = _utc(observed_at, "observed_at")
        current = self.get(identifier)
        if current is None:
            raise EvidenceError("evidence_not_found")
        previous = EvidenceStatus(current["status"])
        if target not in _ALLOWED_TRANSITIONS[previous]:
            raise EvidenceError("invalid_status_transition")
        if observed < datetime.fromisoformat(current["status_observed_at"]):
            raise EvidenceError("status_timestamp_must_not_move_backwards")
        created = datetime.now(timezone.utc)
        self.connection.execute(
            """
            INSERT INTO evidence_status_events(
                evidence_id, status, reason, observed_at, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (identifier, target.value, explanation, _stamp(observed), _stamp(created)),
        )
        result = self.get(identifier)
        if result is None:
            raise EvidenceError("evidence_status_update_not_visible")
        return result
