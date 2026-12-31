"""Immutable, versioned commercial service-order record (data contract only).

This module records WHAT was agreed (offer, payer binding, scope hash, price) so that
later steps (delivery evidence, customer acceptance, receivable, receipt) can bind to
one exact, versioned order instead of the generic ``abh_work_items`` state.

It deliberately proves nothing about authority: it does not authenticate the payer,
verify evidence contents, accept delivery, create receivables or move money. Every
public view reports ``payer_identity_verified``, ``acceptance_recorded`` and
``receivable_creation_authorized`` as False.

``SERVICE_ORDER_DDL`` is a PROPOSED schema used by the fixture tests. It is not a
migration and is not applied anywhere; a later PR must turn it into a numbered
migration verbatim and test it against a copy of the live schema first.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit


class ServiceOrderError(ValueError):
    """Raised when a service-order record or transition is invalid."""


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_MAX_MINOR_UNITS = 9_223_372_036_854_775_807
_PRINTABLE_ASCII = re.compile(r"^[!-~]+$")
VIEW_CONTRACT = "abh.service_order_view.v1"

# Keys a commercial-acceptance validator needs from an order (see PR #451).
ACCEPTANCE_EXPECTED_KEYS = frozenset({
    "service_order_id", "payer_id", "offer_id", "offer_version", "scope_sha256",
    "delivered_artifact_sha256", "acceptance_criteria_sha256", "amount_minor", "currency",
})

SERVICE_ORDER_DDL = """
CREATE TABLE IF NOT EXISTS abh_service_orders (
    service_order_id TEXT NOT NULL CHECK (length(service_order_id) BETWEEN 1 AND 128 AND service_order_id NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(service_order_id, 1, 1) GLOB '[A-Za-z0-9]'),
    version INTEGER NOT NULL CHECK (typeof(version) = 'integer' AND version >= 1),
    offer_id TEXT NOT NULL CHECK (length(offer_id) BETWEEN 1 AND 128 AND offer_id NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(offer_id, 1, 1) GLOB '[A-Za-z0-9]'),
    offer_version TEXT NOT NULL CHECK (length(offer_version) BETWEEN 1 AND 128 AND offer_version NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(offer_version, 1, 1) GLOB '[A-Za-z0-9]'),
    payer_id TEXT NOT NULL CHECK (length(payer_id) BETWEEN 1 AND 128 AND payer_id NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(payer_id, 1, 1) GLOB '[A-Za-z0-9]'),
    scope_sha256 TEXT NOT NULL CHECK (length(scope_sha256) = 64 AND scope_sha256 NOT GLOB '*[^0-9a-f]*'),
    acceptance_criteria_sha256 TEXT NOT NULL CHECK (length(acceptance_criteria_sha256) = 64 AND acceptance_criteria_sha256 NOT GLOB '*[^0-9a-f]*'),
    amount_minor INTEGER NOT NULL CHECK (typeof(amount_minor) = 'integer' AND amount_minor > 0),
    currency TEXT NOT NULL CHECK (length(currency) = 3 AND currency NOT GLOB '*[^A-Z]*'),
    order_sha256 TEXT NOT NULL CHECK (length(order_sha256) = 64 AND order_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 128 AND created_by NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(created_by, 1, 1) GLOB '[A-Za-z0-9]'),
    source_evidence_ref TEXT NOT NULL CHECK (substr(source_evidence_ref, 1, 8) = 'https://' AND length(source_evidence_ref) > 8 AND substr(source_evidence_ref, 9, 1) NOT IN ('/', '?', '#', ':', '@')
        AND length(source_evidence_ref) <= 2048 AND source_evidence_ref NOT GLOB '*[^!-~]*'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*'),
    PRIMARY KEY (service_order_id, version)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abh_service_order_events (
    event_id TEXT PRIMARY KEY,
    service_order_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'ORDER_CREATED', 'ORDER_VERSION_ADDED', 'ORDER_CANCELLED')),
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 128 AND actor NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(actor, 1, 1) GLOB '[A-Za-z0-9]'),
    evidence_ref TEXT NOT NULL CHECK (substr(evidence_ref, 1, 8) = 'https://' AND length(evidence_ref) > 8 AND substr(evidence_ref, 9, 1) NOT IN ('/', '?', '#', ':', '@')
        AND length(evidence_ref) <= 2048 AND evidence_ref NOT GLOB '*[^!-~]*'),
    reason_code TEXT CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 128 AND reason_code NOT GLOB '*[^A-Za-z0-9._:-]*' AND substr(reason_code, 1, 1) GLOB '[A-Za-z0-9]')),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*'),
    FOREIGN KEY (service_order_id, version)
        REFERENCES abh_service_orders(service_order_id, version) ON DELETE RESTRICT
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS idx_abh_service_order_one_cancel
    ON abh_service_order_events(service_order_id) WHERE event_type = 'ORDER_CANCELLED';
CREATE TRIGGER IF NOT EXISTS abh_service_orders_no_update BEFORE UPDATE ON abh_service_orders
BEGIN SELECT RAISE(ABORT, 'service orders are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_orders_no_delete BEFORE DELETE ON abh_service_orders
BEGIN SELECT RAISE(ABORT, 'service orders are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_order_events_no_update BEFORE UPDATE ON abh_service_order_events
BEGIN SELECT RAISE(ABORT, 'service order events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_order_events_no_delete BEFORE DELETE ON abh_service_order_events
BEGIN SELECT RAISE(ABORT, 'service order events are append-only'); END;
-- INSERT OR REPLACE deletes the old row without firing DELETE triggers
-- (recursive_triggers is off by default), so existing keys are refused on INSERT.
CREATE TRIGGER IF NOT EXISTS abh_service_orders_no_replace BEFORE INSERT ON abh_service_orders
WHEN EXISTS (SELECT 1 FROM abh_service_orders
             WHERE service_order_id = NEW.service_order_id AND version = NEW.version)
BEGIN SELECT RAISE(ABORT, 'service orders are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_order_events_no_replace BEFORE INSERT ON abh_service_order_events
WHEN EXISTS (SELECT 1 FROM abh_service_order_events WHERE event_id = NEW.event_id)
BEGIN SELECT RAISE(ABORT, 'service order events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_orders_chain BEFORE INSERT ON abh_service_orders
BEGIN
    SELECT RAISE(ABORT, 'service order is cancelled')
    WHERE EXISTS (SELECT 1 FROM abh_service_order_events
                  WHERE service_order_id = NEW.service_order_id AND event_type = 'ORDER_CANCELLED');
    SELECT RAISE(ABORT, 'service order must start at version 1')
    WHERE NEW.version = 1
      AND EXISTS (SELECT 1 FROM abh_service_orders WHERE service_order_id = NEW.service_order_id);
    SELECT RAISE(ABORT, 'service order version gap or payer/offer change')
    WHERE NEW.version > 1
      AND NOT EXISTS (SELECT 1 FROM abh_service_orders
                      WHERE service_order_id = NEW.service_order_id AND version = NEW.version - 1
                        AND payer_id = NEW.payer_id AND offer_id = NEW.offer_id);
END;
CREATE TRIGGER IF NOT EXISTS abh_service_order_events_integrity BEFORE INSERT ON abh_service_order_events
BEGIN
    SELECT RAISE(ABORT, 'invalid service order event')
    WHERE NOT COALESCE((
        (NEW.event_type IN ('ORDER_CREATED', 'ORDER_VERSION_ADDED')
         AND NEW.event_id = 'evt:' || NEW.service_order_id || ':v' || NEW.version
         AND NEW.reason_code IS NULL
         AND EXISTS (SELECT 1 FROM abh_service_orders o
                     WHERE o.service_order_id = NEW.service_order_id AND o.version = NEW.version
                       AND o.created_by = NEW.actor AND o.source_evidence_ref = NEW.evidence_ref
                       AND o.created_at = NEW.created_at
                       AND ((o.version = 1 AND NEW.event_type = 'ORDER_CREATED')
                         OR (o.version > 1 AND NEW.event_type = 'ORDER_VERSION_ADDED'))))
        OR
        (NEW.event_type = 'ORDER_CANCELLED'
         AND NEW.event_id = 'evt:' || NEW.service_order_id || ':cancel'
         AND NEW.reason_code IS NOT NULL
         AND NEW.version = (SELECT MAX(version) FROM abh_service_orders
                            WHERE service_order_id = NEW.service_order_id))
    ), 0);
END;
CREATE TRIGGER IF NOT EXISTS abh_service_orders_audit AFTER INSERT ON abh_service_orders
BEGIN
    INSERT INTO abh_service_order_events (
        event_id, service_order_id, version, event_type, actor, evidence_ref, reason_code, created_at
    ) VALUES (
        'evt:' || NEW.service_order_id || ':v' || NEW.version, NEW.service_order_id, NEW.version,
        CASE WHEN NEW.version = 1 THEN 'ORDER_CREATED' ELSE 'ORDER_VERSION_ADDED' END,
        NEW.created_by, NEW.source_evidence_ref, NULL, NEW.created_at);
END;
"""


def _ident(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ServiceOrderError(f"{field}_invalid")
    return value


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ServiceOrderError(f"{field}_invalid")
    return value


def _https_url(value: Any, field: str) -> str:
    if (not isinstance(value, str) or len(value) > 2048 or not _PRINTABLE_ASCII.fullmatch(value)
            or not value.startswith("https://")):  # case-sensitive, matches the schema CHECK
        raise ServiceOrderError(f"{field}_invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ServiceOrderError(f"{field}_invalid") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or port is not None):
        raise ServiceOrderError(f"{field}_invalid")
    return value


def _timestamp(value: datetime | None) -> str:
    value = value or datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ServiceOrderError("timestamp_must_be_timezone_aware")
    return value.astimezone(timezone.utc).isoformat()


def _changes(result: Any) -> int:
    if isinstance(result, dict):
        meta = result.get("meta", {})
        if isinstance(meta, dict) and isinstance(meta.get("changes"), int):
            return meta["changes"]
        if isinstance(result.get("changes"), int):
            return result["changes"]
    changes = getattr(getattr(result, "meta", None), "changes", None)
    if isinstance(changes, int):
        return changes
    raise RuntimeError("database_did_not_return_change_count")


def _value(row: Any, field: str) -> Any:
    return row[field] if isinstance(row, dict) else getattr(row, field)


def validate_order_fields(
    *, service_order_id: Any, version: Any, offer_id: Any, offer_version: Any, payer_id: Any,
    scope_sha256: Any, acceptance_criteria_sha256: Any, amount_minor: Any, currency: Any,
) -> dict[str, Any]:
    """Validate the commercial terms. Currency must already be upper-case (no silent fixes)."""
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ServiceOrderError("version_invalid")
    if (isinstance(amount_minor, bool) or not isinstance(amount_minor, int)
            or amount_minor < 1 or amount_minor > _MAX_MINOR_UNITS):
        raise ServiceOrderError("amount_minor_must_be_positive_integer")
    if not isinstance(currency, str) or not _CURRENCY.fullmatch(currency):
        raise ServiceOrderError("currency_invalid")
    return {
        "service_order_id": _ident(service_order_id, "service_order_id"),
        "version": version,
        "offer_id": _ident(offer_id, "offer_id"),
        "offer_version": _ident(offer_version, "offer_version"),
        "payer_id": _ident(payer_id, "payer_id"),
        "scope_sha256": _digest(scope_sha256, "scope_sha256"),
        "acceptance_criteria_sha256": _digest(acceptance_criteria_sha256, "acceptance_criteria_sha256"),
        "amount_minor": amount_minor,
        "currency": currency,
    }


def canonical_order_hash(fields: dict[str, Any]) -> str:
    """SHA-256 of the commercial terms only; timestamps and actor labels are excluded."""
    payload = json.dumps({k: fields[k] for k in sorted(fields)}, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def order_view(row: Any, *, cancelled: bool, latest_version: int) -> dict[str, Any]:
    """Public view of a stored order.

    This module never verifies the payer, so the three authority flags are always False
    here. A future layer that authenticates payers must produce its own view; consumers must
    not infer authority from this one.
    """
    keys = ("service_order_id", "version", "offer_id", "offer_version", "payer_id", "scope_sha256",
            "acceptance_criteria_sha256", "amount_minor", "currency", "order_sha256",
            "created_by", "source_evidence_ref", "created_at")
    view = {k: _value(row, k) for k in keys}
    view.update({
        "contract": VIEW_CONTRACT,
        "status": "CANCELLED" if cancelled else "ORDERED",
        "is_latest": view["version"] == latest_version,
        "payer_identity_verified": False,
        "acceptance_recorded": False,
        "receivable_creation_authorized": False,
    })
    return view


_HASHED_FIELDS = ("service_order_id", "version", "offer_id", "offer_version", "payer_id",
                  "scope_sha256", "acceptance_criteria_sha256", "amount_minor", "currency")


def acceptance_expectation(order: dict[str, Any], delivered_artifact_sha256: Any) -> dict[str, Any]:
    """Build the exact ``expected`` mapping a commercial-acceptance validator needs.

    Requires an order view produced by this module (contract marker) whose commercial terms
    still hash to ``order_sha256``, that is active (not cancelled) and the latest version.
    It does NOT depend on, grant or assert payer verification: whether the payer is
    authenticated is decided by a later layer. A self-consistent forged dict would still pass,
    so a persisted-acceptance flow must reload the order by id and version from the database
    and compare ``order_sha256`` before binding anything to it.
    """
    if not isinstance(order, dict) or order.get("contract") != VIEW_CONTRACT:
        raise ServiceOrderError("order_view_required")
    try:
        terms = validate_order_fields(**{k: order[k] for k in _HASHED_FIELDS})
    except KeyError:
        raise ServiceOrderError("order_view_required") from None
    if canonical_order_hash(terms) != order.get("order_sha256"):
        raise ServiceOrderError("order_view_hash_mismatch")
    if order.get("status") != "ORDERED":
        raise ServiceOrderError("service_order_not_active")
    if order.get("is_latest") is not True:
        raise ServiceOrderError("service_order_version_superseded")
    expected = {k: terms[k] for k in ACCEPTANCE_EXPECTED_KEYS - {"delivered_artifact_sha256"}}
    expected["delivered_artifact_sha256"] = _digest(delivered_artifact_sha256, "delivered_artifact_sha256")
    return expected


class ServiceOrderStore:
    """Async Cloudflare D1 adapter. No payment, contact or acceptance capability."""

    def __init__(self, database: Any) -> None:
        self.database = database

    async def _first(self, sql: str, *params: Any) -> Any:
        return await self.database.prepare(sql).bind(*params).first()

    async def _cancelled(self, service_order_id: str) -> bool:
        row = await self._first(
            "SELECT 1 AS x FROM abh_service_order_events "
            "WHERE service_order_id = ? AND event_type = 'ORDER_CANCELLED'", service_order_id)
        return row is not None

    async def get_order(self, service_order_id: str, version: int | None = None) -> dict[str, Any] | None:
        service_order_id = _ident(service_order_id, "service_order_id")
        latest = await self._first(
            "SELECT MAX(version) AS v FROM abh_service_orders WHERE service_order_id = ?", service_order_id)
        latest_version = _value(latest, "v") if latest is not None else None
        if latest_version is None:
            return None
        wanted = latest_version if version is None else version
        row = await self._first(
            "SELECT * FROM abh_service_orders WHERE service_order_id = ? AND version = ?",
            service_order_id, wanted)
        if row is None:
            return None
        return order_view(row, cancelled=await self._cancelled(service_order_id),
                          latest_version=latest_version)

    async def record_order_version(
        self, *, service_order_id: str, version: int, offer_id: str, offer_version: str,
        payer_id: str, scope_sha256: str, acceptance_criteria_sha256: str, amount_minor: int,
        currency: str, created_by: str, source_evidence_ref: str, now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append one immutable order version (version 1 creates; later versions amend).

        Replaying identical terms is idempotent; different terms for an existing
        (order, version) are a conflict. The payer and offer ID can never change inside an
        order, versions cannot skip, and a cancelled order accepts no new versions. These
        rules are enforced by the database itself, so a direct SQL writer cannot bypass them.
        """
        fields = validate_order_fields(
            service_order_id=service_order_id, version=version, offer_id=offer_id,
            offer_version=offer_version, payer_id=payer_id, scope_sha256=scope_sha256,
            acceptance_criteria_sha256=acceptance_criteria_sha256, amount_minor=amount_minor,
            currency=currency)
        actor = _ident(created_by, "created_by")
        evidence = _https_url(source_evidence_ref, "source_evidence_ref")
        timestamp = _timestamp(now)
        order_hash = canonical_order_hash(fields)
        sid, ver = fields["service_order_id"], fields["version"]

        async def existing_outcome() -> dict[str, Any] | None:
            row = await self._first(
                "SELECT order_sha256 FROM abh_service_orders WHERE service_order_id = ? AND version = ?",
                sid, ver)
            if row is None:
                return None
            if _value(row, "order_sha256") != order_hash:
                raise ServiceOrderError("service_order_version_conflict")
            return {"service_order_id": sid, "version": ver, "order_sha256": order_hash, "duplicate": True}

        found = await existing_outcome()
        if found is not None:
            return found
        insert = self.database.prepare(
            """INSERT INTO abh_service_orders (
                service_order_id, version, offer_id, offer_version, payer_id, scope_sha256,
                acceptance_criteria_sha256, amount_minor, currency, order_sha256, created_by,
                source_evidence_ref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(
            sid, ver, fields["offer_id"], fields["offer_version"], fields["payer_id"],
            fields["scope_sha256"], fields["acceptance_criteria_sha256"], fields["amount_minor"],
            fields["currency"], order_hash, actor, evidence, timestamp,
        )
        # The database (triggers and CHECKs in SERVICE_ORDER_DDL) is the integrity boundary:
        # version chain, payer/offer identity, cancellation and formats are enforced there.
        # The code below only turns a rejection into a precise error.
        try:
            _changes(await insert.run())
        except Exception as exc:
            found = await existing_outcome()  # a concurrent writer may have won with same terms
            if found is not None:
                return found
            if await self._cancelled(sid):
                raise ServiceOrderError("service_order_cancelled") from exc
            if ver == 1:
                taken = await self._first(
                    "SELECT 1 AS x FROM abh_service_orders WHERE service_order_id = ?", sid)
                if taken is not None:
                    raise ServiceOrderError("service_order_already_exists") from exc
                raise  # rejected for another reason: do not mislabel it
            previous = await self._first(
                "SELECT payer_id, offer_id FROM abh_service_orders WHERE service_order_id = ? AND version = ?",
                sid, ver - 1)
            if previous is None:
                raise ServiceOrderError("service_order_version_gap") from exc
            if (_value(previous, "payer_id"), _value(previous, "offer_id")) != (
                    fields["payer_id"], fields["offer_id"]):
                raise ServiceOrderError("service_order_payer_or_offer_change_forbidden") from exc
            raise
        return {"service_order_id": sid, "version": ver, "order_sha256": order_hash, "duplicate": False}

    async def cancel_order(
        self, *, service_order_id: str, cancelled_by: str, reason_code: str,
        evidence_ref: str, now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append a cancellation event. A cancelled order cannot be accepted or amended."""
        sid = _ident(service_order_id, "service_order_id")
        actor = _ident(cancelled_by, "cancelled_by")
        reason = _ident(reason_code, "reason_code")
        evidence = _https_url(evidence_ref, "evidence_ref")
        timestamp = _timestamp(now)
        if await self._cancelled(sid):
            return {"service_order_id": sid, "status": "CANCELLED", "duplicate": True}
        statement = self.database.prepare(
            """INSERT INTO abh_service_order_events (
                event_id, service_order_id, version, event_type, actor, evidence_ref, reason_code, created_at
            )
            SELECT ?, ?, (SELECT MAX(version) FROM abh_service_orders WHERE service_order_id = ?),
                   'ORDER_CANCELLED', ?, ?, ?, ?
            WHERE EXISTS (SELECT 1 FROM abh_service_orders WHERE service_order_id = ?)"""
        ).bind(f"evt:{sid}:cancel", sid, sid, actor, evidence, reason, timestamp, sid)
        try:
            changed = _changes(await statement.run())
        except Exception:
            if await self._cancelled(sid):
                return {"service_order_id": sid, "status": "CANCELLED", "duplicate": True}
            raise
        if changed != 1:
            raise ServiceOrderError("service_order_not_found")
        return {"service_order_id": sid, "status": "CANCELLED", "duplicate": False}
