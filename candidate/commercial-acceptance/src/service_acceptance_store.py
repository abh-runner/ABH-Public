"""Persisted customer acceptance bound to one exact order version and delivery (data contract).

Slice 3 of the commercial lifecycle. ``record_acceptance`` reloads the order and the delivery
from the database, validates the record with ``commercial_acceptance_contract`` and stores it
with ``order_version``, ``delivery_id`` and ``delivery_sha256``. A separate verification row is
required before ``receivable_basis`` returns anything.

This is NOT authentication. ``recorded_by`` and ``verified_by`` are labels: this module cannot
prove who is behind them. Nothing here creates a receivable, records a payment or contacts
anyone, and it must not be wired to money until an authenticated path writes verifications.

``SERVICE_ACCEPTANCE_DDL`` is a PROPOSED schema (not a migration). It depends on
``SERVICE_ORDER_DDL`` and ``SERVICE_DELIVERY_DDL``.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from commercial_acceptance_contract import (
    CommercialAcceptanceError, _public_evidence_url, validate_commercial_acceptance,
)
from service_delivery_contract import ServiceDeliveryStore, acceptance_expectation_for_delivery
from service_order_contract import ServiceOrderStore, _changes, _ident, _timestamp, _value

VERIFICATION_METHODS = ("OWNER_ATTESTED", "PLATFORM_RECORD")

SERVICE_ACCEPTANCE_DDL = """
CREATE TABLE IF NOT EXISTS abh_service_acceptances (
    acceptance_id TEXT NOT NULL PRIMARY KEY,
    service_order_id TEXT NOT NULL UNIQUE,
    order_version INTEGER NOT NULL,
    delivery_id TEXT NOT NULL,
    delivery_sha256 TEXT NOT NULL,
    payer_id TEXT NOT NULL,
    offer_id TEXT NOT NULL,
    offer_version TEXT NOT NULL,
    scope_sha256 TEXT NOT NULL,
    delivered_artifact_sha256 TEXT NOT NULL,
    acceptance_criteria_sha256 TEXT NOT NULL,
    amount_minor INTEGER NOT NULL CHECK (typeof(amount_minor) = 'integer' AND amount_minor > 0),
    currency TEXT NOT NULL,
    accepted_by TEXT NOT NULL CHECK (length(accepted_by) BETWEEN 1 AND 200),
    accepted_at TEXT NOT NULL,
    acceptance_evidence_ref TEXT NOT NULL CHECK (substr(acceptance_evidence_ref, 1, 8) = 'https://'),
    recorded_by TEXT NOT NULL CHECK (length(recorded_by) BETWEEN 1 AND 128),
    acceptance_sha256 TEXT NOT NULL CHECK (length(acceptance_sha256) = 64),
    created_at TEXT NOT NULL,
    FOREIGN KEY (service_order_id, order_version)
        REFERENCES abh_service_orders(service_order_id, version) ON DELETE RESTRICT,
    FOREIGN KEY (delivery_id) REFERENCES abh_service_deliveries(delivery_id) ON DELETE RESTRICT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abh_service_acceptance_verifications (
    acceptance_id TEXT NOT NULL PRIMARY KEY
        REFERENCES abh_service_acceptances(acceptance_id) ON DELETE RESTRICT,
    acceptance_sha256 TEXT NOT NULL,
    verification_method TEXT NOT NULL CHECK (verification_method IN ('OWNER_ATTESTED', 'PLATFORM_RECORD')),
    verified_by TEXT NOT NULL CHECK (length(verified_by) BETWEEN 1 AND 128),
    verification_evidence_ref TEXT NOT NULL CHECK (substr(verification_evidence_ref, 1, 8) = 'https://'),
    created_at TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS abh_service_acceptances_guard BEFORE INSERT ON abh_service_acceptances
BEGIN
    SELECT RAISE(ABORT, 'service acceptances are immutable')
    WHERE EXISTS (SELECT 1 FROM abh_service_acceptances
                  WHERE acceptance_id = NEW.acceptance_id OR service_order_id = NEW.service_order_id);
    SELECT RAISE(ABORT, 'service order is cancelled')
    WHERE EXISTS (SELECT 1 FROM abh_service_order_events
                  WHERE service_order_id = NEW.service_order_id AND event_type = 'ORDER_CANCELLED');
    SELECT RAISE(ABORT, 'acceptance does not match the latest order and its QA-approved delivery')
    WHERE NOT EXISTS (
        SELECT 1 FROM abh_service_orders o JOIN abh_service_deliveries d
          ON d.service_order_id = o.service_order_id AND d.order_version = o.version
        WHERE o.service_order_id = NEW.service_order_id AND o.version = NEW.order_version
          AND o.version = (SELECT MAX(version) FROM abh_service_orders
                           WHERE service_order_id = NEW.service_order_id)
          AND o.payer_id = NEW.payer_id AND o.offer_id = NEW.offer_id
          AND o.offer_version = NEW.offer_version AND o.scope_sha256 = NEW.scope_sha256
          AND o.acceptance_criteria_sha256 = NEW.acceptance_criteria_sha256
          AND o.amount_minor = NEW.amount_minor AND o.currency = NEW.currency
          AND d.delivery_id = NEW.delivery_id AND d.delivery_sha256 = NEW.delivery_sha256
          AND d.delivered_artifact_sha256 = NEW.delivered_artifact_sha256
          AND d.qa_result = 'QA_OK');
END;
CREATE TRIGGER IF NOT EXISTS abh_service_verifications_guard BEFORE INSERT ON abh_service_acceptance_verifications
BEGIN
    SELECT RAISE(ABORT, 'acceptance verifications are immutable')
    WHERE EXISTS (SELECT 1 FROM abh_service_acceptance_verifications WHERE acceptance_id = NEW.acceptance_id);
    SELECT RAISE(ABORT, 'verification must match the acceptance and be independent')
    WHERE NOT EXISTS (SELECT 1 FROM abh_service_acceptances a
                      WHERE a.acceptance_id = NEW.acceptance_id
                        AND a.acceptance_sha256 = NEW.acceptance_sha256
                        AND a.recorded_by <> NEW.verified_by AND a.accepted_by <> NEW.verified_by);
END;
CREATE TRIGGER IF NOT EXISTS abh_service_acceptances_no_update BEFORE UPDATE ON abh_service_acceptances
BEGIN SELECT RAISE(ABORT, 'service acceptances are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_acceptances_no_delete BEFORE DELETE ON abh_service_acceptances
BEGIN SELECT RAISE(ABORT, 'service acceptances are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_verifications_no_update BEFORE UPDATE ON abh_service_acceptance_verifications
BEGIN SELECT RAISE(ABORT, 'acceptance verifications are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_verifications_no_delete BEFORE DELETE ON abh_service_acceptance_verifications
BEGIN SELECT RAISE(ABORT, 'acceptance verifications are immutable'); END;
-- An accepted order is frozen: no amendment and no cancellation.
CREATE TRIGGER IF NOT EXISTS abh_service_orders_frozen_after_acceptance BEFORE INSERT ON abh_service_orders
WHEN EXISTS (SELECT 1 FROM abh_service_acceptances WHERE service_order_id = NEW.service_order_id)
BEGIN SELECT RAISE(ABORT, 'service order is already accepted'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_cancel_blocked_after_acceptance BEFORE INSERT ON abh_service_order_events
WHEN NEW.event_type = 'ORDER_CANCELLED'
     AND EXISTS (SELECT 1 FROM abh_service_acceptances WHERE service_order_id = NEW.service_order_id)
BEGIN SELECT RAISE(ABORT, 'service order is already accepted'); END;
"""

# Commercial facts covered by acceptance_sha256. recorded_by and created_at are provenance.
_HASHED = (
    "acceptance_id", "service_order_id", "order_version", "delivery_id", "delivery_sha256",
    "payer_id", "offer_id", "offer_version", "scope_sha256", "delivered_artifact_sha256",
    "acceptance_criteria_sha256", "amount_minor", "currency", "accepted_by", "accepted_at",
    "acceptance_evidence_ref",
)


def _hash(fields: Any) -> str:
    payload = json.dumps({k: _value(fields, k) for k in _HASHED}, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


class ServiceAcceptanceStore:
    """Async Cloudflare D1 adapter. No receivable, payment or contact capability."""

    def __init__(self, database: Any) -> None:
        self.database = database
        self.orders = ServiceOrderStore(database)
        self.deliveries = ServiceDeliveryStore(database)

    async def _first(self, sql: str, *params: Any) -> Any:
        return await self.database.prepare(sql).bind(*params).first()

    async def _stored(self, acceptance_id: str) -> Any:
        return await self._first(
            "SELECT * FROM abh_service_acceptances WHERE acceptance_id = ?", acceptance_id)

    async def record_acceptance(
        self, record: dict[str, Any], *, delivery_id: str, recorded_by: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Validate ``record`` against the stored order and delivery, then append it.

        Replaying identical facts is idempotent, also after time has passed. Anything else for
        an existing acceptance id or an already accepted order is rejected.
        """
        delivery_id = _ident(delivery_id, "delivery_id")
        actor = _ident(recorded_by, "recorded_by")
        timestamp = _timestamp(now)
        if not isinstance(record, dict):
            raise CommercialAcceptanceError("record_or_expected_invalid")
        delivery = await self.deliveries.get_delivery(delivery_id)
        if delivery is None:
            raise CommercialAcceptanceError("delivery_not_found")
        order = await self.orders.get_order(delivery["service_order_id"])
        expected = acceptance_expectation_for_delivery(order, delivery)
        valid = validate_commercial_acceptance(record, expected=expected, now=now)
        fields = {k: valid[k] for k in _HASHED if k in valid}
        fields.update(order_version=order["version"], delivery_id=delivery_id,
                      delivery_sha256=delivery["delivery_sha256"])
        digest = _hash(fields)
        acceptance_id = fields["acceptance_id"]

        async def existing() -> dict[str, Any] | None:
            row = await self._stored(acceptance_id)
            if row is None:
                return None
            if _value(row, "acceptance_sha256") != digest:
                raise CommercialAcceptanceError("acceptance_conflict")
            return {"acceptance_id": acceptance_id, "acceptance_sha256": digest, "duplicate": True}

        found = await existing()
        if found is not None:
            return found
        columns = _HASHED + ("recorded_by", "acceptance_sha256", "created_at")
        values = [fields[k] for k in _HASHED] + [actor, digest, timestamp]
        insert = self.database.prepare(
            f"INSERT INTO abh_service_acceptances ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' * len(columns))})").bind(*values)
        try:
            _changes(await insert.run())
        except Exception as exc:
            found = await existing()
            if found is not None:
                return found
            if await self._first("SELECT 1 AS x FROM abh_service_acceptances WHERE service_order_id = ?",
                                 fields["service_order_id"]) is not None:
                raise CommercialAcceptanceError("service_order_already_accepted") from exc
            raise
        return {"acceptance_id": acceptance_id, "acceptance_sha256": digest, "duplicate": False}

    async def record_verification(
        self, *, acceptance_id: str, acceptance_sha256: str, verification_method: str,
        verified_by: str, verification_evidence_ref: str, now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append the one verification of an acceptance. The caller must name the exact hash seen."""
        acceptance_id = _ident(acceptance_id, "acceptance_id")
        verifier = _ident(verified_by, "verified_by")
        if verification_method not in VERIFICATION_METHODS:
            raise CommercialAcceptanceError("verification_method_invalid")
        evidence = _public_evidence_url(verification_evidence_ref)
        timestamp = _timestamp(now)
        row = await self._stored(acceptance_id)
        if row is None:
            raise CommercialAcceptanceError("acceptance_not_found")
        if _value(row, "acceptance_sha256") != acceptance_sha256:
            raise CommercialAcceptanceError("acceptance_hash_mismatch")
        if verifier in (_value(row, "recorded_by"), _value(row, "accepted_by")):
            raise CommercialAcceptanceError("verifier_must_be_independent")
        wanted = (acceptance_sha256, verification_method, verifier, evidence)

        async def existing() -> dict[str, Any] | None:
            found = await self._first(
                "SELECT * FROM abh_service_acceptance_verifications WHERE acceptance_id = ?", acceptance_id)
            if found is None:
                return None
            stored = tuple(_value(found, k) for k in (
                "acceptance_sha256", "verification_method", "verified_by", "verification_evidence_ref"))
            if stored != wanted:
                raise CommercialAcceptanceError("verification_conflict")
            return {"acceptance_id": acceptance_id, "duplicate": True}

        replay = await existing()
        if replay is not None:
            return replay
        insert = self.database.prepare(
            """INSERT INTO abh_service_acceptance_verifications (
                acceptance_id, acceptance_sha256, verification_method, verified_by,
                verification_evidence_ref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)""").bind(acceptance_id, *wanted, timestamp)
        try:
            _changes(await insert.run())
        except Exception:
            replay = await existing()
            if replay is not None:
                return replay
            raise
        return {"acceptance_id": acceptance_id, "duplicate": False}

    async def receivable_basis(self, service_order_id: str) -> dict[str, Any]:
        """Facts a future receivable layer may use. It does not authorize or create anything."""
        sid = _ident(service_order_id, "service_order_id")
        row = await self._first(
            "SELECT * FROM abh_service_acceptances WHERE service_order_id = ?", sid)
        if row is None:
            raise CommercialAcceptanceError("acceptance_not_found")
        if _hash(row) != _value(row, "acceptance_sha256"):
            raise CommercialAcceptanceError("acceptance_hash_mismatch")
        verification = await self._first(
            "SELECT * FROM abh_service_acceptance_verifications WHERE acceptance_id = ? "
            "AND acceptance_sha256 = ?", _value(row, "acceptance_id"), _value(row, "acceptance_sha256"))
        if verification is None:
            raise CommercialAcceptanceError("acceptance_not_verified")
        basis = {k: _value(row, k) for k in (
            "acceptance_id", "acceptance_sha256", "service_order_id", "order_version",
            "delivery_id", "delivery_sha256", "payer_id", "amount_minor", "currency")}
        basis.update({
            "idempotency_key": "receivable:" + basis["acceptance_id"],
            "verification_method": _value(verification, "verification_method"),
            "payer_identity_verified": False,
            "payment_settled": False,
            "receivable_creation_authorized": False,
        })
        return basis
