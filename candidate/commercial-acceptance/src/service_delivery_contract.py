"""Immutable service-delivery record bound to one exact service-order version (data contract).

Slice 2 of the commercial lifecycle: after an order exists (service_order_contract), the work
is delivered and independently QA-checked, and the handoff to the customer is referenced.
Nothing here records customer acceptance, verifies who the customer is, creates receivables
or moves money. QA and delivery actors are labels; this module cannot prove they are
different real parties, it only requires the two labels to differ.

``SERVICE_DELIVERY_DDL`` is a PROPOSED schema used by the fixture tests. It is not a
migration and is not applied anywhere; it depends on ``SERVICE_ORDER_DDL``.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from service_order_contract import (
    ServiceOrderError, _changes, _digest, _https_url, _ident, _timestamp, _value, acceptance_expectation,
)

DELIVERY_VIEW_CONTRACT = "abh.service_delivery_view.v1"
_MAX_INT64 = 9_223_372_036_854_775_807
QA_RESULTS = ("QA_OK", "QA_FAILED")


def _idck(col: str) -> str:
    return (f"length({col}) BETWEEN 1 AND 128 AND {col} NOT GLOB '*[^A-Za-z0-9._:-]*' "
            f"AND substr({col}, 1, 1) GLOB '[A-Za-z0-9]'")


def _hexck(col: str) -> str:
    return f"length({col}) = 64 AND {col} NOT GLOB '*[^0-9a-f]*'"


def _urlck(col: str) -> str:
    return (f"substr({col}, 1, 8) = 'https://' AND length({col}) > 8 AND length({col}) <= 2048 "
            f"AND substr({col}, 9, 1) NOT IN ('/', '?', '#', ':', '@') AND {col} NOT GLOB '*[^!-~]*'")


SERVICE_DELIVERY_DDL = f"""
CREATE TABLE IF NOT EXISTS abh_service_deliveries (
    delivery_id TEXT PRIMARY KEY CHECK ({_idck('delivery_id')}),
    service_order_id TEXT NOT NULL CHECK ({_idck('service_order_id')}),
    order_version INTEGER NOT NULL CHECK (typeof(order_version) = 'integer' AND order_version >= 1),
    delivery_seq INTEGER NOT NULL CHECK (typeof(delivery_seq) = 'integer' AND delivery_seq >= 1),
    delivered_artifact_sha256 TEXT NOT NULL CHECK ({_hexck('delivered_artifact_sha256')}),
    artifact_ref TEXT NOT NULL CHECK ({_urlck('artifact_ref')}),
    qa_result TEXT NOT NULL CHECK (qa_result IN ('QA_OK', 'QA_FAILED')),
    qa_report_sha256 TEXT NOT NULL CHECK ({_hexck('qa_report_sha256')}),
    qa_evidence_ref TEXT NOT NULL CHECK ({_urlck('qa_evidence_ref')}),
    qa_by TEXT NOT NULL CHECK ({_idck('qa_by')}),
    delivered_by TEXT NOT NULL CHECK ({_idck('delivered_by')}),
    handoff_evidence_ref TEXT CHECK (handoff_evidence_ref IS NULL OR ({_urlck('handoff_evidence_ref')})),
    delivery_sha256 TEXT NOT NULL CHECK ({_hexck('delivery_sha256')}),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*'),
    UNIQUE (service_order_id, order_version, delivery_seq),
    CHECK (qa_by <> delivered_by),
    CHECK ((qa_result = 'QA_OK' AND handoff_evidence_ref IS NOT NULL)
        OR (qa_result = 'QA_FAILED' AND handoff_evidence_ref IS NULL)),
    FOREIGN KEY (service_order_id, order_version)
        REFERENCES abh_service_orders(service_order_id, version) ON DELETE RESTRICT
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS abh_service_deliveries_no_update BEFORE UPDATE ON abh_service_deliveries
BEGIN SELECT RAISE(ABORT, 'service deliveries are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_deliveries_no_delete BEFORE DELETE ON abh_service_deliveries
BEGIN SELECT RAISE(ABORT, 'service deliveries are immutable'); END;
-- See service_order_contract: REPLACE would bypass the DELETE trigger.
CREATE TRIGGER IF NOT EXISTS abh_service_deliveries_no_replace BEFORE INSERT ON abh_service_deliveries
WHEN EXISTS (SELECT 1 FROM abh_service_deliveries
             WHERE delivery_id = NEW.delivery_id
                OR (service_order_id = NEW.service_order_id AND order_version = NEW.order_version
                    AND delivery_seq = NEW.delivery_seq))
BEGIN SELECT RAISE(ABORT, 'service deliveries are immutable'); END;
CREATE TRIGGER IF NOT EXISTS abh_service_deliveries_chain BEFORE INSERT ON abh_service_deliveries
BEGIN
    SELECT RAISE(ABORT, 'service order is cancelled')
    WHERE EXISTS (SELECT 1 FROM abh_service_order_events
                  WHERE service_order_id = NEW.service_order_id AND event_type = 'ORDER_CANCELLED');
    SELECT RAISE(ABORT, 'delivery must target the latest order version')
    WHERE NEW.order_version IS NOT (SELECT MAX(version) FROM abh_service_orders
                                    WHERE service_order_id = NEW.service_order_id);
    -- seq 1 twice is rejected by UNIQUE (service_order_id, order_version, delivery_seq)
    SELECT RAISE(ABORT, 'delivery sequence gap or previous delivery was not a failed QA')
    WHERE NEW.delivery_seq > 1
      AND NOT EXISTS (SELECT 1 FROM abh_service_deliveries
                      WHERE service_order_id = NEW.service_order_id AND order_version = NEW.order_version
                        AND delivery_seq = NEW.delivery_seq - 1 AND qa_result = 'QA_FAILED');
END;
"""


def validate_delivery_fields(
    *, delivery_id: Any, service_order_id: Any, order_version: Any, delivery_seq: Any,
    delivered_artifact_sha256: Any, artifact_ref: Any, qa_result: Any, qa_report_sha256: Any,
    qa_evidence_ref: Any, qa_by: Any, delivered_by: Any, handoff_evidence_ref: Any = None,
) -> dict[str, Any]:
    """Validate everything that identifies a delivery, evidence references included.

    All of it is covered by ``delivery_sha256``, so a changed artifact, QA or handoff reference
    can neither pass as the same delivery nor slip through a view check.
    """
    for name, value in (("order_version", order_version), ("delivery_seq", delivery_seq)):
        if (isinstance(value, bool) or not isinstance(value, int)
                or value < 1 or value > _MAX_INT64):
            raise ServiceOrderError(f"{name}_invalid")
    if qa_result not in QA_RESULTS:
        raise ServiceOrderError("qa_result_invalid")
    qa, delivered = _ident(qa_by, "qa_by"), _ident(delivered_by, "delivered_by")
    if qa == delivered:
        raise ServiceOrderError("qa_must_be_independent_of_delivery")
    if qa_result == "QA_OK":
        handoff = _https_url(handoff_evidence_ref, "handoff_evidence_ref")
    elif handoff_evidence_ref is not None:
        raise ServiceOrderError("failed_qa_delivery_cannot_have_handoff")
    else:
        handoff = None
    return {
        "delivery_id": _ident(delivery_id, "delivery_id"),
        "service_order_id": _ident(service_order_id, "service_order_id"),
        "order_version": order_version, "delivery_seq": delivery_seq,
        "delivered_artifact_sha256": _digest(delivered_artifact_sha256, "delivered_artifact_sha256"),
        "artifact_ref": _https_url(artifact_ref, "artifact_ref"),
        "qa_result": qa_result, "qa_report_sha256": _digest(qa_report_sha256, "qa_report_sha256"),
        "qa_evidence_ref": _https_url(qa_evidence_ref, "qa_evidence_ref"),
        "qa_by": qa, "delivered_by": delivered, "handoff_evidence_ref": handoff,
    }


def canonical_delivery_hash(fields: dict[str, Any]) -> str:
    payload = json.dumps({k: fields[k] for k in sorted(fields)}, sort_keys=True,
                         separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


_HASHED = ("delivery_id", "service_order_id", "order_version", "delivery_seq", "delivered_artifact_sha256",
           "artifact_ref", "qa_result", "qa_report_sha256", "qa_evidence_ref", "qa_by", "delivered_by",
           "handoff_evidence_ref")


def delivery_view(row: Any, *, is_final: bool) -> dict[str, Any]:
    keys = _HASHED + ("delivery_sha256", "created_at")
    view = {k: _value(row, k) for k in keys}
    view.update({
        "contract": DELIVERY_VIEW_CONTRACT,
        "is_final_for_order_version": is_final,
        "customer_acceptance_recorded": False,
        "payer_identity_verified": False,
        "receivable_creation_authorized": False,
    })
    return view


def acceptance_expectation_for_delivery(order: dict[str, Any], delivery: dict[str, Any]) -> dict[str, Any]:
    """Exact ``expected`` mapping for a commercial-acceptance validator, from an order and a delivery.

    The order must be active and the latest version (see ``acceptance_expectation``). The delivery
    must carry this module's marker, hash to its ``delivery_sha256``, belong to exactly this order
    version, be the final delivery for it, and have QA_OK with a customer handoff reference.
    A self-consistent forged dict would still pass: a persisted-acceptance flow must reload both
    records from the database and compare their hashes.
    """
    if not isinstance(delivery, dict) or delivery.get("contract") != DELIVERY_VIEW_CONTRACT:
        raise ServiceOrderError("delivery_view_required")
    try:
        terms = validate_delivery_fields(**{k: delivery[k] for k in _HASHED})
    except KeyError:
        raise ServiceOrderError("delivery_view_required") from None
    if canonical_delivery_hash(terms) != delivery.get("delivery_sha256"):
        raise ServiceOrderError("delivery_view_hash_mismatch")
    expected = acceptance_expectation(order, terms["delivered_artifact_sha256"])
    if terms["service_order_id"] != order["service_order_id"] or terms["order_version"] != order["version"]:
        raise ServiceOrderError("delivery_does_not_match_order_version")
    if terms["qa_result"] != "QA_OK" or not delivery.get("handoff_evidence_ref"):
        raise ServiceOrderError("delivery_not_qa_ok_or_not_handed_off")
    if delivery.get("is_final_for_order_version") is not True:
        raise ServiceOrderError("delivery_superseded")
    return expected


class ServiceDeliveryStore:
    """Async Cloudflare D1 adapter for delivery records. No acceptance or payment capability."""

    def __init__(self, database: Any) -> None:
        self.database = database

    async def _first(self, sql: str, *params: Any) -> Any:
        return await self.database.prepare(sql).bind(*params).first()

    async def get_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        did = _ident(delivery_id, "delivery_id")
        row = await self._first("SELECT * FROM abh_service_deliveries WHERE delivery_id = ?", did)
        if row is None:
            return None
        top = await self._first(
            "SELECT MAX(delivery_seq) AS s FROM abh_service_deliveries "
            "WHERE service_order_id = ? AND order_version = ?",
            _value(row, "service_order_id"), _value(row, "order_version"))
        return delivery_view(row, is_final=_value(top, "s") == _value(row, "delivery_seq"))

    async def record_delivery(
        self, *, delivery_id: str, service_order_id: str, order_version: int, delivery_seq: int,
        delivered_artifact_sha256: str, artifact_ref: str, qa_result: str, qa_report_sha256: str,
        qa_evidence_ref: str, qa_by: str, delivered_by: str, handoff_evidence_ref: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append one immutable delivery. QA must be by a different actor label than the deliverer.

        QA_OK needs a customer-handoff reference; QA_FAILED must not carry one. A delivery must
        target the latest, non-cancelled order version; sequence numbers are contiguous per order
        version and a new delivery is only allowed after a QA_FAILED one.
        """
        fields = validate_delivery_fields(
            delivery_id=delivery_id, service_order_id=service_order_id, order_version=order_version,
            delivery_seq=delivery_seq, delivered_artifact_sha256=delivered_artifact_sha256,
            artifact_ref=artifact_ref, qa_result=qa_result, qa_report_sha256=qa_report_sha256,
            qa_evidence_ref=qa_evidence_ref, qa_by=qa_by, delivered_by=delivered_by,
            handoff_evidence_ref=handoff_evidence_ref)
        timestamp = _timestamp(now)
        delivery_hash = canonical_delivery_hash(fields)
        did, sid, ver, seq = (fields["delivery_id"], fields["service_order_id"],
                              fields["order_version"], fields["delivery_seq"])

        async def existing() -> dict[str, Any] | None:
            row = await self._first("SELECT delivery_sha256 FROM abh_service_deliveries WHERE delivery_id = ?", did)
            if row is None:
                return None
            if _value(row, "delivery_sha256") != delivery_hash:
                raise ServiceOrderError("delivery_conflict")
            return {"delivery_id": did, "delivery_sha256": delivery_hash, "duplicate": True}

        found = await existing()
        if found is not None:
            return found
        insert = self.database.prepare(
            """INSERT INTO abh_service_deliveries (
                delivery_id, service_order_id, order_version, delivery_seq, delivered_artifact_sha256,
                artifact_ref, qa_result, qa_report_sha256, qa_evidence_ref, qa_by, delivered_by,
                handoff_evidence_ref, delivery_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(did, sid, ver, seq, fields["delivered_artifact_sha256"], fields["artifact_ref"],
               qa_result, fields["qa_report_sha256"], fields["qa_evidence_ref"], fields["qa_by"],
               fields["delivered_by"], fields["handoff_evidence_ref"], delivery_hash, timestamp)
        try:
            _changes(await insert.run())
        except Exception as exc:
            found = await existing()
            if found is not None:
                return found
            latest = await self._first("SELECT MAX(version) AS v FROM abh_service_orders WHERE service_order_id = ?", sid)
            if latest is None or _value(latest, "v") is None:
                raise ServiceOrderError("service_order_not_found") from exc
            cancelled = await self._first(
                "SELECT 1 AS x FROM abh_service_order_events WHERE service_order_id = ? AND event_type = 'ORDER_CANCELLED'", sid)
            if cancelled is not None:
                raise ServiceOrderError("service_order_cancelled") from exc
            if _value(latest, "v") != ver:
                raise ServiceOrderError("service_order_version_superseded_or_missing") from exc
            prior = await self._first(
                "SELECT qa_result FROM abh_service_deliveries WHERE service_order_id = ? AND order_version = ? "
                "AND delivery_seq = ?", sid, ver, seq - 1) if seq > 1 else None
            taken = await self._first(
                "SELECT 1 AS x FROM abh_service_deliveries WHERE service_order_id = ? AND order_version = ?", sid, ver)
            if (seq == 1 and taken is not None) or (seq > 1 and (prior is None or _value(prior, "qa_result") != "QA_FAILED")):
                raise ServiceOrderError("delivery_sequence_invalid") from exc
            raise
        return {"delivery_id": did, "delivery_sha256": delivery_hash, "duplicate": False}
