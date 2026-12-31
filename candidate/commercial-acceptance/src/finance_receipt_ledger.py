"""Receipt-only finance operations over ABH's existing D1 finance tables."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

_HASH = re.compile(r"^[0-9a-f]{64}$")
_PROVIDER = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{1,63}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_MAX_MINOR_UNITS = 9_223_372_036_854_775_807


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field}_required")
    return value.strip()


def _minor(value: Any, field: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field}_must_be_integer_minor_units")
    if value < (1 if positive else 0) or value > _MAX_MINOR_UNITS:
        raise ValueError(f"{field}_out_of_range")
    return value


def _timestamp(value: datetime | None) -> str:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp_must_be_timezone_aware")
    return value.astimezone(timezone.utc).isoformat()


def _evidence_url(value: Any) -> str:
    value = _text(value, "evidence_url")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("evidence_url_must_be_absolute_https_url")
    return value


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


@dataclass(frozen=True, slots=True)
class FinanceReceiptLedger:
    """Async Cloudflare D1 adapter. It has no outgoing-payment capability."""

    database: Any
    acceptance_authorizer: Any | None = None

    async def create_receivable(
        self, *, receivable_id: str, task_id: str, payer: str,
        gross_amount_minor: int, currency: str, fee_amount_minor: int,
        evidence_urls: tuple[str, ...] | list[str],
        due_at: str | None = None, receiving_account_alias: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record an approved amount owed, never an advertised/unverified reward."""
        receivable_id, task_id, payer = (
            _text(receivable_id, "receivable_id"),
            _text(task_id, "task_id"),
            _text(payer, "payer"),
        )
        gross = _minor(gross_amount_minor, "gross_amount_minor", positive=True)
        fee = _minor(fee_amount_minor, "fee_amount_minor")
        if fee >= gross:
            raise ValueError("fee_must_be_less_than_gross")
        currency = _text(currency, "currency").upper()
        if not _CURRENCY.fullmatch(currency):
            raise ValueError("currency_must_be_three_letter_code")
        if not isinstance(evidence_urls, (tuple, list)) or not evidence_urls:
            raise ValueError("receivable_requires_evidence_urls")
        evidence = [_evidence_url(url) for url in evidence_urls]
        timestamp = _timestamp(now)
        authorizer = self.acceptance_authorizer
        if authorizer is None or not callable(getattr(authorizer, "authorize_receivable", None)):
            raise ValueError("commercial_acceptance_authorizer_unavailable")
        authorized = await authorizer.authorize_receivable(
            task_id=task_id,
            payer=payer,
            gross_amount_minor=gross,
            currency=currency,
            evidence_urls=tuple(evidence),
        )
        if authorized is not True:
            raise ValueError("commercial_acceptance_not_authorized")
        inserted = await self.database.prepare(
            """INSERT INTO abh_receivables (
                receivable_id, task_id, payer, gross_amount_minor, currency,
                fee_amount_minor, net_expected_minor, status, due_at,
                receiving_account_alias, evidence_refs_json, created_at, updated_at
            )
            SELECT ?, ?, ?, ?, ?, ?, ?, 'RECEIVABLE', ?, ?, ?, ?, ?
            WHERE NOT EXISTS (SELECT 1 FROM abh_receivables WHERE task_id = ?)"""
        ).bind(
            receivable_id, task_id, payer, gross, currency, fee, gross - fee,
            _text(due_at, "due_at") if due_at is not None else None,
            _text(receiving_account_alias, "receiving_account_alias")
            if receiving_account_alias is not None else None,
            json.dumps(evidence, separators=(",", ":")), timestamp, timestamp, task_id,
        ).run()
        if _changes(inserted) != 1:
            raise ValueError("receivable_already_exists_for_task")
        return {
            "receivable_id": receivable_id, "gross_amount_minor": gross,
            "fee_amount_minor": fee, "net_expected_minor": gross - fee,
            "currency": currency, "status": "RECEIVABLE",
        }

    async def record_receipt(
        self, *, receipt_id: str, provider: str, transaction_reference_hash: str,
        amount_minor: int, currency: str, received_at: datetime,
        evidence_url: str, now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append verified inbound settlement evidence; raw transaction refs are forbidden."""
        receipt_id = _text(receipt_id, "receipt_id")
        provider = _text(provider, "provider").upper()
        if not _PROVIDER.fullmatch(provider):
            raise ValueError("provider_format_invalid")
        tx_hash = _text(transaction_reference_hash, "transaction_reference_hash").lower()
        if not _HASH.fullmatch(tx_hash):
            raise ValueError("transaction_reference_must_be_sha256_hash")
        amount = _minor(amount_minor, "amount_minor", positive=True)
        currency = _text(currency, "currency").upper()
        if not _CURRENCY.fullmatch(currency):
            raise ValueError("currency_must_be_three_letter_code")
        received, created = _timestamp(received_at), _timestamp(now)
        evidence = _evidence_url(evidence_url)
        existing = await self.database.prepare(
            """SELECT receipt_id, amount_minor, currency, received_at, evidence_ref
               FROM abh_receipts WHERE provider = ? AND transaction_reference_hash = ?"""
        ).bind(provider, tx_hash).first()
        if existing is not None:
            same = (
                _value(existing, "amount_minor"), _value(existing, "currency"),
                _value(existing, "received_at"), _value(existing, "evidence_ref"),
            ) == (amount, currency, received, evidence)
            if not same:
                raise ValueError("receipt_idempotency_conflict")
            return {"receipt_id": _value(existing, "receipt_id"), "duplicate": True}
        await self.database.prepare(
            """INSERT INTO abh_receipts (
                receipt_id, provider, transaction_reference_hash, amount_minor,
                currency, received_at, evidence_ref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"""
        ).bind(receipt_id, provider, tx_hash, amount, currency, received, evidence, created).run()
        return {"receipt_id": receipt_id, "duplicate": False}

    async def allocate_receipt(
        self, *, allocation_id: str, receipt_id: str, receivable_id: str,
        amount_minor: int, allocated_at: datetime, match_confidence: str = "HIGH",
    ) -> dict[str, Any]:
        """Atomically allocate a high-confidence receipt without over-allocation."""
        allocation_id, receipt_id, receivable_id = (
            _text(allocation_id, "allocation_id"), _text(receipt_id, "receipt_id"),
            _text(receivable_id, "receivable_id"),
        )
        amount = _minor(amount_minor, "amount_minor", positive=True)
        if _text(match_confidence, "match_confidence").upper() != "HIGH":
            raise ValueError("only_high_confidence_receipt_matches_may_be_allocated")
        timestamp = _timestamp(allocated_at)
        receipt = await self.database.prepare(
            "SELECT currency FROM abh_receipts WHERE receipt_id = ?"
        ).bind(receipt_id).first()
        receivable = await self.database.prepare(
            "SELECT currency FROM abh_receivables WHERE receivable_id = ?"
        ).bind(receivable_id).first()
        if receipt is None or receivable is None:
            raise ValueError("receipt_or_receivable_not_found")
        if _value(receipt, "currency") != _value(receivable, "currency"):
            raise ValueError("receipt_currency_mismatch")
        insert = self.database.prepare(
            """INSERT INTO abh_receipt_allocations (
                allocation_id, receipt_id, receivable_id, amount_minor,
                allocated_at, match_confidence
            )
            SELECT ?, ?, ?, ?, ?, 'HIGH'
            WHERE ? <= (
                (SELECT amount_minor FROM abh_receipts WHERE receipt_id = ?)
                - COALESCE((SELECT SUM(amount_minor) FROM abh_receipt_allocations
                            WHERE receipt_id = ?), 0)
            )
            AND ? <= (
                (SELECT net_expected_minor FROM abh_receivables WHERE receivable_id = ?)
                - COALESCE((SELECT SUM(amount_minor) FROM abh_receipt_allocations
                            WHERE receivable_id = ?), 0)
            )"""
        ).bind(
            allocation_id, receipt_id, receivable_id, amount, timestamp,
            amount, receipt_id, receipt_id, amount, receivable_id, receivable_id,
        )
        # Commit the guarded append first. Do not run the status update in the same
        # batch: D1 batches commit successful statements even when an INSERT ... SELECT
        # affects zero rows, which could otherwise mutate a stale receivable on failure.
        results = await self.database.batch([insert])
        if not isinstance(results, (list, tuple)) or not results or _changes(results[0]) != 1:
            raise ValueError("receipt_allocation_exceeds_unallocated_balance_or_duplicate")
        await self.database.prepare(
            """UPDATE abh_receivables SET status = 'RECEIVED', updated_at = ?
               WHERE receivable_id = ? AND status IN ('RECEIVABLE','PAYOUT_PENDING')
                 AND (SELECT COALESCE(SUM(amount_minor), 0)
                      FROM abh_receipt_allocations WHERE receivable_id = ?) >= net_expected_minor"""
        ).bind(timestamp, receivable_id, receivable_id).run()
        return {"allocation_id": allocation_id, "amount_minor": amount, "status": "ALLOCATED"}

    async def mark_reconciled(
        self, *, receivable_id: str, evidence_url: str, now: datetime | None = None,
    ) -> bool:
        """Reconcile only when allocated receipts exactly cover the expected net amount."""
        receivable_id = _text(receivable_id, "receivable_id")
        evidence, timestamp = _evidence_url(evidence_url), _timestamp(now)
        result = await self.database.prepare(
            """UPDATE abh_receivables
               SET status = 'RECONCILED', updated_at = ?,
                   evidence_refs_json = json_insert(evidence_refs_json, '$[#]', ?)
               WHERE receivable_id = ? AND status = 'RECEIVED'
                 AND (SELECT COALESCE(SUM(amount_minor), 0)
                      FROM abh_receipt_allocations WHERE receivable_id = ?) = net_expected_minor"""
        ).bind(timestamp, evidence, receivable_id, receivable_id).run()
        return _changes(result) == 1
