import unittest
from datetime import datetime, timezone

from commercial_acceptance_contract import (
    CommercialAcceptanceError,
    validate_commercial_acceptance,
)


NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
H = "a" * 64
EXPECTED = {
    "service_order_id": "order-17",
    "payer_id": "payer-3",
    "offer_id": "offer-9",
    "offer_version": "v2",
    "scope_sha256": H,
    "delivered_artifact_sha256": "b" * 64,
    "acceptance_criteria_sha256": "c" * 64,
    "amount_minor": 2500,
    "currency": "USD",
}


def record():
    return {
        "acceptance_id": "accept-17",
        "service_order_id": "order-17",
        "payer_id": "payer-3",
        "offer_id": "offer-9",
        "offer_version": "v2",
        "scope_sha256": H,
        "delivered_artifact_sha256": "b" * 64,
        "acceptance_criteria_sha256": "c" * 64,
        "accepted": True,
        "accepted_by": "payer-account-admin",
        "accepted_at": "2026-12-20T11:00:00Z",
        "acceptance_evidence_ref": "https://example.com/acceptance/17",
        "amount_minor": 2500,
        "currency": "USD",
    }


class CommercialAcceptanceContractTests(unittest.TestCase):
    def test_valid_record_is_bound_to_order_scope_delivery_and_price(self):
        result = validate_commercial_acceptance(record(), expected=EXPECTED, now=NOW)
        self.assertTrue(result["valid"])
        self.assertEqual(result["acceptance_id"], "accept-17")
        self.assertFalse(result["authority_verified"])
        self.assertFalse(result["payment_settled"])
        self.assertFalse(result["receivable_creation_authorized"])
        self.assertTrue(result["work_state_accepted_is_not_a_substitute"])

    def test_rejects_invalid_acceptance_id(self):
        item = record()
        item["acceptance_id"] = "bad id"
        with self.assertRaisesRegex(CommercialAcceptanceError, "acceptance_id_invalid"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_implicit_or_false_acceptance(self):
        item = record()
        item["accepted"] = False
        with self.assertRaisesRegex(CommercialAcceptanceError, "not_explicit"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_wrong_payer_and_wrong_service_order(self):
        for key, value in (("payer_id", "other"), ("service_order_id", "other")):
            item = record()
            item[key] = value
            with self.subTest(key=key), self.assertRaises(CommercialAcceptanceError):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_scope_delivery_or_criteria_hash_mismatch(self):
        for key in ("scope_sha256", "delivered_artifact_sha256", "acceptance_criteria_sha256"):
            item = record()
            item[key] = "d" * 64
            with self.subTest(key=key), self.assertRaises(CommercialAcceptanceError):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_amount_and_currency_mismatch(self):
        item = record()
        item["amount_minor"] = 2499
        with self.assertRaisesRegex(CommercialAcceptanceError, "amount_mismatch"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)
        item = record()
        item["currency"] = "EUR"
        with self.assertRaisesRegex(CommercialAcceptanceError, "currency_mismatch"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_amount_outside_signed_sqlite_integer_range(self):
        for amount in (-1, 2**63):
            item = record()
            item["amount_minor"] = amount
            with self.subTest(amount=amount), self.assertRaisesRegex(
                    CommercialAcceptanceError, "acceptance_amount_invalid"):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

        expected = dict(EXPECTED)
        expected["amount_minor"] = 2**63
        item = record()
        item["amount_minor"] = 2**63
        with self.assertRaisesRegex(CommercialAcceptanceError, "acceptance_amount_invalid"):
            validate_commercial_acceptance(item, expected=expected, now=NOW)

    def test_rejects_float_amount_and_boolean_amount(self):
        for amount in (25.0, True):
            item = record()
            item["amount_minor"] = amount
            with self.subTest(amount=amount), self.assertRaises(CommercialAcceptanceError):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_naive_or_future_acceptance_time(self):
        item = record()
        item["accepted_at"] = "2026-12-20T11:00:00"
        with self.assertRaisesRegex(CommercialAcceptanceError, "timezone_required"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)
        item = record()
        item["accepted_at"] = "2026-12-20T13:00:00Z"
        with self.assertRaisesRegex(CommercialAcceptanceError, "future"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_non_https_or_credential_bearing_evidence(self):
        for url in ("http://example.com/a", "https://user:pass@example.com/a"):
            item = record()
            item["acceptance_evidence_ref"] = url
            with self.subTest(url=url), self.assertRaises(CommercialAcceptanceError):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_unknown_or_missing_fields(self):
        item = record()
        item["surprise"] = "ignored?"
        with self.assertRaisesRegex(CommercialAcceptanceError, "schema"):
            validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_requires_exact_expected_contract(self):
        expected = dict(EXPECTED)
        expected["extra"] = "not-allowed"
        with self.assertRaisesRegex(CommercialAcceptanceError, "expected_schema"):
            validate_commercial_acceptance(record(), expected=expected, now=NOW)

    def test_rejects_non_canonical_whitespace(self):
        for key in ("acceptance_id", "service_order_id", "payer_id", "offer_id",
                    "offer_version", "accepted_by", "acceptance_evidence_ref"):
            item = record()
            item[key] = f" {item[key]} "
            with self.subTest(key=key), self.assertRaises(CommercialAcceptanceError):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)

    def test_rejects_non_public_evidence_hosts(self):
        hosts = ("localhost", "app.localhost", "intranet", "db.internal",
                 "printer.local", "localhost.", "acceptance.example", "[::1]",
                 ".".join(("127", "0", "0", "1")), ".".join(("10", "0", "0", "5")),
                 ".".join(("192", "168", "1", "1")), "127.1", "2130706433")
        for host in hosts:
            item = record()
            item["acceptance_evidence_ref"] = f"https://{host}/a"
            with self.subTest(host=host), self.assertRaisesRegex(
                    CommercialAcceptanceError, "acceptance_evidence_ref_invalid"):
                validate_commercial_acceptance(item, expected=EXPECTED, now=NOW)


if __name__ == "__main__":
    unittest.main()
