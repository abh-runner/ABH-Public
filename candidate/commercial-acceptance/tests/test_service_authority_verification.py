import unittest
from datetime import datetime, timezone

from commercial_acceptance_contract import CommercialAcceptanceError
from service_authority_verification import authority_facts, authorize_receivable, sign_authority
from test_service_acceptance_store import AcceptanceStoreTests as _Base
from test_service_delivery_contract import run

KEY = b"k" * 32
NOW = datetime(2026, 12, 21, 13, 0, tzinfo=timezone.utc)


class AuthorityTests(unittest.TestCase):
    setUp = _Base.setUp
    accept = _Base.accept
    verify = _Base.verify

    def signed(self, key=KEY, **over):
        _, facts = run(authority_facts(self.store, "so-1"))
        payload = dict(facts, key_id="owner-1", issued_at="2026-12-21T12:30:00Z",
                       expires_at="2026-12-21T14:00:00Z")
        payload.update(over)
        return dict(payload, signature=sign_authority(payload, key))

    def check(self, attestation, keys=None, now=NOW):
        return run(authorize_receivable(
            self.store, "so-1", attestation,
            trusted_keys={"owner-1": KEY} if keys is None else keys, now=now))

    def rejected(self, code, *args, **kwargs):
        with self.assertRaisesRegex(CommercialAcceptanceError, code):
            self.check(*args, **kwargs)

    def ready(self):
        self.verify(self.accept()["acceptance_sha256"])

    def test_owner_signature_is_verified_but_does_not_authorize_receivable_or_claim_payment(self):
        self.ready()
        result = self.check(self.signed())
        self.assertTrue(result["owner_authority_verified"])
        self.assertFalse(result["receivable_creation_authorized"])
        self.assertFalse(result["payer_identity_verified"])
        self.assertFalse(result["payment_settled"])

    def test_labels_alone_and_missing_keys_are_denied(self):
        self.ready()
        self.rejected("attestation_invalid", None)
        self.rejected("key_untrusted", self.signed(), keys={})
        self.rejected("signature_invalid", self.signed(key=b"x" * 32))
        self.rejected("key_invalid", self.signed(), keys={"owner-1": b"short"})

    def test_malformed_key_id_is_rejected_as_domain_error(self):
        self.ready()
        self.rejected("key_id_invalid", dict(self.signed(), key_id=["owner-1"]))

    def test_invalid_key_registry_identifier_and_payload_are_denied(self):
        self.ready()
        good = self.signed()
        self.rejected("keys_invalid", good, keys=[])
        self.rejected("key_id_invalid", dict(good, key_id=""))
        self.rejected("key_id_invalid", dict(good, key_id="owner key"))
        with self.assertRaisesRegex(CommercialAcceptanceError, "authority_payload_invalid"):
            sign_authority({}, KEY)

    def test_invalid_current_time_type_is_denied(self):
        self.ready()
        self.rejected("time_invalid", self.signed(), now="not-a-datetime")

    def test_tampered_or_resigned_wrong_facts_are_denied(self):
        self.ready()
        good = self.signed()
        self.rejected("signature_invalid", dict(good, amount_minor=1))
        self.rejected("signature_invalid", dict(good, signature="0" * 64))
        for over in ({"amount_minor": 1}, {"amount_minor": 15000.0}, {"payer_id": "payer-2"},
                     {"acceptance_sha256": "0" * 64}, {"service_order_id": "so-2"}):
            with self.subTest(over=over):
                self.rejected("facts_mismatch", self.signed(**over))
        self.rejected("attestation_invalid", dict(good, extra="x"))

    def test_expiry_lifetime_and_future_issue_are_enforced(self):
        self.ready()
        self.rejected("not_current", self.signed(), now=datetime(2026, 12, 21, 14, 0, tzinfo=timezone.utc))
        self.rejected("not_current", self.signed(), now=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc))
        self.rejected("lifetime_invalid", self.signed(expires_at="2027-12-21T14:00:00Z"))
        self.rejected("time_invalid", self.signed(issued_at="today"))

    def test_unverified_acceptance_is_denied_even_before_signing(self):
        self.accept()
        self.rejected("acceptance_not_verified", None)


if __name__ == "__main__":
    unittest.main()
