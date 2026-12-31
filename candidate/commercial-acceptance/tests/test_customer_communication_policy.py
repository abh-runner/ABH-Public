import unittest
from datetime import datetime, timezone

from customer_communication_policy import evaluate_outbound_message


class CustomerCommunicationPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "enabled": True,
            "unattended_send_enabled": True,
            "currency": "USD",
            "min_amount_minor": 1000,
            "max_amount_minor": 100000,
            "max_messages_per_recipient_per_day": 3,
            "max_messages_global_per_day": 50,
            "quiet_start_utc": 22,
            "quiet_end_utc": 7,
        }
        self.message = {
            "action": "reply_to_inbound",
            "recipient": "client@example.com",
            "recipient_approved": True,
            "contact_basis": "explicit_opt_in",
            "opt_out": False,
            "suppressed": False,
            "amount_minor": 25000,
            "currency": "USD",
            "inbound_message_id": "in-123",
            "body_text": "Thanks, I will investigate and reply shortly.",
            "flags": [],
        }
        self.counters = {"recipient_sent_today": 0, "global_sent_today": 0}
        self.now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)

    def decide(self, **message_changes):
        message = dict(self.message, **message_changes)
        return evaluate_outbound_message(self.policy, message, counters=self.counters, now=self.now)

    def test_default_disabled_policy_denies_sending(self):
        policy = dict(self.policy, enabled=False)
        result = evaluate_outbound_message(policy, self.message, counters=self.counters, now=self.now)
        self.assertEqual((result["status"], result["reason"]), ("DENY", "unattended_sending_disabled"))
        self.assertFalse(result["send_authorized"])

    def test_explicitly_enabled_inbound_reply_is_allowed(self):
        result = self.decide()
        self.assertEqual(result["status"], "ALLOW")
        self.assertFalse(result["send_authorized"])

    def test_allow_is_only_a_policy_decision_not_send_authority(self):
        result = self.decide()
        self.assertEqual(result["status"], "ALLOW")
        self.assertFalse(result["send_authorized"])

    def test_price_free_inbound_reply_is_allowed(self):
        result = self.decide(amount_minor=None, currency=None, body_text="Thanks for the update. I will check this.")
        self.assertEqual((result["status"], result["reason"]), ("ALLOW", "within_approved_policy"))

    def test_price_language_without_structured_amount_escalates(self):
        for body in ("The price is 50 USD.", "This will cost $50.", "Our fee is 20."):
            with self.subTest(body=body):
                result = self.decide(amount_minor=None, currency=None, body_text=body)
                self.assertEqual(result["reason"], "unstructured_price_requires_owner_review")

    def test_price_free_reply_requires_body_text(self):
        result = self.decide(amount_minor=None, currency=None, body_text=None)
        self.assertEqual(result["reason"], "price_free_reply_body_required")

    def test_currency_policy_requires_three_uppercase_ascii_letters(self):
        for currency in ("usd", "UŚD", "US1", "US"):
            with self.subTest(currency=currency):
                policy = dict(self.policy, currency=currency)
                result = evaluate_outbound_message(policy, self.message, counters=self.counters, now=self.now)
                self.assertEqual(result["reason"], "policy_configuration_invalid")

    def test_proposal_followup_requires_verified_contact_basis(self):
        result = self.decide(action="proposal_follow_up", contact_basis="unknown")
        self.assertEqual(result["reason"], "lawful_contact_basis_not_verified")
        self.assertEqual(self.decide(action="proposal_follow_up", contact_basis=[] )["status"], "DENY")

    def test_proposal_followup_allows_known_contact_basis(self):
        for basis in ("explicit_opt_in", "existing_customer_relationship"):
            with self.subTest(basis=basis):
                self.assertEqual(self.decide(action="proposal_follow_up", contact_basis=basis)["status"], "ALLOW")

    def test_opt_out_and_suppression_always_deny(self):
        self.assertEqual(self.decide(opt_out=True)["reason"], "recipient_suppressed")
        self.assertEqual(self.decide(suppressed=True)["reason"], "recipient_suppressed")

    def test_missing_suppression_state_fails_closed(self):
        self.assertEqual(self.decide(opt_out=None)["reason"], "suppression_state_invalid")
        self.assertEqual(self.decide(suppressed=None)["reason"], "suppression_state_invalid")

    def test_unknown_message_flag_fails_closed(self):
        self.assertEqual(self.decide(flags=["typo_or_unrecognized_flag"])["reason"], "message_flags_unrecognized")

    def test_unapproved_recipient_denied(self):
        self.assertEqual(self.decide(recipient_approved=False)["reason"], "recipient_not_approved")

    def test_non_allowlisted_action_escalates(self):
        self.assertEqual(self.decide(action="contract_signature")["status"], "ESCALATE")
        self.assertEqual(self.decide(action=[])["status"], "ESCALATE")

    def test_legal_scope_dispute_and_refund_escalate(self):
        for flag in ("changes_legal_terms", "changes_scope", "dispute_or_complaint", "refund_or_credit"):
            with self.subTest(flag=flag):
                self.assertEqual(self.decide(flags=[flag])["status"], "ESCALATE")

    def test_price_and_currency_outside_policy_escalate(self):
        self.assertEqual(self.decide(amount_minor=100001)["status"], "ESCALATE")
        self.assertEqual(self.decide(currency="EUR")["status"], "ESCALATE")

    def test_missing_inbound_reference_denied(self):
        self.assertEqual(self.decide(inbound_message_id=None)["reason"], "inbound_message_reference_required")
        self.assertEqual(self.decide(inbound_message_id="   ")["reason"], "inbound_message_reference_required")

    def test_recipient_and_global_daily_limits_denied(self):
        for counters, reason in (
            ({"recipient_sent_today": 3, "global_sent_today": 3}, "recipient_daily_limit_reached"),
            ({"recipient_sent_today": 0, "global_sent_today": 50}, "global_daily_limit_reached"),
        ):
            with self.subTest(reason=reason):
                result = evaluate_outbound_message(self.policy, self.message, counters=counters, now=self.now)
                self.assertEqual(result["reason"], reason)

    def test_quiet_hours_denied(self):
        now = datetime(2026, 12, 21, 23, 0, tzinfo=timezone.utc)
        result = evaluate_outbound_message(self.policy, self.message, counters=self.counters, now=now)
        self.assertEqual(result["reason"], "quiet_hours")

    def test_malformed_inputs_fail_closed(self):
        self.assertEqual(evaluate_outbound_message({}, self.message, counters=self.counters, now=self.now)["status"], "DENY")
        self.assertEqual(self.decide(recipient=" ")["status"], "DENY")
        self.assertEqual(self.decide(flags="not-a-list")["status"], "DENY")


if __name__ == "__main__":
    unittest.main()
