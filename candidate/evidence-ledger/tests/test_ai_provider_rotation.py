import unittest

from autonomous_bounty_hunter.ai_provider_rotation import choose_free_provider as _choose_free_provider


def choose_free_provider(providers, **kwargs):
    kwargs.setdefault("input_class", "public")
    return _choose_free_provider(providers, **kwargs)


def provider(name, **overrides):
    base = {
        "provider_id": name,
        "enabled": True,
        "free_tier_verified": True,
        "terms_authorized": True,
        "session_ready": True,
        "task_role_supported": True,
        "data_policy_accepted": True,
        "provider_allowlisted": True,
        "estimated_cost_usd": 0,
        "quota_remaining": 10,
        "quota_unit": "requests",
        "usage_count": 0,
        "priority": 100,
    }
    base.update(overrides)
    return base


class FreeProviderRotationTests(unittest.TestCase):
    def test_selects_eligible_provider(self):
        result = choose_free_provider([provider("local-model")], role="builder")
        self.assertEqual(result["decision"], "SELECT")
        self.assertEqual(result["provider"], "local-model")
        self.assertFalse(result["task_execution_enabled"])

    def test_rotation_prefers_least_used(self):
        result = choose_free_provider([
            provider("first", usage_count=5),
            provider("second", usage_count=1),
        ], role="reviewer")
        self.assertEqual(result["provider"], "second")

    def test_priority_breaks_usage_tie(self):
        result = choose_free_provider([
            provider("low", priority=20),
            provider("high", priority=1),
        ], role="planner")
        self.assertEqual(result["provider"], "high")

    def test_unknown_quota_is_not_assumed_free(self):
        result = choose_free_provider([provider("unknown", quota_remaining=None)], role="qa")
        self.assertEqual(result["decision"], "STOP")

    def test_zero_quota_skips_provider(self):
        result = choose_free_provider([provider("empty", quota_remaining=0)], role="qa")
        self.assertEqual(result["decision"], "STOP")

    def test_cost_must_be_exact_zero(self):
        for cost in (0.01, True, None, "0"):
            with self.subTest(cost=cost):
                result = choose_free_provider([provider("paid-risk", estimated_cost_usd=cost)], role="qa")
                self.assertEqual(result["decision"], "STOP")

    def test_provider_must_be_allowlisted(self):
        result = choose_free_provider([provider("unapproved", provider_allowlisted=False)], role="qa")
        self.assertEqual(result["decision"], "STOP")

    def test_terms_permission_required(self):
        result = choose_free_provider([provider("no-permission", terms_authorized=False)], role="builder")
        self.assertEqual(result["decision"], "STOP")

    def test_session_readiness_required(self):
        result = choose_free_provider([provider("signed-out", session_ready=False)], role="planner")
        self.assertEqual(result["decision"], "STOP")


    def test_missing_input_class_is_not_assumed_public(self):
        result = _choose_free_provider([provider("ready")], role="builder")
        self.assertEqual(result["decision"], "STOP")
        self.assertEqual(result["reason"], "only_public_data_allowed")

    def test_only_public_data(self):
        result = choose_free_provider([provider("ready")], role="builder", input_class="private")
        self.assertEqual(result["decision"], "STOP")

    def test_bad_role_rejected(self):
        result = choose_free_provider([provider("ready")], role="admin")
        self.assertEqual(result["decision"], "STOP")

    def test_invalid_registry_fails_closed(self):
        result = choose_free_provider("not-a-list", role="qa")
        self.assertEqual(result["decision"], "STOP")

    def test_does_not_enable_retry_or_paid_fallback(self):
        result = choose_free_provider([provider("ready")], role="qa")
        self.assertFalse(result["paid_fallback_enabled"])
        self.assertFalse(result["quota_bypass_enabled"])
        self.assertFalse(result["automatic_retry_enabled"])


if __name__ == "__main__":
    unittest.main()
