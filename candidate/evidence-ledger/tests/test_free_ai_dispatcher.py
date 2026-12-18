import unittest

from autonomous_bounty_hunter.free_ai_dispatcher import (
    FreeAIRotationDispatchError, make_free_ai_dispatcher as _make_free_ai_dispatcher,
)


def make_free_ai_dispatcher(**kwargs):
    kwargs.setdefault("prompt_data_class", lambda role, task_id: "public")
    return _make_free_ai_dispatcher(**kwargs)


def status(name, usage=0, quota=3):
    return {
        "provider_id": name, "enabled": True, "provider_allowlisted": True,
        "free_tier_verified": True, "terms_authorized": True, "session_ready": True,
        "task_role_supported": True, "data_policy_accepted": True,
        "estimated_cost_usd": 0, "quota_remaining": quota, "quota_unit": "requests",
        "usage_count": usage, "priority": 1,
    }


class FreeAIDispatcherTests(unittest.TestCase):
    def test_dispatch_calls_least_used_adapter_only(self):
        calls = []
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("a", usage=3), status("b", usage=1)],
            adapters={"a": lambda tid, prompt: calls.append("a") or {"text": "A"},
                      "b": lambda tid, prompt: calls.append("b") or {"text": "B"}},
            owner_approved=lambda: True,
        )
        result = dispatcher("planner", "task-1", "public prompt")
        self.assertEqual(result["provider"], "b")
        self.assertEqual(result["text"], "B")
        self.assertEqual(calls, ["b"])
        self.assertFalse(result["automatic_retry_enabled"])

    def test_no_eligible_free_provider_stops(self):
        calls = []
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("empty", quota=0)],
            adapters={"empty": lambda tid, prompt: calls.append(1) or {"text": "x"}},
            owner_approved=lambda: True,
        )
        with self.assertRaises(FreeAIRotationDispatchError):
            dispatcher("qa", "task-2", "prompt")
        self.assertEqual(calls, [])

    def test_owner_approval_required(self):
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("p")],
            adapters={"p": lambda tid, prompt: {"text": "ok"}},
            owner_approved=lambda: False,
        )
        with self.assertRaises(FreeAIRotationDispatchError):
            dispatcher("builder", "task-3", "prompt")

    def test_adapter_error_does_not_switch_or_retry(self):
        calls = []
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("p"), status("q", usage=1)],
            adapters={"p": lambda tid, prompt: calls.append("p") or (_ for _ in ()).throw(RuntimeError()),
                      "q": lambda tid, prompt: calls.append("q") or {"text": "q"}},
            owner_approved=lambda: True,
        )
        with self.assertRaisesRegex(FreeAIRotationDispatchError, "no_retry"):
            dispatcher("reviewer", "task-4", "prompt")
        self.assertEqual(calls, ["p"])


    def test_missing_prompt_classification_fails_closed(self):
        calls = []
        dispatcher = _make_free_ai_dispatcher(
            providers=lambda: [status("p")],
            adapters={"p": lambda tid, prompt: calls.append(1) or {"text": "ok"}},
            owner_approved=lambda: True,
        )
        with self.assertRaisesRegex(FreeAIRotationDispatchError, "prompt_data_classification_required"):
            dispatcher("builder", "task-8", "prompt")
        self.assertEqual(calls, [])

    def test_classification_failure_fails_closed(self):
        calls = []
        def unavailable(role, task_id):
            raise RuntimeError("classification backend unavailable")
        dispatcher = _make_free_ai_dispatcher(
            providers=lambda: [status("p")],
            adapters={"p": lambda tid, prompt: calls.append(1) or {"text": "ok"}},
            owner_approved=lambda: True,
            prompt_data_class=unavailable,
        )
        with self.assertRaisesRegex(FreeAIRotationDispatchError, "data_classification_unavailable"):
            dispatcher("builder", "task-9", "prompt")
        self.assertEqual(calls, [])

    def test_private_data_blocked_before_provider(self):
        calls = []
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("p")],
            adapters={"p": lambda tid, prompt: calls.append(1) or {"text": "ok"}},
            owner_approved=lambda: True,
            prompt_data_class=lambda role, task_id: "private",
        )
        with self.assertRaises(FreeAIRotationDispatchError):
            dispatcher("builder", "task-5", "prompt")
        self.assertEqual(calls, [])

    def test_missing_adapter_blocks(self):
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("p")], adapters={}, owner_approved=lambda: True,
        )
        with self.assertRaisesRegex(FreeAIRotationDispatchError, "adapter_missing"):
            dispatcher("planner", "task-6", "prompt")

    def test_invalid_output_blocks(self):
        dispatcher = make_free_ai_dispatcher(
            providers=lambda: [status("p")],
            adapters={"p": lambda tid, prompt: {"text": ""}},
            owner_approved=lambda: True,
        )
        with self.assertRaises(FreeAIRotationDispatchError):
            dispatcher("planner", "task-7", "prompt")


if __name__ == "__main__":
    unittest.main()
