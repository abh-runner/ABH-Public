"""A missing data classification must fail closed; nothing may default to "public"."""
import re
import unittest
from pathlib import Path

from autonomous_bounty_hunter.web_session_provider import WebSessionProviderError, invoke_web_session_provider


class DataClassFailsClosed(unittest.TestCase):
    ARGS = dict(provider="claude_web", role="builder", prompt="Review this public test", task_id="task-1",
                session_ready=True, owner_approved=True, free_usage_confirmed=True, provider_terms_authorized=True)

    def test_missing_data_class_is_rejected_before_any_connector_call(self):
        calls = []
        def connector(role, prompt):
            calls.append(role)
            return {"completed": True, "text": "x"}
        with self.assertRaisesRegex(WebSessionProviderError, "data_class_not_allowlisted"):
            invoke_web_session_provider(**self.ARGS, invoke_session=connector)
        self.assertEqual(calls, [])

    def test_explicit_public_still_works(self):
        out = invoke_web_session_provider(**self.ARGS, data_class="public", invoke_session=lambda r, p: {"completed": True, "text": "ok"})
        self.assertEqual(out["text"], "ok")

    def test_no_implicit_public_default_remains_in_source(self):
        root = Path(__file__).resolve().parents[1]
        offenders = []
        for path in (root / "src").rglob("*.py"):
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"data_class\s*:\s*[\w\s|]+=\s*[\"']public[\"']", line) or re.search(r"\.get\(\s*[\"']data_class[\"']\s*,\s*[\"']public[\"']", line):
                    offenders.append(f"{path.relative_to(root)}:{n}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
