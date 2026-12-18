"""Static safety checks for Cloudflare Worker deployment workflows."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ROOT / "fixtures/deploy-market-scheduler.yml",
    ROOT / "fixtures/deploy-python-scout-worker.yml",
)
CONFIRMATION = (
    "if: github.event_name == 'workflow_dispatch' "
    "&& github.ref == 'refs/heads/main' "
    "&& inputs.confirm_production_deploy == true"
)


class CloudflareDeployWorkflowSafetyTests(unittest.TestCase):
    def test_validation_jobs_never_receive_cloudflare_secrets(self):
        for path in WORKFLOWS:
            with self.subTest(path=path.name):
                content = path.read_text(encoding="utf-8")
                deploy_start = content.index("\n  deploy:\n")
                validation = content[:deploy_start]
                self.assertNotIn("secrets.CLOUDFLARE_ACCOUNT_ID", validation)
                self.assertNotIn("secrets.CLOUDFLARE_API_TOKEN", validation)
                self.assertNotRegex(validation, r"(?m)^\s+CLOUDFLARE_(?:ACCOUNT_ID|API_TOKEN):")

    def test_deploy_is_manual_confirmed_and_main_only(self):
        for path in WORKFLOWS:
            with self.subTest(path=path.name):
                content = path.read_text(encoding="utf-8")
                self.assertIn("confirm_production_deploy:", content)
                self.assertIn("default: false", content)
                self.assertIn(CONFIRMATION, content)
                self.assertIn("environment: production", content)
                self.assertNotIn("github.event_name != 'pull_request'", content)

    def test_cloudflare_secrets_are_scoped_to_the_deploy_step(self):
        for path in WORKFLOWS:
            with self.subTest(path=path.name):
                content = path.read_text(encoding="utf-8")
                self.assertEqual(content.count("secrets.CLOUDFLARE_ACCOUNT_ID"), 1)
                self.assertEqual(content.count("secrets.CLOUDFLARE_API_TOKEN"), 1)
                self.assertRegex(content, r"(?m)^        env:\n          CLOUDFLARE_ACCOUNT_ID:")
                self.assertRegex(content, r"(?m)^          CLOUDFLARE_API_TOKEN:")

    def test_validation_always_uses_dry_run_and_deploy_uses_real_command(self):
        market = WORKFLOWS[0].read_text(encoding="utf-8")
        scout = WORKFLOWS[1].read_text(encoding="utf-8")
        self.assertIn("npx --yes wrangler@4 deploy --dry-run", market)
        self.assertIn("npx --yes wrangler@4 deploy\n", market)
        self.assertIn("uv run pywrangler deploy --dry-run", scout)
        self.assertIn("uv run pywrangler deploy\n", scout)

    def test_actions_are_pinned_and_permissions_are_read_only(self):
        for path in WORKFLOWS:
            with self.subTest(path=path.name):
                content = path.read_text(encoding="utf-8")
                self.assertIn("permissions:\n  contents: read", content)
                refs = re.findall(r"(?m)^\s+uses:\s*([^\s]+)", content)
                self.assertTrue(refs)
                self.assertTrue(all(re.search(r"@[0-9a-f]{40}$", ref) for ref in refs))


if __name__ == "__main__":
    unittest.main()
