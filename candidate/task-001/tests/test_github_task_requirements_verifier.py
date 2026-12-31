import unittest
from datetime import datetime, timezone

from evidence_attestation import sign_evidence_item
from github_task_requirements_verifier import verify_github_task_requirements
from intake_evidence_verifier import validate_evidence_bundle

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
KEY = "synthetic-github-verifier-test-key-material-32-bytes"
REPOSITORY = "acme/public-project"
ISSUE_NUMBER = 17
CANONICAL = "https://github.com/acme/public-project/issues/17"
BASE = "https://api.github.com/repos/acme/public-project"
ISSUE_API = BASE + "/issues/17"
COMMENTS_API = ISSUE_API + "/comments?per_page=100"
REQUIREMENTS = """## Requirements

- Implement the documented API response.
- Add regression tests for malformed input.
- Ensure existing clients remain compatible.
"""


def documents(*, body=REQUIREMENTS, private=False, state="open", assignees=None,
              pull_request=False, owner="acme"):
    repo = {
        "full_name": REPOSITORY, "private": private, "archived": False,
        "disabled": False, "owner": {"login": owner},
    }
    issue = {
        "html_url": CANONICAL, "state": state, "assignees": assignees or [],
        "locked": False, "body": body, "updated_at": "2026-12-31T11:00:00Z",
    }
    if pull_request:
        issue["pull_request"] = {"url": "https://api.github.com/repos/acme/public-project/pulls/17"}
    return {BASE: repo, ISSUE_API: issue, COMMENTS_API: []}


class GitHubTaskRequirementsVerifierTests(unittest.TestCase):
    def run_verifier(self, docs, *, canonical=CANONICAL, key=KEY):
        calls = []
        def fetch(url):
            calls.append(url)
            if url not in docs:
                raise AssertionError("unexpected URL: " + url)
            return docs[url]
        result = verify_github_task_requirements(
            fetch, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
            canonical_url=canonical, verification_run_id="run-001",
            attestation_key=key, now=NOW,
        )
        return result, calls

    def test_public_open_issue_requirements_emit_signed_source_bound_evidence(self):
        result, calls = self.run_verifier(documents())
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["evidence_item"]["type"], "task_requirements")
        self.assertEqual(result["evidence_item"]["verifier"], "github_task_requirements_verifier")
        self.assertEqual(result["evidence_item"]["url"], CANONICAL)
        self.assertEqual(calls, [BASE, ISSUE_API])
        validated = validate_evidence_bundle(
            {"items": [result["evidence_item"]]},
            expected_subject=CANONICAL, now=NOW, attestation_key=KEY,
        )
        self.assertTrue(validated["facts"]["task_requirements_verified"])
        self.assertEqual(validated["status"], "HOLD")
        self.assertFalse(validated["facts"]["country_eligibility_verified"])
        self.assertFalse(validated["facts"]["age_eligibility_verified"])
        self.assertFalse(validated["facts"]["kyc_disclosure_verified"])
        self.assertFalse(validated["facts"]["minimum_cashout_verified"])
        self.assertFalse(validated["facts"]["reward_accumulation_verified"])

    def test_private_archived_or_disabled_repositories_fail_closed(self):
        for docs in (
            documents(private=True),
            {**documents(), BASE: {**documents()[BASE], "archived": True}},
            {**documents(), BASE: {**documents()[BASE], "disabled": True}},
        ):
            with self.subTest(repo=docs[BASE]):
                result, _ = self.run_verifier(docs)
                self.assertEqual(result["status"], "HOLD")
                self.assertIsNone(result["evidence_item"])

    def test_closed_assigned_locked_or_pull_request_items_fail_closed(self):
        for docs in (
            documents(state="closed"),
            documents(assignees=[{"login": "worker"}]),
            {**documents(), ISSUE_API: {**documents()[ISSUE_API], "locked": True}},
            documents(pull_request=True),
        ):
            with self.subTest(issue=docs[ISSUE_API]):
                result, _ = self.run_verifier(docs)
                self.assertEqual(result["status"], "HOLD")
                self.assertIsNone(result["evidence_item"])

    def test_canonical_url_must_match_original_issue_exactly(self):
        result, _ = self.run_verifier(documents(), canonical="https://github.com/acme/public-project/issues/18")
        self.assertEqual(result["reason"], "canonical_issue_mismatch_or_not_issue")
        self.assertIsNone(result["evidence_item"])

    def test_requirements_may_come_from_trusted_repository_owner_comment(self):
        docs = documents(body="A public issue description without a requirements section.")
        docs[COMMENTS_API] = [{
            "id": 123, "user": {"login": "acme"}, "body": REQUIREMENTS,
            "updated_at": "2026-12-31T11:30:00Z",
        }]
        result, calls = self.run_verifier(docs)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["evidence_item"]["source_kind"], "trusted_repository_owner_comment")
        self.assertEqual(calls, [BASE, ISSUE_API, COMMENTS_API])

    def test_requirements_from_untrusted_comment_are_not_accepted(self):
        docs = documents(body="A public issue description without a requirements section.")
        docs[COMMENTS_API] = [{
            "id": 124, "user": {"login": "random-user"}, "body": REQUIREMENTS,
        }]
        result, _ = self.run_verifier(docs)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "task_requirements_not_found_in_trusted_source")

    def test_missing_or_invalid_attestation_key_does_not_emit_evidence(self):
        for key in (None, "short"):
            result, _ = self.run_verifier(documents(), key=key)
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    def test_unstructured_issue_text_does_not_pass_requirements_gate(self):
        result, _ = self.run_verifier(documents(body="A short task description with no concrete criteria."))
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["evidence_item"])

    def test_invalid_inputs_are_rejected_before_fetching(self):
        with self.assertRaisesRegex(ValueError, "repository_invalid"):
            verify_github_task_requirements(lambda _: {}, repository="../repo", issue_number=1,
                canonical_url=CANONICAL, verification_run_id="run-1", attestation_key=KEY, now=NOW)
        with self.assertRaisesRegex(ValueError, "issue_number_invalid"):
            verify_github_task_requirements(lambda _: {}, repository=REPOSITORY, issue_number=True,
                canonical_url=CANONICAL, verification_run_id="run-1", attestation_key=KEY, now=NOW)
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            verify_github_task_requirements(lambda _: {}, repository=REPOSITORY, issue_number=1,
                canonical_url=CANONICAL, verification_run_id="bad run", attestation_key=KEY, now=NOW)

    def test_verifier_never_fetches_a_non_github_api_host(self):
        calls = []
        def fetch(url):
            calls.append(url)
            return {}
        result = verify_github_task_requirements(
            fetch, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
            canonical_url=CANONICAL, verification_run_id="run-001",
            attestation_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(all(url.startswith("https://api.github.com/") for url in calls))

    def test_generic_marketplace_verifier_identity_cannot_assert_github_requirements(self):
        result, _ = self.run_verifier(documents())
        item = dict(result["evidence_item"])
        item["verifier"] = "marketplace_terms_verifier"
        item = sign_evidence_item(item, KEY)
        validated = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL, now=NOW, attestation_key=KEY,
        )
        self.assertFalse(validated["facts"]["task_requirements_verified"])

    def test_github_api_url_is_not_accepted_as_public_issue_evidence_url(self):
        result, _ = self.run_verifier(documents())
        item = dict(result["evidence_item"])
        item["url"] = ISSUE_API
        item = sign_evidence_item(item, KEY)
        validated = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL, now=NOW, attestation_key=KEY,
        )
        self.assertFalse(validated["facts"]["task_requirements_verified"])

    def test_missing_explicit_repository_or_issue_safety_fields_fail_closed(self):
        cases = []
        missing_archived = documents()
        missing_archived[BASE].pop("archived")
        cases.append(missing_archived)
        missing_disabled = documents()
        missing_disabled[BASE].pop("disabled")
        cases.append(missing_disabled)
        missing_assignees = documents()
        missing_assignees[ISSUE_API].pop("assignees")
        cases.append(missing_assignees)
        missing_locked = documents()
        missing_locked[ISSUE_API].pop("locked")
        cases.append(missing_locked)
        for docs in cases:
            with self.subTest(docs=docs):
                result, _ = self.run_verifier(docs)
                self.assertEqual(result["status"], "HOLD")
                self.assertIsNone(result["evidence_item"])


if __name__ == "__main__":
    unittest.main()
