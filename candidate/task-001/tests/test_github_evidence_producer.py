import json
import unittest
from datetime import datetime, timezone

from evidence_producer import build_signed_github_task_requirements_bundle
from intake_evidence_verifier import validate_evidence_bundle

KEY = "github-evidence-producer-test-key-material-at-least-32-bytes"
NOW = datetime.now(timezone.utc)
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


class Response:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status

    async def text(self):
        return json.dumps(self.payload)


def docs(*, body=REQUIREMENTS, private=False, state="open", comments=None):
    return {
        BASE: {
            "full_name": REPOSITORY, "private": private, "archived": False,
            "disabled": False, "owner": {"login": "acme"},
        },
        ISSUE_API: {
            "html_url": CANONICAL, "state": state, "assignees": [],
            "locked": False, "body": body, "updated_at": NOW.isoformat(),
        },
        COMMENTS_API: comments or [],
    }


class GitHubEvidenceProducerTests(unittest.IsolatedAsyncioTestCase):
    async def build(self, payloads, *, canonical=CANONICAL, key=KEY, run_id="test-run"):
        calls = []

        async def fetch(url):
            calls.append(url)
            if url not in payloads:
                raise AssertionError("unexpected URL: " + url)
            return Response(payloads[url])

        bundle = await build_signed_github_task_requirements_bundle(
            fetch, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
            canonical_url=canonical, signing_key=key, observed_at=NOW,
            run_id=run_id,
        )
        return bundle, calls

    async def test_public_issue_produces_signed_task_requirements_and_other_gates_hold(self):
        bundle, calls = await self.build(docs())
        result = validate_evidence_bundle(
            bundle, expected_subject=CANONICAL, now=NOW, attestation_key=KEY,
        )
        self.assertEqual(calls, [BASE, ISSUE_API])
        self.assertEqual(len(bundle["items"]), 1)
        self.assertTrue(result["facts"]["task_requirements_verified"])
        self.assertFalse(result["facts"]["country_eligibility_verified"])
        self.assertFalse(result["facts"]["age_eligibility_verified"])
        self.assertFalse(result["facts"]["kyc_disclosure_verified"])
        self.assertFalse(result["facts"]["minimum_cashout_verified"])
        self.assertFalse(result["facts"]["reward_accumulation_verified"])
        self.assertFalse(result["facts"]["funding_verified"])
        self.assertFalse(result["facts"]["payout_route_verified"])
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(bundle["reward"], None)

    async def test_owner_comment_is_fetched_only_when_issue_body_has_no_requirements(self):
        payloads = docs(body="A short description without structured acceptance criteria.", comments=[{
            "id": 10, "user": {"login": "acme"}, "body": REQUIREMENTS,
            "updated_at": NOW.isoformat(),
        }])
        bundle, calls = await self.build(payloads)
        self.assertEqual(calls, [BASE, ISSUE_API, COMMENTS_API])
        self.assertEqual(bundle["items"][0]["source_kind"], "trusted_repository_owner_comment")
        self.assertEqual(bundle["validation"]["status"], "HOLD")
        self.assertIn("task_requirements_verified", bundle["validation"]["verified_gates"])

    async def test_untrusted_comment_does_not_produce_evidence(self):
        payloads = docs(body="A short description without structured acceptance criteria.", comments=[{
            "id": 11, "user": {"login": "random-user"}, "body": REQUIREMENTS,
        }])
        bundle, _ = await self.build(payloads)
        self.assertEqual(bundle["items"], [])
        self.assertEqual(bundle["validation"]["status"], "HOLD")
        self.assertNotIn("task_requirements_verified", bundle["validation"]["verified_gates"])

    async def test_private_repository_and_closed_issue_do_not_produce_evidence(self):
        for payloads in (docs(private=True), docs(state="closed")):
            with self.subTest(payloads=payloads):
                bundle, _ = await self.build(payloads)
                self.assertEqual(bundle["items"], [])
                self.assertEqual(bundle["validation"]["status"], "HOLD")

    async def test_canonical_mismatch_is_rejected_before_any_network_request(self):
        payloads = docs()
        bundle_calls = []
        async def fetch(url):
            bundle_calls.append(url)
            raise AssertionError("canonical mismatch must fail before fetch")
        with self.assertRaisesRegex(ValueError, "github_canonical_url_mismatch"):
            await build_signed_github_task_requirements_bundle(
                fetch, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
                canonical_url="https://github.com/acme/public-project/issues/18",
                signing_key=KEY, observed_at=NOW, run_id="test-run",
            )
        self.assertEqual(bundle_calls, [])

    async def test_non_200_response_and_weak_key_fail_closed(self):
        async def unavailable(url):
            return Response({}, status=403)
        with self.assertRaisesRegex(RuntimeError, "github_api_http_status_invalid"):
            await build_signed_github_task_requirements_bundle(
                unavailable, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
                canonical_url=CANONICAL, signing_key=KEY, observed_at=NOW,
            )
        async def unused(url):
            raise AssertionError("weak key must fail before fetch")
        with self.assertRaisesRegex(ValueError, "attestation_key_must_be_at_least_32_bytes"):
            await build_signed_github_task_requirements_bundle(
                unused, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
                canonical_url=CANONICAL, signing_key="weak", observed_at=NOW,
            )

    async def test_redirected_api_response_is_rejected(self):
        class RedirectedResponse(Response):
            redirected = True
            url = "https://untrusted.example/redirected"
        async def fetch(url):
            return RedirectedResponse({})
        with self.assertRaisesRegex(RuntimeError, "github_api_redirect_rejected"):
            await build_signed_github_task_requirements_bundle(
                fetch, repository=REPOSITORY, issue_number=ISSUE_NUMBER,
                canonical_url=CANONICAL, signing_key=KEY, observed_at=NOW,
            )


if __name__ == "__main__":
    unittest.main()
