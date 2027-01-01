"""Tests for the protected Taskmarket signer boundary and Base RPC adapter."""
import asyncio
import json
import unittest
from unittest.mock import AsyncMock

from taskmarket_reward_signer_route import (
    MAX_BASE_RPC_RESPONSE_BYTES,
    base_rpc_fetcher,
    handle_taskmarket_reward_http_request,
    handle_taskmarket_reward_request,
)
from taskmarket_reward_evidence_verifier import RPC_URL

KEY = "taskmarket-signer-test-key-material-at-least-32-bytes"
TASK_ID = "0x" + "11" * 32
TOKEN = "trusted-verifier-token"


class FakeHTTPResponse:
    def __init__(self, body=b'{"jsonrpc":"2.0","id":1,"result":"0x2105"}',
                 *, status=200, url=RPC_URL):
        self.body = body
        self.status = status
        self.headers = {"Content-Type": "application/json"}
        self._url = url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def geturl(self):
        return self._url

    def read(self, limit):
        return self.body[:limit]


class FakeOpener:
    def __init__(self, response=None):
        self.response = response or FakeHTTPResponse()
        self.request = None
        self.timeout = None

    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return self.response


class TaskmarketSignerRouteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.environment = {
            "ABH_TRUSTED_VERIFIER_TOKEN": TOKEN,
            "ABH_EVIDENCE_HMAC_KEY": KEY,
            "ABH_TASKMARKET_REWARD_VERIFIER_ENABLED": "true",
        }

    async def test_base_rpc_fetcher_posts_only_allowlisted_read_methods(self):
        opener = FakeOpener()
        payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
        response = await base_rpc_fetcher(RPC_URL, payload, opener=opener)
        self.assertEqual(response.status, 200)
        self.assertEqual(response.url, RPC_URL)
        self.assertFalse(response.redirected)
        self.assertEqual(json.loads(await response.text())["result"], "0x2105")
        self.assertEqual(opener.request.get_method(), "POST")
        self.assertEqual(opener.timeout, 15)
        self.assertEqual(json.loads(opener.request.data), payload)
        self.assertEqual(opener.request.get_header("Content-type"), "application/json")
        self.assertIsNone(opener.request.get_header("Authorization"))

    async def test_base_rpc_fetcher_rejects_mutating_methods_and_untrusted_urls(self):
        opener = FakeOpener()
        with self.assertRaisesRegex(ValueError, "base_rpc_method_not_allowed"):
            await base_rpc_fetcher(RPC_URL, {
                "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": ["0x01"],
            }, opener=opener)
        with self.assertRaisesRegex(ValueError, "base_rpc_url_not_allowed"):
            await base_rpc_fetcher("https://rpc.example/", {
                "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [],
            }, opener=opener)
        self.assertIsNone(opener.request)

    async def test_base_rpc_fetcher_rejects_redirect_targets(self):
        opener = FakeOpener(FakeHTTPResponse(url="https://evil.example/"))
        with self.assertRaisesRegex(RuntimeError, "base_rpc_redirect_target_rejected"):
            await base_rpc_fetcher(RPC_URL, {
                "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [],
            }, opener=opener)

    async def test_base_rpc_fetcher_bounds_response_body(self):
        opener = FakeOpener(FakeHTTPResponse(body=b"x" * (MAX_BASE_RPC_RESPONSE_BYTES + 1)))
        with self.assertRaisesRegex(RuntimeError, "base_rpc_response_too_large"):
            await base_rpc_fetcher(RPC_URL, {
                "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [],
            }, opener=opener)

    async def test_route_is_disabled_by_default(self):
        env = dict(self.environment)
        env.pop("ABH_TASKMARKET_REWARD_VERIFIER_ENABLED")
        verifier = AsyncMock()
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
            environment=env, api_fetcher=AsyncMock(), verifier=verifier,
        )
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "taskmarket_reward_verifier_disabled")
        verifier.assert_not_awaited()

    async def test_route_rejects_unauthorized_requests_before_verification(self):
        verifier = AsyncMock()
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization="Bearer wrong",
            environment=self.environment, api_fetcher=AsyncMock(), verifier=verifier,
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")
        verifier.assert_not_awaited()

    async def test_route_requires_managed_hmac_key_and_exact_payload(self):
        env = dict(self.environment, ABH_EVIDENCE_HMAC_KEY="short")
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
            environment=env, api_fetcher=AsyncMock(),
        )
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "verifier_not_configured")
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID, "reward_amount": "100"},
            authorization=f"Bearer {TOKEN}", environment=self.environment,
            api_fetcher=AsyncMock(),
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_taskmarket_verification_payload")

    async def test_authorized_route_generates_server_run_id_and_returns_read_only_evidence(self):
        api_fetcher = AsyncMock()
        rpc_fetcher = AsyncMock()
        evidence = {"attestation_hmac_sha256": "a" * 64}
        verifier = AsyncMock(return_value={
            "status": "VERIFIED",
            "reason": "taskmarket_base_open_bounty_escrow_verified",
            "evidence_item": evidence,
        })
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
            environment=self.environment, api_fetcher=api_fetcher,
            rpc_fetcher=rpc_fetcher, verifier=verifier,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["evidence_item"], evidence)
        self.assertTrue(body["read_only"])
        self.assertFalse(body["external_actions"])
        self.assertFalse(body["payouts_enabled"])
        verifier.assert_awaited_once()
        args, kwargs = verifier.await_args
        self.assertIs(args[0], api_fetcher)
        self.assertIs(args[1], rpc_fetcher)
        self.assertEqual(kwargs["canonical_task_id"], TASK_ID)
        self.assertEqual(kwargs["signing_key"], KEY)
        self.assertRegex(kwargs["verification_run_id"], r"^taskmarket-verify-[0-9a-f]{32}$")
        self.assertNotIn(KEY, json.dumps(body))

    async def test_hold_results_are_422_and_never_enable_payouts(self):
        verifier = AsyncMock(return_value={"status": "HOLD", "reason": "taskmarket_rpc_wrong_chain",
                                           "evidence_item": None})
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
            environment=self.environment, api_fetcher=AsyncMock(), verifier=verifier,
        )
        self.assertEqual(status, 422)
        self.assertEqual(body["reason"], "taskmarket_rpc_wrong_chain")
        self.assertFalse(body["payouts_enabled"])
        self.assertFalse(body["external_actions"])

    async def test_invalid_verifier_result_and_exceptions_fail_closed(self):
        for result, expected_status in (({"status": "PARTIAL"}, 502), (None, 502)):
            status, _ = await handle_taskmarket_reward_request(
                {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
                environment=self.environment, api_fetcher=AsyncMock(),
                verifier=AsyncMock(return_value=result),
            )
            self.assertEqual(status, expected_status)
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": TASK_ID}, authorization=f"Bearer {TOKEN}",
            environment=self.environment, api_fetcher=AsyncMock(),
            verifier=AsyncMock(side_effect=RuntimeError("sensitive upstream text")),
        )
        self.assertEqual(status, 502)
        self.assertEqual(body["error"], "taskmarket_reward_verification_failed")
        self.assertNotIn("sensitive upstream text", json.dumps(body))

    async def test_invalid_canonical_task_id_is_a_client_error(self):
        status, body = await handle_taskmarket_reward_request(
            {"canonical_task_id": "not-a-task"}, authorization=f"Bearer {TOKEN}",
            environment=self.environment, api_fetcher=AsyncMock(),
            verifier=AsyncMock(side_effect=ValueError("invalid id")),
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_taskmarket_verification_payload")


    async def test_http_wrapper_rejects_empty_and_oversized_bodies_before_verification(self):
        verifier = AsyncMock()
        for body in (b"", b"x" * 4097):
            status, response = await handle_taskmarket_reward_http_request(
                body, authorization=f"Bearer {TOKEN}", environment=self.environment,
                api_fetcher=AsyncMock(), verifier=verifier,
            )
            self.assertEqual(status, 413)
            self.assertEqual(response["error"], "invalid_body_size")
        verifier.assert_not_awaited()

    async def test_http_wrapper_rejects_invalid_json(self):
        for body in (b"{", b"\xff"):
            status, response = await handle_taskmarket_reward_http_request(
                body, authorization=f"Bearer {TOKEN}", environment=self.environment,
                api_fetcher=AsyncMock(), verifier=AsyncMock(),
            )
            self.assertEqual(status, 400)
            self.assertEqual(response["error"], "invalid_taskmarket_verification_payload")

    async def test_http_wrapper_parses_and_delegates_valid_task_id_body(self):
        verifier = AsyncMock(return_value={
            "status": "HOLD", "reason": "taskmarket_rpc_wrong_chain", "evidence_item": None,
        })
        status, response = await handle_taskmarket_reward_http_request(
            json.dumps({"canonical_task_id": TASK_ID}).encode(),
            authorization=f"Bearer {TOKEN}", environment=self.environment,
            api_fetcher=AsyncMock(), verifier=verifier,
        )
        self.assertEqual(status, 422)
        self.assertEqual(response["reason"], "taskmarket_rpc_wrong_chain")
        self.assertFalse(response["payouts_enabled"])
        verifier.assert_awaited_once()



if __name__ == "__main__":
    unittest.main()
