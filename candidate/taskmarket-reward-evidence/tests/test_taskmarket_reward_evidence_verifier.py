"""Adversarial tests for read-only Taskmarket Base reward verification."""
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evidence_attestation import verify_evidence_item
from autonomous_bounty_hunter.reward_evidence import RewardEvidenceEnvelope
from taskmarket_reward_evidence_verifier import (
    API_ORIGIN, BASE_DIAMOND, BASE_PGTR_FORWARDER, BASE_USDC, BOUNTY_MODE,
    DIAMOND_VERSION_SELECTOR, ESCROW_FUNDED_TOPIC, EXPECTED_DIAMOND_VERSION,
    GET_TASK_SELECTOR, MIN_CONFIRMATIONS, NETWORK, PUBLIC_TASK_LIST_URL, RPC_URL,
    TASK_CREATED_TOPIC,
    USDC_DECIMALS_SELECTOR,
    USDC_ASSET_ID, verify_taskmarket_reward_evidence,
)

KEY = "taskmarket-reward-verifier-test-key-material-32-bytes-min"
NOW = datetime(2027, 1, 1, 3, 0, tzinfo=timezone.utc)
TASK_ID = "0x" + "11" * 32
TX_HASH = "0x" + "22" * 32
BLOCK_HASH = "0x" + "33" * 32
REQUESTER = "0x" + "44" * 20
REWARD = 5_000_000
EXPIRY = int((NOW + timedelta(days=1)).timestamp())
BLOCK_NUMBER = 100


def word(value):
    return value.to_bytes(32, "big").hex()


def task_record(*, status=0, reward=REWARD, expiry=EXPIRY, requester=REQUESTER,
                mode=BOUNTY_MODE, stake_required=0, stake_bps=0):
    words = [
        bytes.fromhex(TASK_ID[2:]).hex(),
        ("0" * 24) + requester[2:].lower(),
        word(0),
        word(status),
        mode[2:] + ("0" * 56),
        word(reward),
        word(expiry),
        word(0),
        word(0),
        word(0),
        word(0),
        word(0),
        word(stake_required),
        word(stake_bps),
    ]
    return "0x" + "".join(words)


def task_created_log(*, task_id=TASK_ID, requester=REQUESTER, reward=REWARD,
                     expiry=EXPIRY, mode=BOUNTY_MODE, stake_bps=0):
    requester_topic = "0x" + ("0" * 24) + requester[2:].lower()
    mode_topic = mode + ("0" * 56)
    data = "0x" + word(reward) + word(expiry) + word(0) + word(stake_bps)
    return {
        "address": BASE_DIAMOND,
        "topics": [TASK_CREATED_TOPIC, task_id, requester_topic, mode_topic],
        "data": data,
    }


class FakeResponse:
    def __init__(self, body, *, url, status=200, redirected=False):
        self.body = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        self.url = url
        self.status = status
        self.redirected = redirected

    async def text(self):
        return self.body


def escrow_funded_log(*, task_id=TASK_ID, payer=REQUESTER, amount=REWARD, component=0):
    payer_topic = "0x" + ("0" * 24) + payer[2:].lower()
    data = "0x" + word(amount) + word(component)
    return {
        "address": BASE_DIAMOND,
        "topics": [ESCROW_FUNDED_TOPIC, task_id, payer_topic],
        "data": data,
    }


def make_environment(**changes):
    task = {
        "id": TASK_ID,
        "requester": REQUESTER,
        "reward": str(REWARD),
        "escrowTxHash": TX_HASH,
        "expiryTime": datetime.fromtimestamp(EXPIRY, timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "open",
        "mode": "bounty",
        "stakeRequired": False,
        "stakeBps": 0,
        "pendingActions": [{"role": "worker", "action": "submit"}],
    }
    task.update(changes.pop("task", {}))
    receipt = {
        "transactionHash": TX_HASH,
        "status": "0x1",
        "to": BASE_PGTR_FORWARDER,
        "blockNumber": hex(BLOCK_NUMBER),
        "blockHash": BLOCK_HASH,
        "logs": [task_created_log(), escrow_funded_log()],
    }
    receipt.update(changes.pop("receipt", {}))
    rpc_results = {
        "eth_chainId": "0x2105",
        "eth_getCode_diamond": "0x60006000",
        "eth_getCode_usdc": "0x60006000",
        "eth_call_diamond_version": "0x" + word(EXPECTED_DIAMOND_VERSION),
        "eth_call_usdc_decimals": "0x" + word(6),
        "eth_getTransactionReceipt": receipt,
        "eth_blockNumber": hex(BLOCK_NUMBER + MIN_CONFIRMATIONS + 3),
        "eth_getBlockByNumber": {"hash": BLOCK_HASH},
        "eth_call_task": task_record(),
    }
    rpc_results.update(changes.pop("rpc_results", {}))
    api_options = changes.pop("api_options", {})
    rpc_options = changes.pop("rpc_options", {})
    list_task = {key: value for key, value in task.items() if key != "pendingActions"}
    list_payload = api_options.get("list_payload", {
        "tasks": api_options.get("list_tasks", [list_task]),
        "hasMore": False,
        "nextCursor": None,
    })
    if changes:
        raise AssertionError(f"unknown environment changes: {sorted(changes)}")

    calls = []

    async def api_fetcher(url):
        calls.append(("api", url))
        if api_options.get("raise"):
            raise OSError("offline")
        if url == PUBLIC_TASK_LIST_URL:
            body = list_payload
        else:
            body = task if not api_options.get("raw_body") else api_options["raw_body"]
        return FakeResponse(
            body,
            url=api_options.get("url", url),
            status=api_options.get("status", 200),
            redirected=api_options.get("redirected", False),
        )

    async def rpc_fetcher(url, request):
        calls.append((request["method"], request))
        if rpc_options.get("raise"):
            raise OSError("rpc offline")
        if url != RPC_URL:
            raise AssertionError("unexpected RPC URL")
        method = request["method"]
        if method == "eth_getCode":
            key = "eth_getCode_diamond" if request["params"][0].lower() == BASE_DIAMOND else "eth_getCode_usdc"
        elif method == "eth_call":
            target = request["params"][0]["to"].lower()
            data = request["params"][0]["data"].lower()
            if target == BASE_DIAMOND and data == DIAMOND_VERSION_SELECTOR:
                key = "eth_call_diamond_version"
            elif target == BASE_USDC and data == USDC_DECIMALS_SELECTOR:
                key = "eth_call_usdc_decimals"
            else:
                key = "eth_call_task"
        else:
            key = method
        result = rpc_results.get(key)
        if method == "eth_getBlockByNumber" and rpc_options.get("reorg"):
            result = {"hash": "0x" + "99" * 32}
        if method == "eth_getTransactionReceipt" and rpc_options.get("missing_receipt"):
            result = None
        response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        if rpc_options.get("rpc_error") and method == rpc_options["rpc_error"]:
            response = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32000, "message": "denied"}}
        return FakeResponse(
            response,
            url=rpc_options.get("url", url),
            status=rpc_options.get("status", 200),
            redirected=rpc_options.get("redirected", False),
        )

    return api_fetcher, rpc_fetcher, calls


class PinnedConstantFormatTests(unittest.TestCase):
    """Fakes reuse the constants, so a mistyped constant must be caught here."""

    def test_addresses_are_20_bytes_and_topics_are_32_bytes(self):
        for address in (BASE_DIAMOND, BASE_PGTR_FORWARDER, BASE_USDC):
            self.assertRegex(address, r"^0x[0-9a-f]{40}$")
        for topic in (TASK_CREATED_TOPIC, ESCROW_FUNDED_TOPIC):
            self.assertRegex(topic, r"^0x[0-9a-f]{64}$")

    def test_diamond_matches_market_scheduler_verifier(self):
        source = (
            Path(__file__).resolve().parents[2]
            / "market-scheduler" / "src" / "taskmarket_escrow_verifier.mjs"
        ).read_text(encoding="utf-8")
        self.assertIn(f'TASKMARKET_DIAMOND = "{BASE_DIAMOND}"', source)


class TaskmarketRewardEvidenceTests(unittest.IsolatedAsyncioTestCase):
    async def verify(self, **environment):
        api_fetcher, rpc_fetcher, calls = make_environment(**environment)
        result = await verify_taskmarket_reward_evidence(
            api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
            verification_run_id="taskmarket-run-001", signing_key=KEY, now=NOW,
        )
        return result, calls

    async def test_valid_task_escrow_and_live_state_emit_signed_reward_evidence(self):
        result, calls = await self.verify()
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertTrue(verify_evidence_item(item, KEY))
        envelope = RewardEvidenceEnvelope.from_signed_item(
            item, attestation_key=KEY, now=NOW,
            expected_platform_id="taskmarket", expected_task_id=TASK_ID,
        )
        self.assertEqual(envelope.to_signed_item(), item)
        self.assertEqual(item["platform_id"], "taskmarket")
        self.assertEqual(item["canonical_task_id"], TASK_ID)
        self.assertEqual(item["task_state"], "open")
        self.assertIs(item["reward_funded"], True)
        self.assertEqual(item["reward_amount"], "5")
        self.assertEqual(item["reward_currency"], "USDC")
        self.assertEqual(item["asset_kind"], "crypto")
        self.assertEqual(item["asset_id"], USDC_ASSET_ID)
        self.assertEqual(item["network"], NETWORK)
        self.assertEqual(len(item["source_sha256"]), 64)
        self.assertEqual([call[1] for call in calls if call[0] == "api"], [
            PUBLIC_TASK_LIST_URL, API_ORIGIN + "/api/tasks/" + TASK_ID,
        ])
        self.assertEqual([call[0] for call in calls if call[0] != "api"], [
            "eth_chainId", "eth_getCode", "eth_call", "eth_getCode", "eth_call",
            "eth_getTransactionReceipt", "eth_blockNumber", "eth_getBlockByNumber", "eth_call",
        ])

    async def test_base_unit_amount_is_converted_without_precision_loss(self):
        amount = 1_234_567
        api_fetcher, rpc_fetcher, _ = make_environment(
            task={"reward": str(amount)},
            receipt={"logs": [task_created_log(reward=amount), escrow_funded_log(amount=amount)]},
            rpc_results={"eth_call_task": task_record(reward=amount)},
        )
        result = await verify_taskmarket_reward_evidence(
            api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
            verification_run_id="taskmarket-run-002", signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["evidence_item"]["reward_amount"], "1.234567")

    async def test_closed_task_and_non_bounty_modes_hold(self):
        for changes in (
            {"task": {"status": "cancelled"}},
            {"task": {"mode": "claim"}},
        ):
            result, _ = await self.verify(**changes)
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["reason"], "taskmarket_task_not_open_bounty")

    async def test_expired_task_is_rejected_even_if_api_status_says_open(self):
        result, _ = await self.verify(task={"expiryTime": "2026-12-31T23:59:00Z"})
        self.assertEqual(result["reason"], "taskmarket_task_expired_or_expiry_invalid")

    async def test_tasks_requiring_worker_stake_are_not_eligible(self):
        result, _ = await self.verify(task={"stakeRequired": True})
        self.assertEqual(result["reason"], "taskmarket_worker_stake_not_supported")

    async def test_task_identity_requester_and_reward_fields_are_strict(self):
        public_listing_task = {
            "id": TASK_ID, "requester": REQUESTER, "reward": str(REWARD),
            "expiryTime": datetime.fromtimestamp(EXPIRY, timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "open", "mode": "bounty", "stakeRequired": False, "stakeBps": 0,
        }
        result, _ = await self.verify(
            task={"id": "0x" + "aa" * 32},
            api_options={"list_tasks": [public_listing_task]},
        )
        self.assertEqual(result["reason"], "taskmarket_task_api_identity_mismatch")
        result, _ = await self.verify(task={"requester": "not-an-address"})
        self.assertEqual(result["reason"], "taskmarket_requester_address_invalid")
        result, _ = await self.verify(task={"reward": "05"})
        self.assertEqual(result["reason"], "taskmarket_reward_base_units_invalid")
        result, _ = await self.verify(task={"reward": 5.0})
        self.assertEqual(result["reason"], "taskmarket_reward_base_units_invalid")

    async def test_missing_escrow_hash_is_rejected(self):
        result, _ = await self.verify(task={"escrowTxHash": None})
        self.assertEqual(result["reason"], "taskmarket_escrow_transaction_hash_missing")

    async def test_wrong_chain_and_missing_contract_code_hold(self):
        result, _ = await self.verify(rpc_results={"eth_chainId": "0x1"})
        self.assertEqual(result["reason"], "taskmarket_rpc_wrong_chain")
        result, _ = await self.verify(rpc_results={"eth_getCode_diamond": "0x"})
        self.assertEqual(result["reason"], "taskmarket_base_diamond_code_missing")
        result, _ = await self.verify(rpc_results={"eth_getCode_usdc": "0x"})
        self.assertEqual(result["reason"], "taskmarket_base_usdc_code_missing")

    async def test_diamond_revision_and_usdc_decimals_are_pinned(self):
        result, _ = await self.verify(rpc_results={"eth_call_diamond_version": "0x" + word(34)})
        self.assertEqual(result["reason"], "taskmarket_base_diamond_version_not_approved")
        result, _ = await self.verify(rpc_results={"eth_call_usdc_decimals": "0x" + word(18)})
        self.assertEqual(result["reason"], "taskmarket_base_usdc_decimals_mismatch")

    async def test_failed_receipt_or_wrong_forwarder_holds(self):
        result, _ = await self.verify(receipt={"status": "0x0"})
        self.assertEqual(result["reason"], "taskmarket_escrow_receipt_failed_or_wrong_forwarder")
        result, _ = await self.verify(receipt={"to": "0x" + "aa" * 20})
        self.assertEqual(result["reason"], "taskmarket_escrow_receipt_failed_or_wrong_forwarder")

    async def test_missing_receipt_and_insufficient_confirmations_hold(self):
        result, _ = await self.verify(rpc_options={"missing_receipt": True})
        self.assertEqual(result["reason"], "taskmarket_escrow_receipt_missing")
        result, _ = await self.verify(rpc_results={"eth_blockNumber": hex(BLOCK_NUMBER + 2)})
        self.assertEqual(result["reason"], "taskmarket_escrow_confirmation_depth_insufficient")

    async def test_receipt_block_reorg_is_rejected(self):
        result, _ = await self.verify(rpc_options={"reorg": True})
        self.assertEqual(result["reason"], "taskmarket_escrow_receipt_block_reorged")

    async def test_task_created_event_must_match_task_requester_reward_expiry_and_mode(self):
        cases = (
            {"receipt": {"logs": [task_created_log(reward=REWARD + 1), escrow_funded_log()]}},
            {"receipt": {"logs": [task_created_log(requester="0x" + "55" * 20), escrow_funded_log()]}},
            {"receipt": {"logs": [task_created_log(expiry=EXPIRY + 1), escrow_funded_log()]}},
            {"receipt": {"logs": [task_created_log(mode="0x12345678"), escrow_funded_log()]}},
            {"receipt": {"logs": []}},
            {"receipt": {"logs": [task_created_log(), task_created_log(), escrow_funded_log()]}},
        )
        for case in cases:
            result, _ = await self.verify(**case)
            self.assertEqual(result["reason"], "taskmarket_task_created_escrow_event_mismatch")

    async def test_event_from_untrusted_contract_is_rejected(self):
        log = task_created_log()
        log["address"] = "0x" + "99" * 20
        result, _ = await self.verify(receipt={"logs": [log, escrow_funded_log()]})
        self.assertEqual(result["reason"], "taskmarket_task_created_escrow_event_mismatch")

    async def test_current_onchain_task_record_must_match_and_remain_open(self):
        for state in (
            task_record(status=1),
            task_record(reward=REWARD + 1),
            task_record(expiry=EXPIRY + 1),
            task_record(requester="0x" + "55" * 20),
            task_record(stake_required=1),
            task_record(mode="0x12345678"),
        ):
            result, _ = await self.verify(rpc_results={"eth_call_task": state})
            self.assertEqual(result["reason"], "taskmarket_onchain_task_state_or_terms_mismatch")

    async def test_bad_onchain_abi_response_holds(self):
        result, _ = await self.verify(rpc_results={"eth_call_task": "0x1234"})
        self.assertEqual(result["reason"], "taskmarket_onchain_task_record_invalid")

    async def test_api_and_rpc_redirects_or_http_errors_hold(self):
        result, _ = await self.verify(api_options={"redirected": True})
        self.assertEqual(result["reason"], "taskmarket_source_redirect_or_final_url_rejected")
        result, _ = await self.verify(api_options={"status": 503})
        self.assertEqual(result["reason"], "taskmarket_source_http_status_invalid")
        result, _ = await self.verify(rpc_options={"redirected": True})
        self.assertEqual(result["reason"], "taskmarket_source_redirect_or_final_url_rejected")

    async def test_api_rpc_failures_and_rpc_errors_hold(self):
        result, _ = await self.verify(api_options={"raise": True})
        self.assertEqual(result["reason"], "taskmarket_task_api_fetch_failed")
        result, _ = await self.verify(rpc_options={"raise": True})
        self.assertEqual(result["reason"], "taskmarket_base_rpc_fetch_failed")
        result, _ = await self.verify(rpc_options={"rpc_error": "eth_call"})
        self.assertEqual(result["reason"], "taskmarket_base_rpc_result_invalid")

    async def test_missing_signing_key_fails_closed_without_rpc_calls(self):
        api_fetcher, rpc_fetcher, calls = make_environment()
        result = await verify_taskmarket_reward_evidence(
            api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
            verification_run_id="taskmarket-run-003", signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertEqual(calls, [])

    async def test_invalid_task_id_run_id_and_naive_time_are_rejected(self):
        api_fetcher, rpc_fetcher, _ = make_environment()
        with self.assertRaisesRegex(ValueError, "taskmarket_canonical_task_id_invalid"):
            await verify_taskmarket_reward_evidence(
                api_fetcher, rpc_fetcher, canonical_task_id="not-a-task",
                verification_run_id="taskmarket-run", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_taskmarket_reward_evidence(
                api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
                verification_run_id="invalid run id", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "now_must_be_timezone_aware"):
            await verify_taskmarket_reward_evidence(
                api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
                verification_run_id="taskmarket-run", signing_key=KEY,
                now=datetime(2027, 1, 1),
            )


    async def test_task_must_be_publicly_listed_and_worker_submit_must_be_available(self):
        result, _ = await self.verify(api_options={"list_tasks": []})
        self.assertEqual(result["reason"], "taskmarket_task_not_in_public_open_listing")
        result, _ = await self.verify(task={"pendingActions": []})
        self.assertEqual(result["reason"], "taskmarket_worker_submit_action_not_available")
        result, _ = await self.verify(api_options={"list_tasks": [{"id": "0x" + "aa" * 32}]})
        self.assertEqual(result["reason"], "taskmarket_task_not_in_public_open_listing")

    async def test_public_listing_must_match_task_detail(self):
        result, _ = await self.verify(api_options={"list_tasks": [{
            "id": TASK_ID, "requester": REQUESTER, "reward": str(REWARD + 1),
            "expiryTime": datetime.fromtimestamp(EXPIRY, timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "open", "mode": "bounty", "stakeRequired": False, "stakeBps": 0,
        }]})
        self.assertEqual(result["reason"], "taskmarket_public_listing_and_task_detail_mismatch")

    async def test_nonzero_informational_stake_bps_is_bound_but_not_required(self):
        stake_bps = 250
        api_fetcher, rpc_fetcher, _ = make_environment(
            task={"stakeBps": stake_bps},
            receipt={"logs": [task_created_log(stake_bps=stake_bps), escrow_funded_log()]},
            rpc_results={"eth_call_task": task_record(stake_bps=stake_bps)},
        )
        result = await verify_taskmarket_reward_evidence(
            api_fetcher, rpc_fetcher, canonical_task_id=TASK_ID,
            verification_run_id="taskmarket-run-stake-bps", signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "VERIFIED")



    async def test_escrow_funded_event_must_book_exact_task_amount_and_requester(self):
        cases = (
            [task_created_log(), escrow_funded_log(amount=REWARD + 1)],
            [task_created_log(), escrow_funded_log(payer="0x" + "55" * 20)],
            [task_created_log(), escrow_funded_log(component=1)],
            [task_created_log()],
            [task_created_log(), escrow_funded_log(), escrow_funded_log()],
        )
        for logs in cases:
            result, _ = await self.verify(receipt={"logs": logs})
            self.assertEqual(result["reason"], "taskmarket_escrow_funded_event_mismatch")

    async def test_escrow_funded_event_must_come_from_taskmarket_diamond(self):
        log = escrow_funded_log()
        log["address"] = "0x" + "99" * 20
        result, _ = await self.verify(receipt={"logs": [task_created_log(), log]})
        self.assertEqual(result["reason"], "taskmarket_escrow_funded_event_mismatch")



if __name__ == "__main__":
    unittest.main()
