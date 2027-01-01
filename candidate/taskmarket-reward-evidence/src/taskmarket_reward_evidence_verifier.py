"""Read-only, source-specific Taskmarket Base escrow verifier.

The verifier independently fetches the canonical Taskmarket task, then cross-checks
its escrow transaction, TaskCreated event, and current TaskMarket Diamond state.
It only signs an open, unexpired, unstaked Bounty task on Base Mainnet. It never
submits a transaction or uses a wallet.

The TaskCreated event is emitted by TaskMarket when the reward is escrowed. The
current on-chain task record is checked again so an old/cancelled/claimed task
cannot be attested as currently open. HMAC is an internal ABH attestation, not
a Taskmarket-issued signature.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode

from evidence_attestation import sign_evidence_item

API_ORIGIN = "https://api.taskmarket.dev"
BASE_CHAIN_ID = 8453
EXPECTED_DIAMOND_VERSION = 35
PUBLIC_TASK_LIST_URL = API_ORIGIN + "/api/tasks?" + urlencode({
    "status": "open", "chainId": str(BASE_CHAIN_ID), "mode": "bounty", "limit": "50",
})
RPC_URL = "https://mainnet.base.org/"
TASKMARKET_DOCS_URL = "https://docs.taskmarket.dev/smart-contracts/events"
BASESCAN_TX_ORIGIN = "https://basescan.org/tx/"
BASE_DIAMOND = "0xddc6cc3ed4d11c1f3527b867c7dad4ed9869c33f7"
BASE_PGTR_FORWARDER = "0x3a4e3cb30d95b3d21db1083136b94a3109e324c6"
BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
DIAMOND_VERSION_SELECTOR = "0xafb38fec"
USDC_DECIMALS_SELECTOR = "0x313ce567"
USDC_ASSET_ID = f"eip155:{BASE_CHAIN_ID}/erc20:{BASE_USDC}"
NETWORK = "BASE"
TASK_CREATED_TOPIC = "0xe0dc4072f8420c56e984e9c6eec7bad2e5616825f0d1ca581bd96ff3e8eec948"
ESCROW_FUNDED_TOPIC = "0x201d660f753914e19eddd41fa59c8765f90e47e94e92d03ea727a9280636ed79"
BOUNTY_MODE = "0xa81913a5"
GET_TASK_SELECTOR = "0x15a29035"
MAX_API_BYTES = 250_000
MAX_RPC_BYTES = 1_000_000
MIN_CONFIRMATIONS = 12
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TASK_ID = re.compile(r"^0x[0-9a-fA-F]{64}$")
_TX_HASH = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_DATA = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")


class _Rejected(Exception):
    pass


def _blocked(reason: str) -> dict[str, Any]:
    return {"status": "HOLD", "reason": reason, "evidence_item": None}


def _hex_int(value: Any) -> int | None:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", value):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def _word(value: int) -> str:
    return value.to_bytes(32, "big").hex()


def _decimal_amount(base_units: int) -> str:
    whole, fractional = divmod(base_units, 1_000_000)
    if fractional == 0:
        return str(whole)
    return f"{whole}.{fractional:06d}".rstrip("0")


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


async def _response_text(response: Any, *, url: str, max_bytes: int) -> str:
    status = getattr(response, "status", None)
    if isinstance(status, bool) or status != 200:
        raise _Rejected("taskmarket_source_http_status_invalid")
    if getattr(response, "url", None) != url or getattr(response, "redirected", None) is not False:
        raise _Rejected("taskmarket_source_redirect_or_final_url_rejected")
    text_method = getattr(response, "text", None)
    if not callable(text_method):
        raise _Rejected("taskmarket_source_response_body_unavailable")
    raw = await text_method()
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > max_bytes:
        raise _Rejected("taskmarket_source_response_too_large_or_invalid")
    return raw


async def _rpc(
    fetcher: Callable[..., Any], method: str, params: list[Any], request_id: int,
) -> tuple[Any, str]:
    request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    response = await fetcher(RPC_URL, request)
    raw = await _response_text(response, url=RPC_URL, max_bytes=MAX_RPC_BYTES)
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise _Rejected("taskmarket_base_rpc_json_invalid") from exc
    if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
            or payload.get("id") != request_id or "error" in payload or "result" not in payload):
        raise _Rejected("taskmarket_base_rpc_result_invalid")
    return payload["result"], raw


def _task_created_log(receipt: dict[str, Any], *, task_id: str, requester: str,
                      reward: int, expiry: int, stake_bps: int) -> bool:
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        return False
    expected_requester = "0x" + ("0" * 24) + requester[2:].lower()
    expected_mode = BOUNTY_MODE + ("0" * 56)
    matches = []
    for entry in logs:
        if not isinstance(entry, dict) or str(entry.get("address", "")).lower() != BASE_DIAMOND:
            continue
        topics = entry.get("topics")
        if (not isinstance(topics, list) or len(topics) != 4
                or str(topics[0]).lower() != TASK_CREATED_TOPIC
                or str(topics[1]).lower() != task_id.lower()):
            continue
        matches.append((topics, entry.get("data")))
    if len(matches) != 1:
        return False
    topics, data = matches[0]
    if str(topics[2]).lower() != expected_requester or str(topics[3]).lower() != expected_mode:
        return False
    if not isinstance(data, str) or not _HEX_DATA.fullmatch(data) or len(data) != 2 + 4 * 64:
        return False
    raw = bytes.fromhex(data[2:])
    words = [int.from_bytes(raw[i:i + 32], "big") for i in range(0, len(raw), 32)]
    return words == [reward, expiry, 0, stake_bps]


def _escrow_funded_log(receipt: dict[str, Any], *, task_id: str, requester: str,
                       reward: int) -> bool:
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        return False
    expected_payer = "0x" + ("0" * 24) + requester[2:].lower()
    matches = []
    for entry in logs:
        if not isinstance(entry, dict) or str(entry.get("address", "")).lower() != BASE_DIAMOND:
            continue
        topics = entry.get("topics")
        if (not isinstance(topics, list) or len(topics) != 3
                or str(topics[0]).lower() != ESCROW_FUNDED_TOPIC
                or str(topics[1]).lower() != task_id.lower()):
            continue
        matches.append((topics, entry.get("data")))
    if len(matches) != 1:
        return False
    topics, data = matches[0]
    if str(topics[2]).lower() != expected_payer:
        return False
    if not isinstance(data, str) or not _HEX_DATA.fullmatch(data) or len(data) != 2 + 2 * 64:
        return False
    raw = bytes.fromhex(data[2:])
    words = [int.from_bytes(raw[i:i + 32], "big") for i in range(0, len(raw), 32)]
    # ITMPEscrow.Component.Task is enum value 0.
    return words == [reward, 0]


def _decode_task_record(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, str) or not _HEX_DATA.fullmatch(value) or len(value) != 2 + 14 * 64:
        return None
    raw = bytes.fromhex(value[2:])
    words = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    return {
        "id": "0x" + words[0].hex(),
        "requester": "0x" + words[1][-20:].hex(),
        "status": int.from_bytes(words[3], "big"),
        "mode": "0x" + words[4][:4].hex(),
        "reward": int.from_bytes(words[5], "big"),
        "expiry": int.from_bytes(words[6], "big"),
        "stake_required": int.from_bytes(words[12], "big"),
        "stake_bps": int.from_bytes(words[13], "big"),
    }


async def verify_taskmarket_reward_evidence(
    api_fetcher: Callable[..., Any],
    rpc_fetcher: Callable[..., Any],
    *,
    canonical_task_id: str,
    verification_run_id: str,
    signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify one Taskmarket Base task and sign exact escrow-backed reward facts.

    Both fetchers are read-only adapters. api_fetcher receives the fixed canonical
    API URL. rpc_fetcher receives the fixed Base RPC URL and a JSON-RPC request.
    Redirects, noncanonical hosts, incomplete data, reorgs and mismatches HOLD.
    """
    if not isinstance(canonical_task_id, str) or not _TASK_ID.fullmatch(canonical_task_id):
        raise ValueError("taskmarket_canonical_task_id_invalid")
    task_id = canonical_task_id.lower()
    if not isinstance(verification_run_id, str) or not _RUN_ID.fullmatch(verification_run_id):
        raise ValueError("verification_run_id_invalid")
    observed = now or datetime.now(timezone.utc)
    if not isinstance(observed, datetime) or observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    observed = observed.astimezone(timezone.utc)
    secret = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if not isinstance(secret, bytes) or len(secret) < 32:
        return _blocked("attestation_key_unavailable")

    api_url = f"{API_ORIGIN}/api/tasks/{quote(task_id, safe='')}"
    raw_parts: list[bytes] = []
    try:
        list_response = await api_fetcher(PUBLIC_TASK_LIST_URL)
        list_raw = await _response_text(
            list_response, url=PUBLIC_TASK_LIST_URL, max_bytes=MAX_API_BYTES,
        )
        raw_parts.append(list_raw.encode("utf-8"))
        public_listing = json.loads(list_raw)
        if (not isinstance(public_listing, dict)
                or not isinstance(public_listing.get("tasks"), list)):
            return _blocked("taskmarket_public_task_list_schema_invalid")
        listed = [
            entry for entry in public_listing["tasks"]
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
            and entry["id"].lower() == task_id
        ]
        if len(listed) != 1:
            return _blocked("taskmarket_task_not_in_public_open_listing")
        list_task = listed[0]
        api_response = await api_fetcher(api_url)
        api_raw = await _response_text(api_response, url=api_url, max_bytes=MAX_API_BYTES)
        raw_parts.append(api_raw.encode("utf-8"))
        task = json.loads(api_raw)
    except _Rejected as exc:
        return _blocked(str(exc))
    except Exception:
        return _blocked("taskmarket_task_api_fetch_failed")
    api_task_id = task.get("id") if isinstance(task, dict) else None
    if not isinstance(api_task_id, str) or api_task_id.lower() != task_id:
        return _blocked("taskmarket_task_api_identity_mismatch")
    if task.get("status") != "open" or task.get("mode") != "bounty":
        return _blocked("taskmarket_task_not_open_bounty")
    pending_actions = task.get("pendingActions")
    if not isinstance(pending_actions, list) or not any(
        isinstance(action, dict) and action.get("role") == "worker"
        and action.get("action") == "submit"
        for action in pending_actions
    ):
        return _blocked("taskmarket_worker_submit_action_not_available")
    if task.get("stakeRequired") is not False:
        return _blocked("taskmarket_worker_stake_not_supported")
    requester = task.get("requester")
    if not isinstance(requester, str) or not _ADDRESS.fullmatch(requester):
        return _blocked("taskmarket_requester_address_invalid")
    reward_text = task.get("reward")
    if (not isinstance(reward_text, str) or not reward_text.isascii()
            or not reward_text.isdecimal() or len(reward_text) > 78
            or (len(reward_text) > 1 and reward_text.startswith("0"))):
        return _blocked("taskmarket_reward_base_units_invalid")
    reward = int(reward_text)
    if not 0 < reward <= 2**256 - 1:
        return _blocked("taskmarket_reward_base_units_invalid")
    expiry_time = _parse_timestamp(task.get("expiryTime"))
    if expiry_time is None or expiry_time <= observed:
        return _blocked("taskmarket_task_expired_or_expiry_invalid")
    expiry = int(expiry_time.timestamp())
    stake_bps = task.get("stakeBps")
    if isinstance(stake_bps, bool) or not isinstance(stake_bps, int) or not 0 <= stake_bps <= 10_000:
        return _blocked("taskmarket_stake_basis_points_invalid")
    for field in ("requester", "reward", "expiryTime", "status", "mode", "stakeRequired", "stakeBps", "escrowTxHash"):
        if list_task.get(field) != task.get(field):
            return _blocked("taskmarket_public_listing_and_task_detail_mismatch")
    if list_task.get("stakeBps") != stake_bps:
        return _blocked("taskmarket_public_listing_and_task_detail_mismatch")
    tx_hash = task.get("escrowTxHash")
    if not isinstance(tx_hash, str) or not _TX_HASH.fullmatch(tx_hash):
        return _blocked("taskmarket_escrow_transaction_hash_missing")
    tx_hash = tx_hash.lower()

    try:
        chain_id, raw = await _rpc(rpc_fetcher, "eth_chainId", [], 1)
        raw_parts.append(raw.encode("utf-8"))
        if _hex_int(chain_id) != BASE_CHAIN_ID:
            return _blocked("taskmarket_rpc_wrong_chain")
        code, raw = await _rpc(rpc_fetcher, "eth_getCode", [BASE_DIAMOND, "latest"], 2)
        raw_parts.append(raw.encode("utf-8"))
        if not isinstance(code, str) or not _HEX_DATA.fullmatch(code) or code == "0x":
            return _blocked("taskmarket_base_diamond_code_missing")
        version, raw = await _rpc(
            rpc_fetcher, "eth_call",
            [{"to": BASE_DIAMOND, "data": DIAMOND_VERSION_SELECTOR}, "latest"], 3,
        )
        raw_parts.append(raw.encode("utf-8"))
        if _hex_int(version) != EXPECTED_DIAMOND_VERSION:
            return _blocked("taskmarket_base_diamond_version_not_approved")
        token_code, raw = await _rpc(rpc_fetcher, "eth_getCode", [BASE_USDC, "latest"], 4)
        raw_parts.append(raw.encode("utf-8"))
        if not isinstance(token_code, str) or not _HEX_DATA.fullmatch(token_code) or token_code == "0x":
            return _blocked("taskmarket_base_usdc_code_missing")
        decimals, raw = await _rpc(
            rpc_fetcher, "eth_call",
            [{"to": BASE_USDC, "data": USDC_DECIMALS_SELECTOR}, "latest"], 5,
        )
        raw_parts.append(raw.encode("utf-8"))
        if _hex_int(decimals) != 6:
            return _blocked("taskmarket_base_usdc_decimals_mismatch")
        receipt, raw = await _rpc(rpc_fetcher, "eth_getTransactionReceipt", [tx_hash], 6)
        raw_parts.append(raw.encode("utf-8"))
        if not isinstance(receipt, dict):
            return _blocked("taskmarket_escrow_receipt_missing")
        if (str(receipt.get("transactionHash", "")).lower() != tx_hash
                or str(receipt.get("status", "")).lower() != "0x1"
                or str(receipt.get("to", "")).lower() != BASE_PGTR_FORWARDER):
            return _blocked("taskmarket_escrow_receipt_failed_or_wrong_forwarder")
        block_number = _hex_int(receipt.get("blockNumber"))
        block_hash = receipt.get("blockHash")
        if block_number is None or not isinstance(block_hash, str) or not _TX_HASH.fullmatch(block_hash):
            return _blocked("taskmarket_escrow_receipt_block_invalid")
        latest_number, raw = await _rpc(rpc_fetcher, "eth_blockNumber", [], 7)
        raw_parts.append(raw.encode("utf-8"))
        latest = _hex_int(latest_number)
        if latest is None or latest - block_number + 1 < MIN_CONFIRMATIONS:
            return _blocked("taskmarket_escrow_confirmation_depth_insufficient")
        block, raw = await _rpc(
            rpc_fetcher, "eth_getBlockByNumber", [hex(block_number), False], 8,
        )
        raw_parts.append(raw.encode("utf-8"))
        if not isinstance(block, dict) or str(block.get("hash", "")).lower() != block_hash.lower():
            return _blocked("taskmarket_escrow_receipt_block_reorged")
        if not _task_created_log(
            receipt, task_id=task_id, requester=requester, reward=reward,
            expiry=expiry, stake_bps=stake_bps,
        ):
            return _blocked("taskmarket_task_created_escrow_event_mismatch")
        if not _escrow_funded_log(
            receipt, task_id=task_id, requester=requester, reward=reward,
        ):
            return _blocked("taskmarket_escrow_funded_event_mismatch")
        task_call = await _rpc(
            rpc_fetcher, "eth_call",
            [{"to": BASE_DIAMOND, "data": GET_TASK_SELECTOR + task_id[2:]}, "latest"], 9,
        )
        task_record, raw = task_call
        raw_parts.append(raw.encode("utf-8"))
        current = _decode_task_record(task_record)
        if current is None:
            return _blocked("taskmarket_onchain_task_record_invalid")
        if (current["id"] != task_id or current["requester"] != requester.lower()
                or current["status"] != 0 or current["mode"] != BOUNTY_MODE
                or current["reward"] != reward or current["expiry"] != expiry
                or current["stake_required"] != 0 or current["stake_bps"] != stake_bps):
            return _blocked("taskmarket_onchain_task_state_or_terms_mismatch")
    except _Rejected as exc:
        return _blocked(str(exc))
    except Exception:
        return _blocked("taskmarket_base_rpc_fetch_failed")

    digest_input = bytearray()
    for part in raw_parts:
        digest_input.extend(len(part).to_bytes(8, "big"))
        digest_input.extend(part)
    source_digest = hashlib.sha256(digest_input).hexdigest()
    item = {
        "type": "marketplace_reward_evidence",
        "verifier": "marketplace_reward_evidence_verifier",
        "verification_run_id": verification_run_id,
        "subject": f"marketplace-reward:taskmarket:{task_id}",
        "platform_id": "taskmarket",
        "canonical_task_id": task_id,
        "task_state": "open",
        "reward_funded": True,
        "reward_amount": _decimal_amount(reward),
        "reward_currency": "USDC",
        "asset_kind": "crypto",
        "asset_id": USDC_ASSET_ID,
        "network": NETWORK,
        "source_urls": [
            PUBLIC_TASK_LIST_URL,
            api_url,
            BASESCAN_TX_ORIGIN + tx_hash,
            RPC_URL,
            TASKMARKET_DOCS_URL,
        ],
        "source_sha256": source_digest,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return _blocked("attestation_key_invalid")
    return {
        "status": "VERIFIED",
        "reason": "taskmarket_base_open_bounty_escrow_verified",
        "evidence_item": signed,
    }
