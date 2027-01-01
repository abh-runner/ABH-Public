"""Protected, disabled-by-default HTTP boundary for Taskmarket reward attestation.

This module exposes only a task ID to the verifier. The caller cannot provide
reward facts, source URLs, signatures, or a verification run ID. It contains no
transaction-submission or database-writing path.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import uuid
from urllib.request import HTTPRedirectHandler
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from taskmarket_reward_evidence_verifier import (
    RPC_URL,
    verify_taskmarket_reward_evidence,
)

MAX_BASE_RPC_RESPONSE_BYTES = 1_000_000
_ALLOWED_RPC_METHODS = {
    "eth_chainId",
    "eth_getCode",
    "eth_call",
    "eth_getTransactionReceipt",
    "eth_blockNumber",
    "eth_getBlockByNumber",
}


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_BASE_RPC_OPENER = build_opener(_NoRedirectHandler)


class RPCResponse:
    def __init__(
        self, status: int, headers: Mapping[str, Any], body: bytes, *,
        url: str, redirected: bool,
    ) -> None:
        self.status = status
        self.headers = dict(headers.items()) if hasattr(headers, "items") else dict(headers)
        self._body = body
        self.url = url
        self.redirected = redirected

    async def text(self) -> str:
        return self._body.decode("utf-8", errors="replace")


async def base_rpc_fetcher(
    url: str, payload: dict[str, Any], *, opener: Any = None,
) -> RPCResponse:
    """POST only the allowlisted read-only JSON-RPC methods to Base Mainnet."""
    parsed = urlsplit(url)
    if (
        url != RPC_URL or parsed.scheme != "https" or parsed.hostname != "mainnet.base.org"
        or parsed.port is not None or parsed.username is not None
        or parsed.password is not None or parsed.path != "/"
        or parsed.query or parsed.fragment
    ):
        raise ValueError("base_rpc_url_not_allowed")
    if (
        not isinstance(payload, dict)
        or set(payload) != {"jsonrpc", "id", "method", "params"}
        or payload.get("jsonrpc") != "2.0"
        or isinstance(payload.get("id"), bool)
        or not isinstance(payload.get("id"), int)
        or payload.get("method") not in _ALLOWED_RPC_METHODS
        or not isinstance(payload.get("params"), list)
    ):
        raise ValueError("base_rpc_method_not_allowed")
    request_body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    request = Request(
        url,
        data=request_body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "autonomous-bounty-hunter/0.1 read-only-base-verifier",
        },
        method="POST",
    )

    def send() -> RPCResponse:
        active_opener = opener or _BASE_RPC_OPENER
        try:
            response = active_opener.open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError):
            raise RuntimeError("base_rpc_transport_failed") from None
        with response:
            final_url = response.geturl()
            final = urlsplit(final_url)
            if (
                final.scheme != "https" or final.hostname != "mainnet.base.org"
                or final.port is not None or final.username is not None
                or final.password is not None or final.path != "/"
                or final.query or final.fragment
            ):
                raise RuntimeError("base_rpc_redirect_target_rejected")
            body = response.read(MAX_BASE_RPC_RESPONSE_BYTES + 1)
            if len(body) > MAX_BASE_RPC_RESPONSE_BYTES:
                raise RuntimeError("base_rpc_response_too_large")
            return RPCResponse(
                int(response.status),
                response.headers,
                body,
                url=final_url,
                redirected=final_url != url,
            )

    return await asyncio.to_thread(send)


def _authorized(authorization: str, expected_token: str) -> bool:
    if not isinstance(expected_token, str) or not expected_token:
        return False
    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return False
    supplied = authorization[7:]
    return bool(supplied) and hmac.compare_digest(supplied, expected_token)


async def handle_taskmarket_reward_request(
    payload: Any,
    *,
    authorization: str,
    environment: Mapping[str, str],
    api_fetcher: Callable[..., Any],
    rpc_fetcher: Callable[..., Any] = base_rpc_fetcher,
    verifier: Callable[..., Any] = verify_taskmarket_reward_evidence,
) -> tuple[int, dict[str, Any]]:
    """Authenticate, gate, and invoke the verifier; return an HTTP status/body pair."""
    if not _authorized(authorization, environment.get("ABH_TRUSTED_VERIFIER_TOKEN", "")):
        return 401, {"error": "unauthorized"}
    if environment.get("ABH_TASKMARKET_REWARD_VERIFIER_ENABLED", "false").strip().lower() != "true":
        return 503, {"error": "taskmarket_reward_verifier_disabled"}
    signing_key = environment.get("ABH_EVIDENCE_HMAC_KEY", "")
    if len(signing_key.encode("utf-8")) < 32:
        return 503, {"error": "verifier_not_configured"}
    if not isinstance(payload, dict) or set(payload) != {"canonical_task_id"}:
        return 400, {"error": "invalid_taskmarket_verification_payload"}
    try:
        result = await verifier(
            api_fetcher,
            rpc_fetcher,
            canonical_task_id=payload["canonical_task_id"],
            verification_run_id="taskmarket-verify-" + uuid.uuid4().hex,
            signing_key=signing_key,
        )
        if not isinstance(result, dict) or result.get("status") not in {"VERIFIED", "HOLD"}:
            return 502, {"error": "taskmarket_reward_verifier_invalid_result"}
        response = {
            **result,
            "read_only": True,
            "external_actions": False,
            "payouts_enabled": False,
        }
        return (200 if result["status"] == "VERIFIED" else 422), response
    except (ValueError, TypeError, KeyError):
        return 400, {"error": "invalid_taskmarket_verification_payload"}
    except Exception:
        return 502, {"error": "taskmarket_reward_verification_failed"}

async def handle_taskmarket_reward_http_request(
    body: bytes,
    *,
    authorization: str,
    environment: Mapping[str, str],
    api_fetcher: Callable[..., Any],
    rpc_fetcher: Callable[..., Any] = base_rpc_fetcher,
    verifier: Callable[..., Any] = verify_taskmarket_reward_evidence,
) -> tuple[int, dict[str, Any]]:
    """Parse a bounded HTTP body and delegate to the protected task-ID-only route."""
    if not isinstance(body, bytes) or not 0 < len(body) <= 4096:
        return 413, {"error": "invalid_body_size"}
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return 400, {"error": "invalid_taskmarket_verification_payload"}
    return await handle_taskmarket_reward_request(
        payload,
        authorization=authorization,
        environment=environment,
        api_fetcher=api_fetcher,
        rpc_fetcher=rpc_fetcher,
        verifier=verifier,
    )

