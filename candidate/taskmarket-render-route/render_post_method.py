"""Public test fixture containing the exact Handler.do_POST method from private PR #512 render_app.py.
Only the handler method is mirrored; the rest of the private service is intentionally excluded.
"""
import asyncio
import json
import os
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from taskmarket_reward_signer_route import base_rpc_fetcher, handle_taskmarket_reward_http_request

async def taskmarket_fetcher(url):
    raise AssertionError("unexpected Taskmarket fetch in route-wrapper fixture")

class Handler(BaseHTTPRequestHandler):
    def _send(self, status, payload):
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path.rstrip("/")
        if path in {"/browser/ui/enqueue", "/browser/ui/claim", "/browser/ui/complete", "/browser/ui/fail"}:
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 12_000:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                if not isinstance(payload, dict):
                    self._send(400, {"error": "invalid_browser_queue_payload"})
                    return
                if path == "/browser/ui/enqueue":
                    required = {"provider", "role", "task_id", "prompt", "data_class", "owner_approved", "free_usage_confirmed"}
                    if set(payload) != required:
                        self._send(400, {"error": "invalid_enqueue_payload"})
                        return
                    result = asyncio.run(enqueue_job(self._wallet_database(), payload))
                    self._send(201, {"job": result, "external_actions": False})
                elif path == "/browser/ui/claim":
                    if set(payload) != {"worker_id"}:
                        self._send(400, {"error": "invalid_claim_payload"})
                        return
                    result = asyncio.run(claim_job(self._wallet_database(), payload["worker_id"]))
                    self._send(200, {"job": result, "empty": result is None, "external_actions": False})
                elif path == "/browser/ui/complete":
                    if set(payload) != {"job_id", "lease_token", "text"}:
                        self._send(400, {"error": "invalid_complete_payload"})
                        return
                    result = asyncio.run(complete_job(self._wallet_database(), job_id=payload["job_id"], lease_token=payload["lease_token"], text=payload["text"]))
                    self._send(200, {"job": result, "external_actions": False})
                else:
                    if set(payload) != {"job_id", "lease_token", "failure_code"}:
                        self._send(400, {"error": "invalid_fail_payload"})
                        return
                    result = asyncio.run(fail_job(self._wallet_database(), job_id=payload["job_id"], lease_token=payload["lease_token"], failure_code=payload["failure_code"]))
                    self._send(200, {"job": result, "external_actions": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError, BrowserQueueError) as exc:
                self._send(400, {"error": str(exc)[:100]})
            except Exception as exc:
                self._send(503, {"error": "browser_queue_unavailable", "error_type": type(exc).__name__})
            return
        if path == "/wallets":
            if not self._wallet_admin_authorized():
                self._send(401, {"error": "unauthorized"})
                return
            try:
                raw_length = self.headers.get("Content-Length", "0")
                length = int(raw_length)
                if length <= 0 or length > MAX_WALLET_BODY_BYTES:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict) or set(payload) != {"alias", "network", "address"}:
                    self._send(400, {"error": "invalid_wallet_payload"})
                    return
                result = asyncio.run(D1WalletStore(self._wallet_database()).register_owner_wallet(
                    alias=payload["alias"], network=payload["network"], address=payload["address"],
                ))
                self._send(201, {"wallet": result})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_wallet_payload"})
            except Exception as exc:
                self._send(503, {"error": "wallet_store_unavailable", "error_type": type(exc).__name__})
            return
        if path == "/negotiation/draft":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 8192:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                allowed = {"message", "current_offer_minor", "minimum_price_minor", "currency",
                           "scope_summary", "requested_budget_minor", "scope_change_requested",
                           "negotiation_round", "max_rounds"}
                required = {"message", "current_offer_minor", "minimum_price_minor", "currency", "scope_summary"}
                if not isinstance(payload, dict) or not required.issubset(payload) or not set(payload).issubset(allowed):
                    self._send(400, {"error": "invalid_negotiation_payload"})
                    return
                draft = draft_negotiation_reply(**payload)
                self._send(200, {"draft": draft, "internal_only": True, "external_actions": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                self._send(400, {"error": str(exc)[:100]})
            except Exception as exc:
                self._send(502, {"error": "negotiation_draft_failed", "error_type": type(exc).__name__})
            return
        if path == "/ugig/apply":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            # External applications must go through the persisted scheduled cycle,
            # which owns the daily cap, draft hash, and append-only event ledger.
            self._send(409, {"error": "ugig_direct_submission_disabled", "use_cycle": True,
                "external_actions": False})
            return
        if path == "/browser/negotiation-draft":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            allowed = {"proposal_draft_id", "message", "source_message_url", "current_offer_minor", "minimum_price_minor",
                "currency", "negotiation_round", "requested_budget_minor", "scope_change_requested", "max_rounds"}
            required = {"proposal_draft_id", "message", "source_message_url", "current_offer_minor", "minimum_price_minor",
                "currency", "negotiation_round"}
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 12_000:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                if not isinstance(payload, dict) or not required.issubset(payload) or not set(payload).issubset(allowed):
                    self._send(400, {"error": "invalid_negotiation_payload"})
                    return
                result = asyncio.run(persist_browser_negotiation_draft(self._wallet_database(), **payload))
                self._send(200, {"result": result, "external_actions": False, "send_authorized": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError, NegotiationStoreError) as exc:
                self._send(400, {"error": str(exc)[:120], "external_actions": False})
            except Exception as exc:
                self._send(503, {"error": "negotiation_draft_unavailable", "error_type": type(exc).__name__, "external_actions": False})
            return
        if path == "/browser/analyze-once":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length > 1000:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                if raw_length:
                    payload = json.loads(self.rfile.read(raw_length))
                    if not isinstance(payload, dict) or payload:
                        self._send(400, {"error": "invalid_analyze_payload"})
                        return
                result = asyncio.run(run_browser_task_analysis(self._wallet_database(), enabled=True))
                self._send(200, {"result": result, "external_actions": False})
            except Exception as exc:
                self._send(503, {"error": "browser_task_analysis_unavailable", "error_type": type(exc).__name__, "external_actions": False})
            return
        if path == "/browser/render-dynamic":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 3000:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                if not isinstance(payload, dict) or set(payload) != {"url"}:
                    self._send(400, {"error": "invalid_browser_render_payload"})
                    return
                result = browser_reader_proxy(payload["url"])
                evidence = asyncio.run(persist_browser_page_evidence(self._wallet_database(), result))
                self._send(200, {"result": result, "evidence": evidence, "read_only": True, "external_actions": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError, BrowserProxyError, BrowserEvidenceError) as exc:
                self._send(400, {"error": str(exc)[:100], "external_actions": False})
            except Exception as exc:
                self._send(502, {"error": "browser_reader_proxy_failed", "error_type": type(exc).__name__, "external_actions": False})
            return
        if path == "/browser/read-page":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            if not os.environ.get("ABH_BROWSER_ALLOWED_HOSTS", "").strip():
                self._send(503, {"error": "browser_allowlist_not_configured"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 4096:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                if not isinstance(payload, dict) or set(payload) != {"url"}:
                    self._send(400, {"error": "invalid_browser_payload"})
                    return
                result = read_public_page(payload["url"])
                self._send(200, {"result": result, "read_only": True, "external_actions": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError, BrowserReadError) as exc:
                self._send(400, {"error": str(exc)[:100]})
            except Exception as exc:
                self._send(502, {"error": "browser_fetch_failed", "error_type": type(exc).__name__})
            return
        if path == "/verify/github-issue":
            expected = os.environ.get("ABH_TRUSTED_VERIFIER_TOKEN", "")
            supplied = self.headers.get("Authorization", "")
            signing_key = os.environ.get("ABH_EVIDENCE_HMAC_KEY", "")
            if not authorize_request(supplied, expected):
                self._send(401, {"error": "unauthorized"})
                return
            if len(signing_key.encode("utf-8")) < 32:
                self._send(503, {"error": "verifier_not_configured"})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 4096:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                result = asyncio.run(verify_github_issue_from_runtime(payload, fetcher=github_fetcher))
                self._send(200 if result.get("status") != "HOLD" else 422, result)
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_verification_payload"})
            except Exception as exc:
                self._send(502, {"error": "source_verification_failed", "error_type": type(exc).__name__})
            return
        if path == "/verify/taskmarket-reward":
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 4096:
                    self._send(413, {"error": "invalid_body_size"})
                    return
                body = self.rfile.read(raw_length)
                status, response = asyncio.run(handle_taskmarket_reward_http_request(
                    body,
                    authorization=self.headers.get("Authorization", ""),
                    environment=os.environ,
                    api_fetcher=taskmarket_fetcher,
                    rpc_fetcher=base_rpc_fetcher,
                ))
                self._send(status, response)
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_taskmarket_verification_payload"})
            except Exception:
                self._send(502, {"error": "taskmarket_reward_verification_failed"})
            return
        if path not in {"/run-once", "/process-once", "/problem-discovery-once"}:
            self._send(404, {"error": "not_found"})
            return
        expected = os.environ.get("ABH_RUN_SECRET", "")
        supplied = self.headers.get("Authorization", "")
        if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
            self._send(401, {"error": "unauthorized"})
            return
        if path == "/problem-discovery-once" and os.environ.get(
            "ABH_PROBLEM_DISCOVERY_ENABLED", "false"
        ).strip().lower() != "true":
            self._send(503, {"error": "problem_discovery_disabled"})
            return
        if path != "/process-once":
            # Interactive discovery paths retain the synchronous readiness gate.
            # The bounded queue worker checks D1 itself before touching queue state;
            # keep the scheduler acknowledgement independent of a network probe.
            RUN_STATE["d1"] = check_d1_connectivity()
            if RUN_STATE["d1"]["status"] != "CONNECTED":
                self._send(503, {"error": "d1_not_ready"})
                return
        lock = QUEUE_LOCK if path == "/process-once" else RUN_LOCK
        if not lock.acquire(blocking=False):
            self._send(409, {"error": "run_already_active"})
            return
        try:
            target = run_queue_cycle if path == "/process-once" else run_problem_discovery_cycle if path == "/problem-discovery-once" else run_cycle
            thread_name = "abh-queue" if path == "/process-once" else "abh-problem-discovery" if path == "/problem-discovery-once" else "abh-discovery"
            thread = Thread(target=target, name=thread_name, daemon=True)
            thread.start()
        except Exception:
            lock.release()
            self._send(503, {"error": "unable_to_start"})
            return
        self._send(202, {"accepted": True, "status": "STARTING"})


