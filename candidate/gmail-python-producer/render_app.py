"""Minimal, authenticated Render web entrypoint for the bounded ABH discovery cycle.

The free Render web service is awakened by an external scheduler. It never
executes issue content, calls an LLM, claims work, opens PRs, or submits work.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
import sys
import threading
import traceback
from threading import Lock, Thread
import time
import uuid
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from d1_http_api import D1HTTPDatabase  # noqa: E402
from discovery_runtime import run_scheduled_discovery  # noqa: E402
from github_discovery import GitHubRuntimeError  # noqa: E402
from d1_job_worker import run_job_batch  # noqa: E402
from queue_health import STALE_AFTER_SECONDS, read_health, record_failure, record_start, record_success  # noqa: E402
from d1_wallet_store import D1WalletStore  # noqa: E402
from opportunity_intake import build_unified_intake  # noqa: E402
from autonomy_intake_decision_cycle import run_d1_autonomy_decision_cycle  # noqa: E402
from trusted_verification_service import verify_github_issue_from_runtime, authorize_request  # noqa: E402
from taskmarket_reward_signer_route import (  # noqa: E402
    base_rpc_fetcher, handle_taskmarket_reward_http_request,
)
from evidence_producer import run_evidence_batch  # noqa: E402
from diagnosis_job import run_diagnosis_batch  # noqa: E402
from solution_plan_job import run_solution_plan_batch  # noqa: E402
from candidate_patch_job import run_candidate_patch_batch  # noqa: E402
from level1_autonomy_policy import resolve_level1_policy  # noqa: E402
from autonomous_bounty_hunter.self_improvement_cycle import run_self_improvement_cycle  # noqa: E402
from abh_scout.workers_ai_runtime import workers_ai_runtime_status  # noqa: E402
from abh_scout.llm_providers import kilo_free_runtime_status  # noqa: E402
from public_browser_reader import BrowserReadError, read_public_page  # noqa: E402
from negotiation_draft_policy import draft_negotiation_reply  # noqa: E402
from hn_commercial_offer_job import run_hn_commercial_offer_drafts  # noqa: E402
from browser_ui_session_queue import BrowserQueueError, enqueue_job, claim_job, complete_job, fail_job, get_job_result  # noqa: E402
from browser_render_proxy import BrowserProxyError, browser_reader_proxy, browser_reader_auth_probe  # noqa: E402
from browser_render_evidence_store import BrowserEvidenceError, persist_browser_page_evidence  # noqa: E402
from browser_task_analysis_job import run_browser_task_analysis  # noqa: E402
from browser_task_evidence_collector import run_browser_page_evidence_batch  # noqa: E402
from browser_task_offer_draft_store import run_browser_task_offer_draft_batch  # noqa: E402
from browser_task_negotiation_draft_store import persist_browser_negotiation_draft, NegotiationStoreError  # noqa: E402
from ugig_application_adapter import submit_ugig_application, UGigAdapterError  # noqa: E402
from ugig_application_cycle import run_ugig_application_cycle  # noqa: E402
from gmail_draft_dispatcher import dispatch_approved_gmail_draft, GmailDraftDispatchError  # noqa: E402

MAX_GITHUB_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_WALLET_BODY_BYTES = 4096
RUN_LOCK = Lock()
QUEUE_LOCK = Lock()
BROWSER_PROBE_LOCK = Lock()
BROWSER_PROBE_STATE = {"last": 0.0, "result": None}
QUEUE_STATE = {"status": "IDLE", "started_at": None, "finished_at": None, "error": None, "processed": 0}
RUN_STATE = {"status": "IDLE", "started_at": None, "finished_at": None, "error": None, "d1": {"status": "NOT_CHECKED", "error_type": None, "http_status": None, "cloudflare_error_code": None}, "jobs": None, "intake": None, "decision": None, "diagnosis": None, "solution_plan": None, "candidate_patch": None, "commercial_offer_drafts": None, "browser_task_analysis": None, "browser_task_offer_drafts": None, "ugig_application_cycle": None, "self_improvement": None}


def get_browser_reader_probe_result(*, now: float | None = None) -> dict[str, object]:
    observed = time.monotonic() if now is None else now
    with BROWSER_PROBE_LOCK:
        cached = BROWSER_PROBE_STATE["result"]
        if cached is not None and observed - BROWSER_PROBE_STATE["last"] < 30:
            return dict(cached)
        try:
            result = browser_reader_auth_probe()
        except BrowserProxyError as exc:
            result = {"status": str(exc)[:80], "worker_reached": False, "quota_consumed": False}
        except Exception as exc:
            result = {"status": "probe_" + type(exc).__name__, "worker_reached": False, "quota_consumed": False}
        BROWSER_PROBE_STATE["last"] = observed
        BROWSER_PROBE_STATE["result"] = dict(result)
        return result


class RejectRedirectHandler(HTTPRedirectHandler):
    """Refuse redirects before urllib can forward request headers elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT_OPENER = build_opener(RejectRedirectHandler)


def _raise_sanitized_transport_error(exc: BaseException, service: str) -> None:
    """Preserve timeout vs transport class without exposing network details."""
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, TimeoutError):
        raise TimeoutError(f"{service} request timed out") from None
    raise OSError(f"{service} transport failed") from None


class CaseInsensitiveHeaders(dict[str, str]):
    """HTTP headers with case-insensitive lookup, as required by GitHub adapters."""

    def __init__(self, values: object = ()) -> None:
        super().__init__((str(key).lower(), str(value)) for key, value in dict(values).items())

    def get(self, key: str, default: object = None) -> object:
        return super().get(key.lower(), default)


class GitHubResponse:
    def __init__(
        self, status: int, headers: dict[str, str], body: bytes, *,
        url: str | None = None, redirected: bool = False,
    ) -> None:
        self.status = status
        self.headers = headers
        self._body = body
        self.url = url
        self.redirected = redirected

    async def text(self) -> str:
        return self._body.decode("utf-8")


class GitHubResponseTooLarge(GitHubRuntimeError):
    """A bounded GitHub response exceeded the configured read limit."""

    def __init__(self, request_kind: str, size_lower_bound_bytes: int) -> None:
        super().__init__("GitHub API response exceeded the configured limit")
        self.request_kind = request_kind
        self.size_lower_bound_bytes = size_lower_bound_bytes


def _github_request_kind(path: str) -> str:
    """Map API paths to static categories; never return owner, repo, IDs, or filenames."""
    if path == "/search/issues":
        return "search_issues"
    parts = path.strip("/").split("/")
    if len(parts) < 4 or parts[0] != "repos":
        return "github_other"
    endpoint = parts[3:]
    if len(endpoint) >= 3 and endpoint[:2] == ["git", "trees"]:
        return "repository_tree"
    if endpoint and endpoint[0] == "contents":
        return "repository_contents"
    if endpoint and endpoint[0] == "pulls":
        return "repository_pulls"
    if len(endpoint) >= 3 and endpoint[0] == "issues" and endpoint[2] == "comments":
        return "issue_comments"
    if endpoint and endpoint[0] == "commits":
        return "repository_commits"
    return "github_other"


async def github_fetcher(url: str, *, headers: dict[str, str] | None = None) -> GitHubResponse:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https" or parsed.hostname != "api.github.com"
        or parsed.port is not None or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Only the GitHub API host is permitted")
    request_kind = _github_request_kind(parsed.path)
    request_headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "autonomous-bounty-hunter/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    request_headers.update(headers or {})
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        request_headers["Authorization"] = f"Bearer {token}"

    def send() -> GitHubResponse:
        request = Request(url, headers=request_headers, method="GET")
        try:
            response = NO_REDIRECT_OPENER.open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError) as exc:
            _raise_sanitized_transport_error(exc, "GitHub API")
        with response:
            final = urlsplit(response.geturl())
            if (final.scheme != "https" or final.hostname != "api.github.com"
                or final.port is not None or final.username is not None or final.password is not None
                or final.path != parsed.path or final.query != parsed.query or final.fragment):
                raise RuntimeError("GitHub API redirect target rejected")
            body = response.read(MAX_GITHUB_RESPONSE_BYTES + 1)
            if len(body) > MAX_GITHUB_RESPONSE_BYTES:
                raise GitHubResponseTooLarge(
                    request_kind=request_kind,
                    size_lower_bound_bytes=MAX_GITHUB_RESPONSE_BYTES + 1,
                )
            return GitHubResponse(
                int(response.status),
                CaseInsensitiveHeaders(response.headers.items()),
                body,
                url=url,
                redirected=False,
            )

    return await asyncio.to_thread(send)


async def taskmarket_fetcher(url: str, *, headers: dict[str, str] | None = None) -> GitHubResponse:
    """Read-only Taskmarket API fetcher; never forwards GitHub credentials."""
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https" or parsed.hostname != "api.taskmarket.dev"
        or parsed.port is not None or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Only the Taskmarket API host is permitted")
    request_headers = {
        "Accept": "application/json",
        "User-Agent": "autonomous-bounty-hunter/0.1 read-only-taskmarket-verifier",
    }
    request_headers.update(headers or {})

    def send() -> GitHubResponse:
        request = Request(url, headers=request_headers, method="GET")
        try:
            response = NO_REDIRECT_OPENER.open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError) as exc:
            _raise_sanitized_transport_error(exc, "Taskmarket API")
        with response:
            final = urlsplit(response.geturl())
            if (final.scheme != "https" or final.hostname != "api.taskmarket.dev"
                or final.port is not None or final.username is not None or final.password is not None
                or final.path != parsed.path or final.query != parsed.query or final.fragment):
                raise RuntimeError("Taskmarket API redirect target rejected")
            body = response.read(512 * 1024 + 1)
            if len(body) > 512 * 1024:
                raise RuntimeError("Taskmarket API response exceeded the configured limit")
            return GitHubResponse(
                int(response.status),
                CaseInsensitiveHeaders(response.headers.items()),
                body,
                url=url,
                redirected=False,
            )

    return await asyncio.to_thread(send)


async def hn_fetcher(url: str, *, headers: dict[str, str] | None = None) -> GitHubResponse:
    """Bounded read-only fetcher for Hacker News public story details."""
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname != "hn.algolia.com"
        or parsed.port is not None or parsed.username is not None or parsed.password is not None
        or not parsed.path.startswith("/api/v1/items/") or parsed.fragment):
        raise ValueError("Only HN Algolia item API URLs are permitted")
    request_headers = {"Accept": "application/json",
        "User-Agent": "autonomous-bounty-hunter/0.1 read-only-hn-qualifier"}
    request_headers.update(headers or {})

    def send() -> GitHubResponse:
        request = Request(url, headers=request_headers, method="GET")
        try:
            response = NO_REDIRECT_OPENER.open(request, timeout=12)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError) as exc:
            _raise_sanitized_transport_error(exc, "HN API")
        with response:
            final = urlsplit(response.geturl())
            if (final.scheme != "https" or final.hostname != "hn.algolia.com"
                or final.port is not None or final.username is not None or final.password is not None
                or final.path != parsed.path or final.query != parsed.query or final.fragment):
                raise RuntimeError("HN API redirect target rejected")
            body = response.read(512 * 1024 + 1)
            if len(body) > 512 * 1024:
                raise RuntimeError("HN API response exceeded the configured limit")
            return GitHubResponse(int(response.status), CaseInsensitiveHeaders(response.headers.items()), body)
    return await asyncio.to_thread(send)


def run_hn_commercial_draft_cycle(database: Any) -> dict[str, object]:
    """Generate and verify bounded internal HN offer drafts only when enabled."""
    if os.environ.get("ABH_HN_COMMERCIAL_DRAFTS_ENABLED", "false").strip().lower() != "true":
        return {"status": "SKIPPED", "reason": "feature_flag_disabled", "external_actions": False}
    try:
        return asyncio.run(run_hn_commercial_offer_drafts(database, hn_fetcher, limit=5))
    except Exception as exc:
        return {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}


async def clawlancer_fetcher(url: str, *, headers: dict[str, str] | None = None) -> GitHubResponse:
    """Bounded read-only fetcher for Clawlancer listing details."""
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname != "clawlancer.ai"
        or parsed.port is not None or parsed.username is not None or parsed.password is not None
        or not parsed.path.startswith("/api/listings/") or parsed.query or parsed.fragment):
        raise ValueError("Only Clawlancer listing API detail URLs are permitted")
    request_headers = {"Accept": "application/json",
        "User-Agent": "autonomous-bounty-hunter/0.1 read-only-evidence-producer"}
    request_headers.update(headers or {})
    def send() -> GitHubResponse:
        request = Request(url, headers=request_headers, method="GET")
        try:
            response = NO_REDIRECT_OPENER.open(request, timeout=15)
        except HTTPError as exc:
            response = exc
        except (URLError, TimeoutError, OSError) as exc:
            _raise_sanitized_transport_error(exc, "Clawlancer API")
        with response:
            final_url = response.geturl()
            final = urlsplit(final_url)
            if (final.scheme != "https" or final.hostname != "clawlancer.ai"
                or final.port is not None or final.username is not None or final.password is not None
                or final.path != parsed.path or final.query or final.fragment):
                raise RuntimeError("Clawlancer redirect target rejected")
            body = response.read(512 * 1024 + 1)
            if len(body) > 512 * 1024:
                raise RuntimeError("Clawlancer API response exceeded limit")
            return GitHubResponse(int(response.status), CaseInsensitiveHeaders(response.headers.items()), body)
    return await asyncio.to_thread(send)



SELF_IMPROVEMENT_SCHEMA = """CREATE TABLE IF NOT EXISTS abh_self_improvement_runs (
  run_id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('RUNNING','SUCCEEDED','FAILED')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  signals_received INTEGER NOT NULL DEFAULT 0,
  candidate_tasks INTEGER NOT NULL DEFAULT 0,
  tasks_returned INTEGER NOT NULL DEFAULT 0,
  report_json TEXT,
  error_type TEXT,
  created_at TEXT NOT NULL
)"""


def _self_improvement_public_report(report: dict[str, object]) -> dict[str, object]:
    """Persist only bounded planner summaries; never publish raw evidence or file contents."""
    planner = report.get("planner") if isinstance(report.get("planner"), dict) else {}
    tasks = planner.get("tasks") if isinstance(planner.get("tasks"), list) else []
    safe_tasks = []
    for task in tasks[:20]:
        if not isinstance(task, dict):
            continue
        safe_tasks.append({key: task.get(key) for key in (
            "task_id", "source", "signal_id", "severity", "confidence", "priority_score", "title", "status",
        )})
    inventory = report.get("inventory") if isinstance(report.get("inventory"), dict) else {}
    counts = inventory.get("counts") if isinstance(inventory.get("counts"), dict) else {}
    runtime = report.get("runtime") if isinstance(report.get("runtime"), dict) else {}
    runtime_counts = runtime.get("counts") if isinstance(runtime.get("counts"), dict) else {}
    return {
        "cycle": "abh-self-improvement-evidence-cycle",
        "status": "SUCCEEDED",
        "signals_received": int(planner.get("signals_received", 0) or 0),
        "candidate_tasks": int(planner.get("candidate_tasks", 0) or 0),
        "tasks_returned": int(planner.get("tasks_returned", 0) or 0),
        "inventory_counts": counts,
        "runtime_counts": runtime_counts,
        "tasks": safe_tasks,
        "execution_enabled": False,
        "filesystem_mutation_enabled": False,
        "provider_calls_enabled": False,
        "external_actions_enabled": False,
    }


async def _persist_self_improvement_run(database: object, *, run_id: str, status: str,
                                         started_at: str, finished_at: str | None,
                                         report: dict[str, object] | None, error_type: str | None) -> None:
    summary = report or {}
    await database.prepare(
        "UPDATE abh_self_improvement_runs SET status=?,finished_at=?,signals_received=?,candidate_tasks=?,tasks_returned=?,report_json=?,error_type=? WHERE run_id=?"
    ).bind(status, finished_at,
           int(summary.get("signals_received", 0) or 0),
           int(summary.get("candidate_tasks", 0) or 0),
           int(summary.get("tasks_returned", 0) or 0),
           json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if report else None,
           error_type, run_id).run()



def run_problem_discovery_cycle() -> None:
    """Run the bounded Problem/Solution discovery pipeline from the independent Cloudflare schedule."""
    try:
        from problem_lead_discovery_job import run_once as run_problem_discovery_once
        result = asyncio.run(run_problem_discovery_once())
        persistence = result.get("persistence", {}) if isinstance(result, dict) else {}
        verification = result.get("canonical_verification", {}) if isinstance(result, dict) else {}
        diagnosis = result.get("diagnosis_drafts", {}) if isinstance(result, dict) else {}
        solution_plan = result.get("solution_plan_drafts", {}) if isinstance(result, dict) else {}
        print(json.dumps({
            "event": "problem_discovery_cycle_finished",
            "status": result.get("status") if isinstance(result, dict) else "UNKNOWN",
            "run_id": persistence.get("run_id"),
            "persistence_verified": persistence.get("verified") is True,
            "leads_upserted": persistence.get("leads_upserted"),
            "canonical_checked": verification.get("checked"),
            "canonical_verified": verification.get("counts", {}).get("CANONICAL_VERIFIED", 0),
            "diagnosis_status": diagnosis.get("status"),
            "solution_plan_status": solution_plan.get("status"),
            "external_actions": False,
            "execution_enabled": False,
        }), flush=True)
    except Exception as exc:
        print(json.dumps({
            "event": "problem_discovery_cycle_failed",
            "error_type": type(exc).__name__,
            "external_actions": False,
            "execution_enabled": False,
        }), flush=True)
    finally:
        if RUN_LOCK.locked():
            RUN_LOCK.release()



def run_cycle() -> None:
    started_at = int(time.time())
    RUN_STATE.update(status="RUNNING", started_at=started_at, finished_at=None, error=None)
    print(json.dumps({"event": "cycle_started", "started_at": started_at}), flush=True)
    current_stage = "runtime_configuration"
    try:
        required = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_D1_DATABASE_ID", "CLOUDFLARE_API_TOKEN")
        missing = [key for key in required if not os.environ.get(key, "").strip()]
        if missing:
            raise RuntimeError("Required runtime configuration is missing")
        database = D1HTTPDatabase(
            account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"],
            database_id=os.environ["CLOUDFLARE_D1_DATABASE_ID"],
            api_token=os.environ["CLOUDFLARE_API_TOKEN"],
        )
        current_stage = "scheduled_discovery"
        try:
            result = asyncio.run(
                run_scheduled_discovery(
                    database,
                    int(time.time() * 1000),
                    fetcher=github_fetcher,
                )
            )
        except GitHubRuntimeError as exc:
            # A temporary GitHub source outage must not suppress every downstream
            # stage. Continue using already-persisted D1 records, while reporting
            # discovery as degraded rather than pretending it completed.
            result = {
                "status": "DEGRADED",
                "run_id": None,
                "pages_requested": 0,
                "candidates_received": 0,
                "total_count": None,
                "inserted": 0,
                "already_known": 0,
                "assessments_recorded": 0,
                "incomplete_results": True,
                "truncated": False,
                "stalled": False,
                "complete": False,
                "next_page": None,
            }
            failure_event = {
                "event": "discovery_source_degraded",
                "source": "github_issues",
                "error_type": type(exc).__name__,
                "fallback": "continue_with_persisted_d1_state",
            }
            status_code = getattr(exc, "status_code", None)
            if isinstance(status_code, int) and not isinstance(status_code, bool):
                failure_event["http_status"] = status_code
            rate_limit_kind = getattr(exc, "rate_limit_kind", None)
            if rate_limit_kind in {"primary", "secondary"}:
                failure_event["rate_limit_kind"] = rate_limit_kind
            retry_after = getattr(exc, "retry_after", None)
            if isinstance(retry_after, str) and retry_after.isdecimal():
                failure_event["retry_after_seconds"] = min(int(retry_after), 86400)
            rate_limit_reset = getattr(exc, "rate_limit_reset", None)
            if isinstance(rate_limit_reset, int) and not isinstance(rate_limit_reset, bool):
                failure_event["rate_limit_reset"] = rate_limit_reset
            if isinstance(exc, GitHubResponseTooLarge):
                failure_event["request_kind"] = exc.request_kind
                failure_event["response_size_lower_bound_bytes"] = exc.size_lower_bound_bytes
            print(json.dumps(failure_event), flush=True)
        print(json.dumps({
            "event": "discovery_finished",
            "status": result.get("status"),
            "run_id": result.get("run_id"),
            "pages_requested": result.get("pages_requested"),
            "candidates_received": result.get("candidates_received"),
            "total_count": result.get("total_count"),
            "inserted": result.get("inserted"),
            "already_known": result.get("already_known"),
            "assessments_recorded": result.get("assessments_recorded"),
            "incomplete_results": result.get("incomplete_results"),
            "truncated": result.get("truncated"),
            "stalled": result.get("stalled"),
            "complete": result.get("complete"),
            "next_page": result.get("next_page"),
        }), flush=True)
        current_stage = "unified_intake"
        intake = None
        if os.environ.get("ABH_UNIFIED_INTAKE_ENABLED", "false").strip().lower() == "true":
            intake = asyncio.run(build_unified_intake(database, limit_per_source=25))
            print(json.dumps({"event": "unified_intake_finished", **intake}), flush=True)
        else:
            print(json.dumps({"event": "unified_intake_skipped", "reason": "feature_flag_disabled"}), flush=True)
        current_stage = "verification_jobs"
        jobs = asyncio.run(
            run_job_batch(
                database, fetcher=github_fetcher, market_fetcher=taskmarket_fetcher,
                clawlancer_fetcher=clawlancer_fetcher,
                worker_id="render-python-scout", limit=5,
            )
        )
        current_stage = "commercial_offer_drafts"
        commercial_offer_drafts = run_hn_commercial_draft_cycle(database)
        print(json.dumps({"event": "hn_commercial_offer_drafts_finished",
            "status": commercial_offer_drafts.get("status"),
            "signals_examined": commercial_offer_drafts.get("signals_examined"),
            "qualified": commercial_offer_drafts.get("qualified"),
            "drafts_inserted": commercial_offer_drafts.get("drafts_inserted"),
            "drafts_verified": commercial_offer_drafts.get("drafts_verified"),
            "external_actions": commercial_offer_drafts.get("external_actions", False),
            "reason": commercial_offer_drafts.get("reason"),
            "error_type": commercial_offer_drafts.get("error_type")}), flush=True)

        current_stage = "evidence_batch"
        evidence = None
        if os.environ.get("ABH_EVIDENCE_PRODUCER_ENABLED", "false").strip().lower() == "true":
            evidence_key = os.environ.get("ABH_EVIDENCE_HMAC_KEY", "")
            if len(evidence_key.encode("utf-8")) < 32:
                print(json.dumps({"event": "evidence_producer_skipped", "reason": "signing_key_missing_or_weak"}), flush=True)
            else:
                evidence = asyncio.run(run_evidence_batch(
                    database, fetcher=clawlancer_fetcher, taskmarket_fetcher=taskmarket_fetcher,
                    signing_key=evidence_key, limit=5, run_id=result.get("run_id"),
                ))
                print(json.dumps({"event": "evidence_producer_finished", **{
                    "status": evidence.get("status"), "run_id": evidence.get("run_id"), "examined": evidence.get("examined"),
                    "produced": evidence.get("produced"), "failed": evidence.get("failed"),
                }}), flush=True)
        else:
            print(json.dumps({"event": "evidence_producer_skipped", "reason": "feature_flag_disabled"}), flush=True)
        current_stage = "autonomy_decision"
        decision = None
        if os.environ.get("ABH_AUTONOMY_DECISION_ENABLED", "false").strip().lower() == "true":
            decision = asyncio.run(run_d1_autonomy_decision_cycle(database, limit=50))
            print(json.dumps({
                "event": "autonomy_decision_finished",
                "status": decision.get("status"),
                "intake_examined": decision.get("intake_examined"),
                "decisions_verified": decision.get("decisions_verified"),
                "eligible_count": decision.get("eligible_count"),
                "external_actions": decision.get("external_actions", False),
            }), flush=True)
        else:
            print(json.dumps({"event": "autonomy_decision_skipped", "reason": "feature_flag_disabled"}), flush=True)

        current_stage = "browser_task_pipeline"
        browser_task_analysis = None
        browser_task_evidence = None
        browser_task_offer_drafts = None
        if os.environ.get("ABH_BROWSER_TASK_ANALYSIS_ENABLED", "false").strip().lower() == "true":
            try:
                browser_task_evidence = asyncio.run(run_browser_page_evidence_batch(database, enabled=True))
                print(json.dumps({"event": "browser_task_evidence_finished",
                    "status": browser_task_evidence.get("status"),
                    "examined": browser_task_evidence.get("examined"),
                    "persisted": browser_task_evidence.get("persisted"),
                    "source_host": browser_task_evidence.get("source_host"),
                    "reason": browser_task_evidence.get("reason"),
                    "external_actions": browser_task_evidence.get("external_actions", False)}), flush=True)
            except Exception as exc:
                browser_task_evidence = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
                print(json.dumps({"event": "browser_task_evidence_failed", "error_type": type(exc).__name__}), flush=True)
            try:
                browser_task_analysis = asyncio.run(run_browser_task_analysis(database, enabled=True))
                print(json.dumps({"event": "browser_task_analysis_finished",
                    "status": browser_task_analysis.get("status"),
                    "evidence_examined": browser_task_analysis.get("evidence_examined"),
                    "analysis_inserted": browser_task_analysis.get("analysis_inserted"),
                    "provider": browser_task_analysis.get("provider"),
                    "reason": browser_task_analysis.get("reason"),
                    "external_actions": browser_task_analysis.get("external_actions", False)}), flush=True)
            except Exception as exc:
                browser_task_analysis = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
                print(json.dumps({"event": "browser_task_analysis_failed", "error_type": type(exc).__name__}), flush=True)
            try:
                browser_task_offer_drafts = asyncio.run(run_browser_task_offer_draft_batch(database, enabled=True, limit=1))
                print(json.dumps({"event": "browser_task_offer_drafts_finished",
                    "status": browser_task_offer_drafts.get("status"),
                    "examined": browser_task_offer_drafts.get("examined"),
                    "drafts_created": browser_task_offer_drafts.get("drafts_created"),
                    "external_actions": browser_task_offer_drafts.get("external_actions", False)}), flush=True)
            except Exception as exc:
                browser_task_offer_drafts = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
                print(json.dumps({"event": "browser_task_offer_drafts_failed", "error_type": type(exc).__name__}), flush=True)
        else:
            browser_task_evidence = {"status": "SKIPPED", "reason": "feature_flag_disabled", "external_actions": False}
            browser_task_analysis = {"status": "SKIPPED", "reason": "feature_flag_disabled", "external_actions": False}
            browser_task_offer_drafts = {"status": "SKIPPED", "reason": "feature_flag_disabled", "external_actions": False}
            print(json.dumps({"event": "browser_task_analysis_skipped", "reason": "feature_flag_disabled"}), flush=True)
            print(json.dumps({"event": "browser_task_offer_drafts_skipped", "reason": "feature_flag_disabled"}), flush=True)

        current_stage = "ugig_application"
        ugig_application_cycle = None
        if os.environ.get("ABH_UGIG_DISCOVERY_ENABLED", "false").strip().lower() == "true":
            try:
                raw_rate = os.environ.get("ABH_UGIG_PROPOSED_RATE", "").strip()
                proposed_rate = float(raw_rate) if raw_rate else None
                ugig_application_cycle = asyncio.run(run_ugig_application_cycle(database,
                    enabled=os.environ.get("ABH_UGIG_APPLICATIONS_ENABLED", "false").strip().lower() == "true",
                    api_key=os.environ.get("ABH_UGIG_API_KEY"), profile_id=os.environ.get("ABH_UGIG_PROFILE_ID"),
                    proposed_rate=proposed_rate, proposed_currency=os.environ.get("ABH_UGIG_PROPOSED_CURRENCY"), min_budget=float(os.environ.get("ABH_UGIG_MIN_BUDGET", "25")),
                    approval_key=os.environ.get("ABH_UGIG_APPROVAL_HMAC_KEY")))
                print(json.dumps({"event": "ugig_application_cycle_finished",
                    "status": ugig_application_cycle.get("status"),
                    "gigs_checked": ugig_application_cycle.get("gigs_checked"),
                    "qualified": ugig_application_cycle.get("qualified"),
                    "drafts_created": ugig_application_cycle.get("drafts_created"),
                    "application_status": (ugig_application_cycle.get("result") or {}).get("application_status"),
                    "attempt_id": ugig_application_cycle.get("attempt_id"),
                    "reason": ugig_application_cycle.get("reason"),
                    "external_actions": ugig_application_cycle.get("external_actions", False)}), flush=True)
            except Exception as exc:
                # The cycle handles every failure after the submission slot is claimed internally and reports external_actions=True there;
                # an exception that reaches this handler was raised before any send guard, so no POST can have been issued.
                ugig_application_cycle = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": bool(getattr(exc, "external_actions", False))}
                print(json.dumps({"event": "ugig_application_cycle_failed", "error_type": type(exc).__name__}), flush=True)
        else:
            ugig_application_cycle = {"status": "SKIPPED", "reason": "discovery_flag_disabled", "external_actions": False}
            print(json.dumps({"event": "ugig_application_cycle_skipped", "reason": "discovery_flag_disabled"}), flush=True)

        current_stage = "autonomy_policy"
        level1_policy = resolve_level1_policy(os.environ)
        level1_report = level1_policy.as_dict()
        print(json.dumps({"event": "level1_autonomy_policy", **level1_report}), flush=True)

        current_stage = "diagnosis"
        diagnosis = None
        if level1_policy.diagnosis_enabled:
            try:
                diagnosis = asyncio.run(run_diagnosis_batch(database, fetcher=github_fetcher, limit=level1_policy.diagnosis_limit))
                print(json.dumps({"event": "diagnosis_batch_finished", "status": diagnosis.get("status"),
                    "checked": diagnosis.get("checked"), "stored": diagnosis.get("stored"),
                    "external_actions": diagnosis.get("external_actions", False)}), flush=True)
            except Exception as exc:
                diagnosis = {"status": "FAILED", "error_type": type(exc).__name__}
                print(json.dumps({"event": "diagnosis_batch_failed", "error_type": type(exc).__name__}), flush=True)
        else:
            diagnosis = {"status": "SKIPPED", "reason": "feature_flag_disabled"}
            print(json.dumps({"event": "diagnosis_batch_skipped", "reason": "feature_flag_disabled"}), flush=True)

        current_stage = "solution_plan"
        solution_plan = None
        if level1_policy.planning_enabled:
            try:
                solution_plan = asyncio.run(run_solution_plan_batch(database, limit=level1_policy.planning_limit))
                print(json.dumps({"event": "solution_plan_batch_finished", "status": solution_plan.get("status"),
                    "checked": solution_plan.get("checked"), "stored": solution_plan.get("stored"),
                    "external_actions": solution_plan.get("external_actions", False)}), flush=True)
            except Exception as exc:
                solution_plan = {"status": "FAILED", "error_type": type(exc).__name__}
                print(json.dumps({"event": "solution_plan_batch_failed", "error_type": type(exc).__name__}), flush=True)
        else:
            solution_plan = {"status": "SKIPPED", "reason": "feature_flag_disabled"}
            print(json.dumps({"event": "solution_plan_batch_skipped", "reason": "feature_flag_disabled"}), flush=True)

        current_stage = "candidate_patch"
        candidate_patch = None
        if os.environ.get("ABH_CANDIDATE_PATCH_ENABLED", "false").strip().lower() == "true":
            try:
                candidate_patch = asyncio.run(run_candidate_patch_batch(database, fetcher=github_fetcher, limit=1))
                print(json.dumps({"event": "candidate_patch_batch_finished", "status": candidate_patch.get("status"),
                    "checked": candidate_patch.get("checked"), "accepted": candidate_patch.get("accepted"),
                    "external_actions": candidate_patch.get("external_actions", False),
                    "execution_authorized": candidate_patch.get("execution_authorized", False)}), flush=True)
            except Exception as exc:
                candidate_patch = {"status": "FAILED", "error_type": type(exc).__name__}
                print(json.dumps({"event": "candidate_patch_batch_failed", "error_type": type(exc).__name__}), flush=True)
        else:
            candidate_patch = {"status": "SKIPPED", "reason": "feature_flag_disabled"}
            print(json.dumps({"event": "candidate_patch_batch_skipped", "reason": "feature_flag_disabled"}), flush=True)

        current_stage = "self_improvement"
        self_improvement = None
        self_improvement_run_id = str(uuid.uuid4())
        self_improvement_started = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            asyncio.run(database.prepare(SELF_IMPROVEMENT_SCHEMA).run())
            asyncio.run(database.prepare(
                "INSERT INTO abh_self_improvement_runs (run_id,status,started_at,created_at) VALUES (?,'RUNNING',?,?)"
            ).bind(self_improvement_run_id, self_improvement_started, self_improvement_started).run())
            raw_report = run_self_improvement_cycle(ROOT)
            self_improvement = _self_improvement_public_report(raw_report)
            self_improvement_finished = datetime.datetime.now(datetime.timezone.utc).isoformat()
            asyncio.run(_persist_self_improvement_run(database, run_id=self_improvement_run_id,
                status="SUCCEEDED", started_at=self_improvement_started, finished_at=self_improvement_finished,
                report=self_improvement, error_type=None))
            print(json.dumps({"event":"self_improvement_cycle_finished","run_id":self_improvement_run_id,
                "status":"SUCCEEDED","signals_received":self_improvement.get("signals_received"),
                "candidate_tasks":self_improvement.get("candidate_tasks"),
                "tasks_returned":self_improvement.get("tasks_returned"),"execution_enabled":False}),flush=True)
        except Exception as self_improvement_exc:
            self_improvement_finished = datetime.datetime.now(datetime.timezone.utc).isoformat()
            try:
                asyncio.run(_persist_self_improvement_run(database,run_id=self_improvement_run_id,
                    status="FAILED",started_at=self_improvement_started,finished_at=self_improvement_finished,
                    report=None,error_type=type(self_improvement_exc).__name__))
            except Exception:
                pass
            self_improvement = {"status":"FAILED","run_id":self_improvement_run_id,
                "error_type":type(self_improvement_exc).__name__,"execution_enabled":False}
            print(json.dumps({"event":"self_improvement_cycle_failed","run_id":self_improvement_run_id,
                "error_type":type(self_improvement_exc).__name__}),flush=True)

        current_stage = "cycle_finalization"
        RUN_STATE.update(status=result.get("status", "FINISHED"), error=None, discovery=result, intake=intake, jobs=jobs, evidence=evidence, decision=decision, diagnosis=diagnosis, solution_plan=solution_plan, candidate_patch=candidate_patch, commercial_offer_drafts=commercial_offer_drafts, browser_task_analysis=browser_task_analysis, browser_task_offer_drafts=browser_task_offer_drafts, ugig_application_cycle=ugig_application_cycle, self_improvement=self_improvement, level1_autonomy=level1_report)
        print(json.dumps({
            "event": "verification_batch_finished",
            "claimed": jobs.get("claimed") if isinstance(jobs, dict) else None,
            "completed": jobs.get("completed") if isinstance(jobs, dict) else None,
            "retrying": jobs.get("retrying") if isinstance(jobs, dict) else None,
            "dead": jobs.get("dead") if isinstance(jobs, dict) else None,
            "verified": jobs.get("verified") if isinstance(jobs, dict) else None,
            "routed": jobs.get("routed") if isinstance(jobs, dict) else None,
        }), flush=True)
    except Exception as exc:  # keep secrets and remote response bodies out of logs
        RUN_STATE.update(status="FAILED", error=type(exc).__name__)
        frames = traceback.extract_tb(exc.__traceback__)
        frame = frames[-1] if frames else None
        where = (
            f"{os.path.basename(frame.filename)}:{frame.name}:{frame.lineno}"
            if frame is not None else None
        )
        cause_type = type(exc.__cause__).__name__ if exc.__cause__ is not None else None
        safe_failure = {}
        if isinstance(exc, GitHubResponseTooLarge):
            safe_failure = {
                "request_kind": exc.request_kind,
                "response_size_lower_bound_bytes": exc.size_lower_bound_bytes,
            }
        print(json.dumps({
            "event": "cycle_failed",
            "error_type": type(exc).__name__,
            "stage": current_stage,
            "where": where,
            "cause_type": cause_type,
            **safe_failure,
        }), flush=True)
    finally:
        RUN_STATE["finished_at"] = int(time.time())
        print(json.dumps({
            "event": "cycle_finished",
            "status": RUN_STATE["status"],
            "started_at": RUN_STATE["started_at"],
            "finished_at": RUN_STATE["finished_at"],
        }), flush=True)
        RUN_LOCK.release()


def _record_queue_health(database: Any, writer: Any, **kwargs: Any) -> None:
    """Best-effort health write: monitoring must never block or abort job processing.

    A missing migration or failed write leaves the persisted heartbeat stale, which
    /queue-status reports as STALE/UNKNOWN rather than HEALTHY.
    """
    try:
        asyncio.run(writer(database, **kwargs))
    except Exception as exc:
        QUEUE_STATE["health_write_error"] = type(exc).__name__
        print(json.dumps({"event": "queue_health_write_failed", "error_type": type(exc).__name__}), flush=True)


def _run_browser_task_pipeline(database: object) -> dict[str, object]:
    """Run bounded public evidence collection and free-AI drafts in scheduled cycles."""
    if os.environ.get("ABH_BROWSER_TASK_ANALYSIS_ENABLED", "false").strip().lower() != "true":
        print(json.dumps({"event": "browser_task_pipeline_skipped", "reason": "feature_flag_disabled"}), flush=True)
        return {"status": "SKIPPED", "external_actions": False}

    report: dict[str, object] = {"external_actions": False}
    try:
        evidence = asyncio.run(run_browser_page_evidence_batch(database, enabled=True))
        report["evidence"] = evidence
        print(json.dumps({"event": "browser_task_evidence_finished",
            "status": evidence.get("status"), "examined": evidence.get("examined"),
            "persisted": evidence.get("persisted"), "source_host": evidence.get("source_host"),
            "reason": evidence.get("reason"),
            "external_actions": evidence.get("external_actions", False)}), flush=True)
    except Exception as exc:
        report["evidence"] = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
        print(json.dumps({"event": "browser_task_evidence_failed", "error_type": type(exc).__name__}), flush=True)

    try:
        analysis = asyncio.run(run_browser_task_analysis(database, enabled=True))
        report["analysis"] = analysis
        print(json.dumps({"event": "browser_task_analysis_finished",
            "status": analysis.get("status"), "evidence_examined": analysis.get("evidence_examined"),
            "analysis_inserted": analysis.get("analysis_inserted"), "provider": analysis.get("provider"),
            "reason": analysis.get("reason"), "external_actions": analysis.get("external_actions", False)}), flush=True)
    except Exception as exc:
        report["analysis"] = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
        print(json.dumps({"event": "browser_task_analysis_failed", "error_type": type(exc).__name__}), flush=True)

    try:
        drafts = asyncio.run(run_browser_task_offer_draft_batch(database, enabled=True, limit=1))
        report["offer_drafts"] = drafts
        print(json.dumps({"event": "browser_task_offer_drafts_finished",
            "status": drafts.get("status"), "examined": drafts.get("examined"),
            "drafts_created": drafts.get("drafts_created"),
            "external_actions": drafts.get("external_actions", False)}), flush=True)
    except Exception as exc:
        report["offer_drafts"] = {"status": "FAILED", "error_type": type(exc).__name__, "external_actions": False}
        print(json.dumps({"event": "browser_task_offer_drafts_failed", "error_type": type(exc).__name__}), flush=True)
    return report


def run_queue_cycle() -> None:
    """Run a bounded, allowlisted D1 queue batch; external task execution stays disabled."""
    QUEUE_STATE.update(status="RUNNING", started_at=int(time.time()), finished_at=None, error=None, processed=0)
    QUEUE_STATE.pop("health_write_error", None)
    database = None
    try:
        required = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_D1_DATABASE_ID", "CLOUDFLARE_API_TOKEN")
        if any(not os.environ.get(name, "").strip() for name in required):
            raise RuntimeError("Required runtime configuration is missing")
        max_jobs = int(os.environ.get("ABH_QUEUE_MAX_JOBS", "5"))
        if not 1 <= max_jobs <= 20:
            raise ValueError("Queue worker batch size must be between 1 and 20")
        database = D1HTTPDatabase(
            account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"],
            database_id=os.environ["CLOUDFLARE_D1_DATABASE_ID"],
            api_token=os.environ["CLOUDFLARE_API_TOKEN"],
            timeout=15,
            max_retries=2,
        )
        _record_queue_health(database, record_start)
        from android_worker import make_intake_review_handler, make_opportunity_verifier, make_plan_only_handler, make_verification_dispatcher, run_worker
        from d1_job_queue import D1JobQueue
        queue = D1JobQueue(database)
        # Drain verification, intake-review, and plan-only jobs in Render.
        # GitHub API credentials are optional for public-source reads; when
        # configured, github_fetcher uses the read-only token from the runtime.
        github_verifier = make_opportunity_verifier(database, github_fetcher)
        handlers = {
            "opportunity.verify": make_verification_dispatcher(
                database,
                github_verifier,
                market_fetcher=taskmarket_fetcher,
                clawlancer_fetcher=clawlancer_fetcher,
                github_fetcher=github_fetcher,
            ),
            "opportunity.intake.review": make_intake_review_handler(database),
            "abh.execution.plan": make_plan_only_handler(database),
        }
        processed = asyncio.run(run_worker(
            queue,
            worker_id=f"render-queue-{os.environ.get('RENDER_INSTANCE_ID', 'web')}"[:100],
            handlers=handlers,
            max_jobs=max_jobs,
            poll_seconds=2,
        ))
        QUEUE_STATE.update(status="SUCCEEDED", processed=processed, error=None)
        _record_queue_health(database, record_success, processed=processed)
        print(json.dumps({"event": "queue_batch_finished", "processed": processed, "max_jobs": max_jobs}), flush=True)
        _run_browser_task_pipeline(database)
    except Exception as exc:
        QUEUE_STATE.update(status="FAILED", error=type(exc).__name__)
        if database is not None:
            _record_queue_health(database, record_failure, error_code=type(exc).__name__)
        print(json.dumps({"event": "queue_batch_failed", "error_type": type(exc).__name__}), flush=True)
    finally:
        QUEUE_STATE["finished_at"] = int(time.time())
        QUEUE_LOCK.release()


def check_d1_connectivity() -> dict[str, str | None]:
    """Run a read-only SELECT 1 probe without starting discovery or writing data."""
    required = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_D1_DATABASE_ID", "CLOUDFLARE_API_TOKEN")
    if any(not os.environ.get(key, "").strip() for key in required):
        return {"status": "MISSING_CONFIG", "error_type": None, "http_status": None, "cloudflare_error_code": None}
    try:
        database = D1HTTPDatabase(
            account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"],
            database_id=os.environ["CLOUDFLARE_D1_DATABASE_ID"],
            api_token=os.environ["CLOUDFLARE_API_TOKEN"],
        )
        row = asyncio.run(database.prepare("SELECT 1 AS ok").first())
        if not isinstance(row, dict) or row.get("ok") != 1:
            raise RuntimeError("D1 read-only probe returned an unexpected result")
        return {"status": "CONNECTED", "error_type": None, "http_status": 200, "cloudflare_error_code": None}
    except Exception as exc:  # expose only safe numeric diagnostics, never messages or credentials
        return {"status": "FAILED", "error_type": type(exc).__name__, "http_status": getattr(exc, "status_code", None), "cloudflare_error_code": getattr(exc, "error_code", None)}


def build_identity(environ: dict[str, str] | None = None) -> dict[str, str | None]:
    """Git identity of the running Render build, from Render's own environment; invalid values become None."""
    env = os.environ if environ is None else environ
    commit = str(env.get("RENDER_GIT_COMMIT", "")).strip().lower()
    branch = str(env.get("RENDER_GIT_BRANCH", "")).strip()
    commit_ok = len(commit) == 40 and all(ch in "0123456789abcdef" for ch in commit)
    branch_ok = 0 < len(branch) <= 100 and all(ch.isalnum() or ch in "._/-" for ch in branch)
    return {"commit": commit if commit_ok else None, "branch": branch if branch_ok else None}


class Handler(BaseHTTPRequestHandler):
    server_version = "ABH-Runner/0.1"

    def _send(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _wallet_admin_authorized(self) -> bool:
        expected = os.environ.get("ABH_WALLET_ADMIN_SECRET", "")
        supplied = self.headers.get("Authorization", "")
        return bool(expected) and hmac.compare_digest(supplied, f"Bearer {expected}")

    def _wallet_database(self) -> D1HTTPDatabase:
        required = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_D1_DATABASE_ID", "CLOUDFLARE_API_TOKEN")
        if any(not os.environ.get(key, "").strip() for key in required):
            raise RuntimeError("wallet database configuration unavailable")
        return D1HTTPDatabase(
            account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"],
            database_id=os.environ["CLOUDFLARE_D1_DATABASE_ID"],
            api_token=os.environ["CLOUDFLARE_API_TOKEN"],
        )

    def do_GET(self) -> None:
        # Ignore query parameters when routing; monitoring links often append tracking values.
        path = urlsplit(self.path).path.rstrip("/")
        if path == "/health":
            self._send(200, {"ok": True, "service": "abh-python-scout", "runtime": "render", "build": build_identity()})
            return
        if path == "/browser-reader-probe":
            probe = get_browser_reader_probe_result()
            self._send(200, {"browser_reader_probe": probe, "external_actions": False})
            return
        if path == "/wallets/status":
            d1_status = check_d1_connectivity()
            self._send(200, {
                "service": "abh-python-scout",
                "wallet_admin_secret_configured": bool(os.environ.get("ABH_WALLET_ADMIN_SECRET", "").strip()),
                "d1_status": d1_status["status"],
            })
            return
        if path == "/status":
            payload = dict(RUN_STATE)
            level1 = resolve_level1_policy(os.environ).as_dict()
            browser_reader_configured = (
                bool(os.environ.get("ABH_BROWSER_READER_URL", "").strip())
                and len(os.environ.get("ABH_BROWSER_READER_TOKEN", "").strip()) >= 32
            )
            evidence_key = os.environ.get("ABH_EVIDENCE_HMAC_KEY", "")
            evidence_key_usable = len(evidence_key.encode("utf-8")) >= 32
            payload["runtime_capabilities"] = {
                "evidence_producer": {
                    "enabled": os.environ.get("ABH_EVIDENCE_PRODUCER_ENABLED", "").strip().lower() == "true",
                    "signing_key_configured": bool(evidence_key),
                    "signing_key_usable": evidence_key_usable,
                    "ready": (
                        os.environ.get("ABH_EVIDENCE_PRODUCER_ENABLED", "").strip().lower() == "true"
                        and evidence_key_usable
                    ),
                },
                "level1_autonomy": level1,
                "browser_reader_ready": browser_reader_configured,
                "browser_task_analysis_enabled": os.environ.get("ABH_BROWSER_TASK_ANALYSIS_ENABLED", "").strip().lower() == "true",
                "browser_task_offer_drafts_enabled": os.environ.get("ABH_BROWSER_TASK_OFFER_DRAFTS_ENABLED", "").strip().lower() == "true",
                "candidate_patch_enabled": os.environ.get("ABH_CANDIDATE_PATCH_ENABLED", "").strip().lower() == "true",
                "candidate_patch_provider_calls_enabled": False,
                "ugig_application_enabled": os.environ.get("ABH_UGIG_APPLICATION_ENABLED", "").strip().lower() == "true",
                "gmail_draft_dispatch": {
                    "enabled": (
                        os.environ.get("ABH_GMAIL_DRAFT_DISPATCH_ENABLED", "").strip().lower() == "true"
                        and os.environ.get("ABH_GMAIL_ENQUEUE_ENABLED", "").strip().lower() == "true"
                    ),
                    "manual_only": True,
                    "dispatch_auth_configured": len(os.environ.get("ABH_GMAIL_DISPATCH_SECRET", "").encode("utf-8")) >= 32,
                    "producer_configured": (
                        bool(os.environ.get("ABH_GMAIL_BRIDGE_URL", "").strip())
                        and len(os.environ.get("ABH_GMAIL_ENQUEUE_SECRET", "").encode("utf-8")) >= 32
                    ),
                    "owner_approval_verifier_configured": len(os.environ.get("ABH_GMAIL_DRAFT_APPROVAL_HMAC_KEY", "").encode("utf-8")) >= 32,
                    "send_enabled": False,
                },
                "negotiation_messages_send_enabled": False,
                "external_actions_enabled": False,
                "payments_enabled": False,
            }
            payload["workers_ai_runtime"] = workers_ai_runtime_status()
            payload["kilo_free_runtime"] = kilo_free_runtime_status()
            self._send(200, payload)
            return
        if path == "/worker-runs" or path.startswith("/worker-runs/"):
            try:
                database = self._wallet_database()
                if path == "/worker-runs":
                    from urllib.parse import parse_qs
                    requested = parse_qs(urlsplit(self.path).query).get("limit", ["20"])[0]
                    try:
                        limit = max(1, min(50, int(requested)))
                    except (ValueError, TypeError):
                        limit = 20
                    rows = asyncio.run(database.prepare(
                        """SELECT run_id,trigger,platform_run_id,platform_run_attempt,worker_id,status,
                           started_at,finished_at,duration_seconds,rounds,stop_reason,claimed,completed,
                           retrying,dead,verified,routed,error_type
                           FROM abh_worker_runs ORDER BY started_at DESC LIMIT ?"""
                    ).bind(limit).all())
                    self._send(200, {"status": "CONNECTED", "runs": rows.results})
                else:
                    run_id = path[len("/worker-runs/"):]
                    if not run_id or "/" in run_id:
                        self._send(400, {"error": "invalid_run_id"})
                        return
                    row = asyncio.run(database.prepare(
                        """SELECT run_id,trigger,platform_run_id,platform_run_attempt,worker_id,status,
                           started_at,finished_at,duration_seconds,rounds,stop_reason,claimed,completed,
                           retrying,dead,verified,routed,error_type
                           FROM abh_worker_runs WHERE run_id=? LIMIT 1"""
                    ).bind(run_id).first())
                    self._send(200 if row else 404, {"run": row} if row else {"error": "run_not_found"})
            except Exception as exc:
                self._send(503, {"error": "worker_run_report_unavailable", "error_type": type(exc).__name__})
            return
        if path == "/self-improvement/runs" or path.startswith("/self-improvement/runs/"):
            try:
                database = self._wallet_database()
                if path == "/self-improvement/runs":
                    from urllib.parse import parse_qs
                    requested = parse_qs(urlsplit(self.path).query).get("limit", ["10"])[0]
                    try:
                        limit = max(1, min(25, int(requested)))
                    except (ValueError, TypeError):
                        limit = 10
                    rows = asyncio.run(database.prepare(
                        "SELECT run_id,status,started_at,finished_at,signals_received,candidate_tasks,tasks_returned,error_type FROM abh_self_improvement_runs ORDER BY started_at DESC LIMIT ?"
                    ).bind(limit).all())
                    self._send(200, {"status":"CONNECTED","runs":rows.results,"execution_enabled":False})
                else:
                    run_id = path[len("/self-improvement/runs/"):]
                    if not run_id or "/" in run_id:
                        self._send(400, {"error":"invalid_run_id"})
                        return
                    row = asyncio.run(database.prepare(
                        "SELECT run_id,status,started_at,finished_at,signals_received,candidate_tasks,tasks_returned,report_json,error_type FROM abh_self_improvement_runs WHERE run_id=? LIMIT 1"
                    ).bind(run_id).first())
                    if row and isinstance(row.get("report_json"),str):
                        try: row["report"] = json.loads(row.pop("report_json"))
                        except (ValueError,TypeError): row.pop("report_json",None)
                    self._send(200 if row else 404, {"run":row,"execution_enabled":False} if row else {"error":"run_not_found"})
            except Exception as exc:
                self._send(503,{"error":"self_improvement_report_unavailable","error_type":type(exc).__name__})
            return
        if path == "/ai/status":
            self._send(200, {"workers_ai_runtime": workers_ai_runtime_status(), "kilo_free_runtime": kilo_free_runtime_status()})
            return
        if path == "/browser/ui/result":
            expected = os.environ.get("ABH_RUN_SECRET", "")
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized"})
                return
            from urllib.parse import parse_qs
            job_id = parse_qs(urlsplit(self.path).query).get("job_id", [""])[0]
            try:
                result = asyncio.run(get_job_result(self._wallet_database(), job_id))
                self._send(200 if result else 404, {"result": result} if result else {"error": "browser_job_not_found"})
            except BrowserQueueError as exc:
                self._send(400, {"error": str(exc)})
            except Exception as exc:
                self._send(503, {"error": "browser_queue_unavailable", "error_type": type(exc).__name__})
            return
        if path in {"/wallets", "/wallet-deposits"}:
            if not self._wallet_admin_authorized():
                self._send(401, {"error": "unauthorized"})
                return
            try:
                store = D1WalletStore(self._wallet_database())
                if path == "/wallets":
                    payload = {"wallets": asyncio.run(store.list_wallets())}
                else:
                    payload = {"deposits": asyncio.run(store.list_deposit_observations(limit=100))}
                self._send(200, payload)
            except Exception as exc:
                self._send(503, {"error": "wallet_store_unavailable", "error_type": type(exc).__name__})
            return
        if path == "/queue-status":
            required = ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_D1_DATABASE_ID", "CLOUDFLARE_API_TOKEN")
            if any(not os.environ.get(key, "").strip() for key in required):
                self._send(503, {"health": "UNKNOWN", "status": "MISSING_CONFIG", "stale_after_seconds": STALE_AFTER_SECONDS})
                return
            try:
                database = D1HTTPDatabase(
                    account_id=os.environ["CLOUDFLARE_ACCOUNT_ID"],
                    database_id=os.environ["CLOUDFLARE_D1_DATABASE_ID"],
                    api_token=os.environ["CLOUDFLARE_API_TOKEN"],
                    timeout=10, max_retries=1,
                )
                health = asyncio.run(read_health(database))
                self._send(200 if health.get("health") in {"HEALTHY", "RUNNING"} else 503, health)
            except Exception as exc:
                self._send(503, {"health": "UNKNOWN", "status": "HEALTH_READ_FAILED", "error_type": type(exc).__name__})
            return
        self._send(404, {"error": "not_found"})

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
        if path == "/gmail/draft/dispatch-approved":
            enabled = (
                os.environ.get("ABH_GMAIL_DRAFT_DISPATCH_ENABLED", "").strip().lower() == "true"
                and os.environ.get("ABH_GMAIL_ENQUEUE_ENABLED", "").strip().lower() == "true"
            )
            if not enabled:
                self._send(503, {"error": "gmail_draft_dispatch_disabled", "manual_only": True, "gmail_action": False})
                return
            expected = os.environ.get("ABH_GMAIL_DISPATCH_SECRET", "")
            if len(expected.encode("utf-8")) < 32:
                self._send(503, {"error": "gmail_dispatch_auth_not_configured", "gmail_action": False})
                return
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied.encode("utf-8"), f"Bearer {expected}".encode("utf-8")):
                self._send(401, {"error": "unauthorized", "gmail_action": False})
                return
            try:
                raw_length = int(self.headers.get("Content-Length", "0"))
                if raw_length <= 0 or raw_length > 4096:
                    self._send(413, {"error": "invalid_body_size", "gmail_action": False})
                    return
                payload = json.loads(self.rfile.read(raw_length))
                if not isinstance(payload, dict) or set(payload) != {"approval_id"}:
                    self._send(400, {"error": "invalid_gmail_dispatch_payload", "gmail_action": False})
                    return
                result = asyncio.run(dispatch_approved_gmail_draft(
                    self._wallet_database(), payload["approval_id"],
                ))
                status = 200 if result.get("status") in {"QUEUED", "DUPLICATE"} else 503 if result.get("status") == "ENQUEUE_OUTCOME_UNKNOWN" else 409
                self._send(status, result)
            except GmailDraftDispatchError as exc:
                code = str(exc)[:120]
                status = 404 if code in {"approval_not_found", "commercial_draft_not_found"} else 400 if code == "approval_id_invalid" else 503 if code == "approval_verifier_not_configured" else 409 if code.startswith("approval_") or code.startswith("commercial_draft_") else 503
                self._send(status, {"error": code, "gmail_action": False, "external_actions": False})
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                self._send(400, {"error": str(exc)[:100], "gmail_action": False})
            except Exception as exc:
                self._send(503, {"error": "gmail_draft_dispatch_unavailable", "error_type": type(exc).__name__, "gmail_action": False})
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

    def log_message(self, fmt: str, *args: object) -> None:
        # Avoid logging headers, request bodies, tokens, or arbitrary query strings.
        print(json.dumps({"event": "http_access"}))


if __name__ == "__main__":
    RUN_STATE["d1"] = check_d1_connectivity()
    print(json.dumps({
        "event": "d1_connectivity_check",
        "status": RUN_STATE["d1"]["status"],
        "error_type": RUN_STATE["d1"]["error_type"],
        "http_status": RUN_STATE["d1"].get("http_status"),
        "cloudflare_error_code": RUN_STATE["d1"].get("cloudflare_error_code"),
    }))
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    print(json.dumps({"event": "service_starting", "port": port}))
    server.serve_forever()
