"""Queue-integrated, policy-gated browser AI session worker.

This adapter uses the existing SQLiteJobQueue and PlaywrightCDPWebSession
connector. It is AI-provider UI interaction, not general-purpose web browsing.
Execution requires explicit public-data, owner, free-tier, session, and terms
preflight flags. No login/CAPTCHA bypass or external action is performed.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from .job_queue import SQLiteJobQueue, Job
from .web_session_provider import invoke_web_session_provider, WebSessionProviderError
from .blocker_recovery import classify_blocker
from .playwright_web_session_connector import BrowserSessionError
from .safe_text import sanitize_evidence

MAX_PROMPT_CHARS = 8000
ALLOWED_PROVIDER_UI = {"claude_web", "gemini_web"}  # ChatGPT UI automation policy is blocked upstream.


class BrowserWorkerError(ValueError):
    """Safe, bounded browser worker error."""


def _validate_public_prompt(prompt: Any) -> str:
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
        raise BrowserWorkerError("prompt_invalid")
    patterns = (
        r"(?i)(api[_-]?key|password|passwd|secret|bearer|cookie)\s*[:=]",
        r"(?i)\b(?:sk-[a-z0-9]{16,}|ghp_[a-z0-9]{20,})\b",
    )
    if any(re.search(pattern, prompt) for pattern in patterns):
        raise BrowserWorkerError("prompt_secret_like_content")
    return prompt.strip()


def enqueue_browser_ai_job(
    queue: SQLiteJobQueue,
    *,
    task_id: str,
    provider: str,
    role: str,
    prompt: str,
    session_ready: bool,
    owner_approved: bool,
    free_usage_confirmed: bool,
    provider_terms_authorized: bool,
    data_class: str,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Create a queue job only after all explicit preflight facts are true."""
    if provider not in ALLOWED_PROVIDER_UI:
        raise BrowserWorkerError("provider_ui_not_allowlisted")
    if role not in {"planner", "researcher", "builder", "reviewer", "qa"}:
        raise BrowserWorkerError("role_not_allowlisted")
    if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", task_id):
        raise BrowserWorkerError("task_id_invalid")
    prompt = _validate_public_prompt(prompt)
    if data_class != "public":
        raise BrowserWorkerError("public_data_only")
    if not all(flag is True for flag in (
        session_ready, owner_approved, free_usage_confirmed, provider_terms_authorized
    )):
        raise BrowserWorkerError("browser_preflight_not_confirmed")
    key = idempotency_key or f"browser-ui:{task_id}:{hashlib.sha256(prompt.encode()).hexdigest()[:16]}"
    queued = queue.enqueue("objective.browser_ai", {
        "task_id": task_id, "provider": provider, "role": role,
        "prompt": prompt, "data_class": data_class,
        "session_ready": session_ready, "owner_approved": owner_approved,
        "free_usage_confirmed": free_usage_confirmed,
        "provider_terms_authorized": provider_terms_authorized,
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
    }, idempotency_key=key, max_attempts=2)
    return {"job_id": queued.job.job_id, "status": queued.job.status,
            "created": queued.created, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest()}


def _ensure_trace_table(queue: SQLiteJobQueue) -> None:
    queue.connection.executescript("""
        CREATE TABLE IF NOT EXISTS browser_worker_outputs (
            trace_id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            output_text TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS browser_worker_trace (
            trace_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL UNIQUE,
            task_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            role TEXT NOT NULL,
            status TEXT NOT NULL,
            blocker_code TEXT,
            prompt_sha256 TEXT NOT NULL,
            output_sha256 TEXT,
            created_at TEXT NOT NULL,
            completed_at TEXT,
            trace_json TEXT NOT NULL
        );
    """)


def process_one_browser_ai_job(
    queue: SQLiteJobQueue,
    *,
    worker_id: str,
    invoke_session: Any,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Claim and process one browser UI job; returns response only to caller."""
    _ensure_trace_table(queue)
    retention_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    queue.connection.execute("DELETE FROM browser_worker_outputs WHERE expires_at<=?", (retention_now.isoformat(),))
    queue.connection.commit()
    job = queue.claim(worker_id, now=now, lease_seconds=180, job_type="objective.browser_ai")
    if job is None:
        return None
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
    payload = job.payload
    trace_id = "trace-" + hashlib.sha256(job.job_id.encode()).hexdigest()[:20]
    prompt_hash = str(payload.get("prompt_sha256", ""))
    trace_steps = [{"step": "queue.claim", "status": "COMPLETED", "at": stamp}]
    if job.job_type != "objective.browser_ai":
        queue.fail(job.job_id, worker_id, job.lease_token, error_code="unsupported_job_type",
                   retryable=False, now=now)
        return {"job_id": job.job_id, "status": "DEAD", "error_code": "unsupported_job_type"}
    connector_failure_code: list[str] = []

    def guarded_connector(role: str, prompt: str) -> Mapping[str, Any]:
        try:
            return invoke_session(role, prompt)
        except BrowserSessionError as exc:
            # Preserve only the connector's fixed, sanitized error identifier.
            code = str(exc)
            if re.fullmatch(r"[a-z0-9_.-]{1,80}", code):
                connector_failure_code.append(code)
            raise RuntimeError("browser_connector_interrupted") from None

    try:
        result = invoke_web_session_provider(
            provider=payload.get("provider"), role=payload.get("role"),
            prompt=_validate_public_prompt(payload.get("prompt")),
            task_id=payload.get("task_id"),
            session_ready=payload.get("session_ready") is True,
            owner_approved=payload.get("owner_approved") is True,
            free_usage_confirmed=payload.get("free_usage_confirmed") is True,
            provider_terms_authorized=payload.get("provider_terms_authorized") is True,
            data_class=payload.get("data_class"),
            invoke_session=guarded_connector,
        )
        completed = datetime.now(timezone.utc).isoformat()
        safe_output = sanitize_evidence(result["text"], limit=20_000)
        output_hash = hashlib.sha256(safe_output.encode("utf-8")).hexdigest()
        trace_steps.extend([
            {"step": "preflight", "status": "COMPLETED", "at": stamp},
            {"step": "provider_ui_interaction", "status": "COMPLETED", "at": completed},
            {"step": "queue.complete", "status": "COMPLETED", "at": completed},
        ])
        queue.complete(job.job_id, worker_id, job.lease_token, now=now)
        queue.connection.execute("""
            INSERT OR REPLACE INTO browser_worker_trace
            (trace_id,job_id,task_id,provider,role,status,blocker_code,prompt_sha256,
             output_sha256,created_at,completed_at,trace_json)
            VALUES(?,?,?,?,?,'COMPLETED',NULL,?,?,?,?,?)
        """, (trace_id, job.job_id, result["task_id"], result["provider"], result["role"],
              result["prompt_sha256"], output_hash, stamp, completed,
              json.dumps(trace_steps, sort_keys=True)))
        queue.connection.execute("INSERT OR REPLACE INTO browser_worker_outputs (trace_id,task_id,output_text,created_at,expires_at) VALUES(?,?,?,?,?)", (trace_id, result["task_id"], safe_output, completed, (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()))
        queue.connection.commit()
        return {"job_id": job.job_id, "task_id": result["task_id"], "status": "COMPLETED",
                "provider": result["provider"], "role": result["role"], "text": safe_output,
                "prompt_sha256": result["prompt_sha256"], "output_sha256": output_hash,
                "trace_id": trace_id, "api_used": False, "external_actions_enabled": False}
    except Exception as exc:
        error_code = (connector_failure_code[0] if connector_failure_code else
            exc.args[0] if isinstance(exc, BrowserWorkerError) else (
                str(exc) if isinstance(exc, WebSessionProviderError) else "browser_worker_failure"
            ))
        decision = classify_blocker(error_code)
        retryable = decision.recoverable and job.attempts < job.max_attempts
        status = queue.fail(job.job_id, worker_id, job.lease_token,
            error_code=re.sub(r"[^a-z0-9_.-]", "_", error_code.lower())[:80] or "browser_error",
            retryable=retryable, retry_delay_seconds=120 if retryable else 0, now=now)
        completed = datetime.now(timezone.utc).isoformat()
        trace_steps.append({"step": "provider_ui_interaction", "status": "FAILED",
                            "blocker": decision.code, "at": completed})
        queue.connection.execute("""
            INSERT OR REPLACE INTO browser_worker_trace
            (trace_id,job_id,task_id,provider,role,status,blocker_code,prompt_sha256,
             output_sha256,created_at,completed_at,trace_json)
            VALUES(?,?,?,?,?,?,?, ?,NULL,?,?,?)
        """, (trace_id, job.job_id, str(payload.get("task_id", "")),
              str(payload.get("provider", "")), str(payload.get("role", "")),
              status, decision.code, prompt_hash, stamp, completed,
              json.dumps(trace_steps, sort_keys=True)))
        queue.connection.commit()
        return {"job_id": job.job_id, "status": status, "error_code": decision.code,
                "recoverable": decision.recoverable, "stop_required": decision.stop_required,
                "alternatives": decision.alternatives, "trace_id": trace_id}


def get_browser_worker_output(queue: SQLiteJobQueue, trace_id: str) -> dict[str, Any]:
    row = queue.connection.execute("SELECT trace_id,task_id,output_text,created_at,expires_at FROM browser_worker_outputs WHERE trace_id=?", (trace_id,)).fetchone()
    if row is None:
        raise KeyError(trace_id)
    return dict(row)


def get_browser_worker_trace(queue: SQLiteJobQueue, trace_id: str) -> dict[str, Any]:
    row = queue.connection.execute(
        "SELECT * FROM browser_worker_trace WHERE trace_id=?", (trace_id,)
    ).fetchone()
    if row is None:
        raise KeyError(trace_id)
    result = dict(row)
    result["trace"] = json.loads(result.pop("trace_json"))
    return result
