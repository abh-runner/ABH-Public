"""Durable objective-plan intake and checkpoint storage, reusing SQLiteJobQueue.

This module persists plans and step checkpoints but deliberately does not dispatch
execution. A queue worker must enforce capability and approval policies separately.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .job_queue import SQLiteJobQueue
from .objective_planner import compile_objective
from .evidence_ledger import EvidenceLedger
from .public_web_browser import enqueue_public_web_job
from .opportunity_qualification import (qualification_input_from_payload, evaluate_qualification, assessment_to_dict, unverified_clue_packets_to_payload)
from .opportunity_candidate_pipeline import collect_public_candidates, refresh_candidate_read_status, list_candidates, get_candidate_qualification_clues
from .skill_registry import SkillRegistry
from .objective_browser_worker import enqueue_browser_ai_job
from .models import Money, RiskClass, WorkItem, WorkState
from .state_machine import transition_work_item

_ALLOWED_STEP_STATUS = {"PENDING", "IN_PROGRESS", "COMPLETED", "BLOCKED"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _safe_checkpoint_note(note: str | None) -> str | None:
    if note is None:
        return None
    if not isinstance(note, str) or len(note) > 500:
        raise ValueError("checkpoint_note_invalid")
    if re.search(r"(?i)(api[_-]?key|password|secret|bearer|cookie)\s*[:=]", note):
        raise ValueError("checkpoint_note_may_contain_secret")
    return note


class ObjectiveRuntimeStore:
    """Store objective plans beside queue records in the same SQLite database."""

    def __init__(self, database: str | Path, *, queue: SQLiteJobQueue | None = None):
        self.queue = queue or SQLiteJobQueue(database)
        self._owns_queue = queue is None
        self.connection = self.queue.connection
        self.evidence = EvidenceLedger(self.connection)
        self.skills = SkillRegistry(self.connection)
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS objective_plans (
                task_id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL UNIQUE,
                objective TEXT NOT NULL,
                plan_json TEXT NOT NULL,
                work_state TEXT NOT NULL,
                checkpoints_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS opportunity_qualification_results (
                task_id TEXT NOT NULL,
                candidate_id TEXT NOT NULL,
                job_id TEXT NOT NULL UNIQUE,
                assessment_json TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                PRIMARY KEY(task_id, candidate_id)
            );
        """)

    def submit_objective(self, objective: str, *, acceptance_criteria: list[str] | None = None,
                         available_capabilities: list[str] | None = None,
                         budget_seconds: int = 1800, max_steps: int = 6) -> dict[str, Any]:
        plan = compile_objective(
            objective, acceptance_criteria=acceptance_criteria,
            available_capabilities=available_capabilities,
            budget_seconds=budget_seconds, max_steps=max_steps,
        )
        task_id = plan["task_id"]
        payload = {"task_id": task_id, "plan_schema_version": plan["schema_version"],
                   "objective": objective, "plan": plan}
        queued = self.queue.enqueue("objective.plan", payload, idempotency_key=task_id)
        now = _now()
        checkpoints = {step["step_id"]: {"status": "PENDING", "note": None, "updated_at": now}
                      for step in plan["steps"]}
        initial_state = WorkState.DRAFT
        if plan["acceptance_criteria"]:
            work = WorkItem(task_id=task_id, opportunity_id="objective:" + task_id,
                title=objective[:250], state=initial_state, risk_class=RiskClass.MEDIUM,
                created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
                acceptance_criteria=tuple(plan["acceptance_criteria"]),
                budget_limit=Money(0, "USD"))
            work, _ = transition_work_item(work, WorkState.READY, actor="objective-runtime",
                reason="bounded objective plan accepted into durable queue",
                occurred_at=datetime.now(timezone.utc))
            work, _ = transition_work_item(work, WorkState.PLANNED, actor="objective-runtime",
                reason="plan and durable queue record created",
                occurred_at=datetime.now(timezone.utc))
            work_state = work.state.value
        else:
            work_state = WorkState.DRAFT.value
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.connection.execute("""
                INSERT OR IGNORE INTO objective_plans
                (task_id,job_id,objective,plan_json,work_state,checkpoints_json,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?)
            """, (task_id, queued.job.job_id, objective,
                  json.dumps(plan, ensure_ascii=False, sort_keys=True),
                  work_state, json.dumps(checkpoints, sort_keys=True), now, now))
            row = self.connection.execute("SELECT * FROM objective_plans WHERE task_id=?", (task_id,)).fetchone()
            if row["job_id"] != queued.job.job_id:
                raise RuntimeError("objective_idempotency_conflict")
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise
        return {"plan": plan, "job_id": queued.job.job_id, "queue_status": queued.job.status,
                "created": queued.created, "work_state": work_state,
                "checkpoints": checkpoints}

    def process_one_plan_job(self, *, worker_id: str = "objective-planner") -> dict[str, Any] | None:
        """Validate the durable objective-plan record and complete one plan queue job."""
        job = self.queue.claim(worker_id, lease_seconds=120, job_type="objective.plan")
        if job is None:
            return None
        payload = job.payload
        task_id = str(payload.get("task_id", ""))
        row = self.connection.execute("SELECT * FROM objective_plans WHERE task_id=?", (task_id,)).fetchone()
        if row is None or row["job_id"] != job.job_id:
            status = self.queue.fail(job.job_id, worker_id, job.lease_token,
                error_code="objective_plan_record_mismatch", retryable=False)
            return {"job_id": job.job_id, "task_id": task_id, "status": status,
                    "error_code": "objective_plan_record_mismatch"}
        persisted_plan = json.loads(row["plan_json"])
        queued_plan = payload.get("plan")
        if json.dumps(persisted_plan, sort_keys=True, ensure_ascii=False) != json.dumps(
            queued_plan, sort_keys=True, ensure_ascii=False
        ):
            status = self.queue.fail(job.job_id, worker_id, job.lease_token,
                error_code="objective_plan_payload_mismatch", retryable=False)
            return {"job_id": job.job_id, "task_id": task_id, "status": status,
                    "error_code": "objective_plan_payload_mismatch"}
        self.queue.complete(job.job_id, worker_id, job.lease_token)
        return {"job_id": job.job_id, "task_id": task_id, "status": "COMPLETED",
                "plan_schema_version": persisted_plan["schema_version"]}

    def save_reusable_skill(self, **skill: Any) -> dict[str, Any]:
        return self.skills.save_skill(**skill)

    def list_reusable_skills(self, *, tag: str | None = None,
                             include_stale: bool = False) -> list[dict[str, Any]]:
        return self.skills.list_skills(tag=tag, include_stale=include_stale)

    def record_skill_outcome(self, **outcome: Any) -> dict[str, Any]:
        return self.skills.record_outcome(**outcome)

    def summarize_skill_outcomes(self, skill_id: str) -> dict[str, Any]:
        return self.skills.summarize_outcomes(skill_id)

    def collect_opportunity_candidates(self, task_id: str, search_result: Mapping[str, Any],
                                         *, max_candidates: int = 5) -> list[dict[str, Any]]:
        """Persist search-result leads and enqueue bounded public source reads."""
        return collect_public_candidates(self, task_id=task_id, search_result=search_result,
                                         max_candidates=max_candidates)

    def process_one_candidate_source_read(self, *, worker_id: str, browser: Any) -> dict[str, Any] | None:
        """Run one queued public read, then refresh the matching candidate record."""
        from .public_web_browser import process_one_public_web_job
        result = process_one_public_web_job(self.queue, worker_id=worker_id, browser=browser)
        if result is None:
            return None
        row = self.connection.execute("""
            SELECT task_id,candidate_id FROM opportunity_candidates WHERE read_job_id=?
        """, (result["job_id"],)).fetchone()
        if row is not None:
            candidate = self.refresh_opportunity_candidate(row["task_id"], row["candidate_id"])
            result["candidate"] = candidate
        return result

    def refresh_opportunity_candidate(self, task_id: str, candidate_id: str) -> dict[str, Any]:
        return refresh_candidate_read_status(self, task_id=task_id, candidate_id=candidate_id)

    def list_opportunity_candidates(self, task_id: str) -> list[dict[str, Any]]:
        self.get_task(task_id)
        return list_candidates(self, task_id=task_id)

    def get_opportunity_qualification_clues(self, task_id: str, candidate_id: str) -> list[dict[str, Any]]:
        """Return read-derived clue packets; findings are explicitly unverified."""
        self.get_task(task_id)
        return get_candidate_qualification_clues(self, task_id=task_id, candidate_id=candidate_id)

    def enqueue_opportunity_qualification(self, task_id: str, candidate_id: str,
                                            payload: Mapping[str, Any]) -> dict[str, Any]:
        """Queue a structured candidate for deterministic P1 eligibility/economic checks."""
        self.get_task(task_id)
        if not isinstance(candidate_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", candidate_id):
            raise ValueError("candidate_id_invalid")
        if not isinstance(payload, Mapping):
            raise TypeError("qualification_payload_must_be_mapping")
        # Parse before queueing so malformed/unsafe inputs fail at intake.
        qualification_input_from_payload(dict(payload))
        idempotency_key = "qualify:" + task_id + ":" + candidate_id
        queued = self.queue.enqueue("objective.opportunity_qualification",
            {"task_id": task_id, "candidate_id": candidate_id, "qualification": dict(payload)},
            idempotency_key=idempotency_key)
        return {"job_id": queued.job.job_id, "status": queued.job.status, "created": queued.created}

    def enqueue_candidate_clue_qualification(self, task_id: str, candidate_id: str,
                                              *, country_code: str | None = None) -> dict[str, Any]:
        """Queue a conservative qualification assessment from read-derived clues.

        This path intentionally produces BLOCKED_EVIDENCE until a separate
        primary-source verifier supplies reviewed facts; extracted text cannot
        be treated as proof of eligibility, availability, payout or reward.
        """
        clues = self.get_opportunity_qualification_clues(task_id, candidate_id)
        payload = unverified_clue_packets_to_payload(
            country_code=country_code, clue_packets=clues,
        )
        return self.enqueue_opportunity_qualification(task_id, candidate_id, payload)

    def process_one_opportunity_qualification(self, *, worker_id: str = "qualification-worker") -> dict[str, Any] | None:
        job = self.queue.claim(worker_id, lease_seconds=120,
            job_type="objective.opportunity_qualification")
        if job is None:
            return None
        payload = job.payload
        task_id = str(payload.get("task_id", ""))
        candidate_id = str(payload.get("candidate_id", ""))
        try:
            facts = qualification_input_from_payload(payload.get("qualification", {}))
            assessment = assessment_to_dict(evaluate_qualification(facts))
            observed = _now()
            self.connection.execute("""
                INSERT OR REPLACE INTO opportunity_qualification_results
                (task_id,candidate_id,job_id,assessment_json,observed_at)
                VALUES(?,?,?,?,?)
            """, (task_id, candidate_id, job.job_id, json.dumps(assessment, sort_keys=True), observed))
            self.connection.commit()
            self.queue.complete(job.job_id, worker_id, job.lease_token)
            return {"task_id": task_id, "candidate_id": candidate_id, "job_id": job.job_id,
                    "status": "COMPLETED", "decision": assessment["decision"],
                    "human_handoff_required": assessment["human_handoff_required"]}
        except Exception:
            self.connection.rollback()
            self.queue.fail(job.job_id, worker_id, job.lease_token,
                error_code="qualification_assessment_failed", retryable=False)
            return {"task_id": task_id, "candidate_id": candidate_id, "job_id": job.job_id,
                    "status": "DEAD", "error_code": "qualification_assessment_failed"}

    def get_opportunity_qualification(self, task_id: str, candidate_id: str) -> dict[str, Any] | None:
        row = self.connection.execute("""
            SELECT * FROM opportunity_qualification_results WHERE task_id=? AND candidate_id=?
        """, (task_id, candidate_id)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["assessment"] = json.loads(result.pop("assessment_json"))
        return result

    def get_task(self, task_id: str) -> dict[str, Any]:
        row = self.connection.execute("SELECT * FROM objective_plans WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError(task_id)
        job = self.queue.get(row["job_id"])
        return {"task_id": row["task_id"], "objective": row["objective"],
                "plan": json.loads(row["plan_json"]), "work_state": row["work_state"],
                "checkpoints": json.loads(row["checkpoints_json"]),
                "queue_job": {"job_id": job.job_id, "status": job.status,
                              "attempts": job.attempts, "last_error_code": job.last_error_code},
                "updated_at": row["updated_at"]}

    def checkpoint(self, task_id: str, step_id: str, *, status: str,
                   note: str | None = None) -> dict[str, Any]:
        if status not in _ALLOWED_STEP_STATUS:
            raise ValueError("checkpoint_status_invalid")
        note = _safe_checkpoint_note(note)
        now = _now()
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute("SELECT * FROM objective_plans WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise KeyError(task_id)
            plan = json.loads(row["plan_json"])
            valid_steps = {step["step_id"] for step in plan["steps"]}
            if step_id not in valid_steps:
                raise ValueError("step_id_unknown")
            checkpoints = json.loads(row["checkpoints_json"])
            old = checkpoints[step_id]["status"]
            if old == "COMPLETED" and status != "COMPLETED":
                raise ValueError("completed_checkpoint_is_terminal")
            if old == "BLOCKED" and status not in {"BLOCKED", "PENDING"}:
                raise ValueError("blocked_checkpoint_requires_reconciliation")
            allowed = {
                "PENDING": {"PENDING", "IN_PROGRESS", "BLOCKED"},
                "IN_PROGRESS": {"IN_PROGRESS", "COMPLETED", "BLOCKED"},
                "COMPLETED": {"COMPLETED"},
                "BLOCKED": {"BLOCKED", "PENDING"},
            }
            if status not in allowed[old]:
                raise ValueError("checkpoint_transition_invalid")
            current_step = next(step for step in plan["steps"] if step["step_id"] == step_id)
            if status == "IN_PROGRESS" and current_step["stage"] == "execute":
                raise ValueError("execution_disabled_by_plan_policy")
            step_index = plan["steps"].index(current_step)
            if status in {"IN_PROGRESS", "COMPLETED"} and step_index:
                previous = plan["steps"][step_index - 1]["step_id"]
                if checkpoints[previous]["status"] != "COMPLETED":
                    raise ValueError("previous_checkpoint_incomplete")
            checkpoints[step_id] = {"status": status, "note": note, "updated_at": now}
            self.connection.execute("""
                UPDATE objective_plans SET checkpoints_json=?,updated_at=?
                WHERE task_id=?
            """, (json.dumps(checkpoints, sort_keys=True), now, task_id))
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise
        return self.get_task(task_id)

    def enqueue_public_search(self, task_id: str, query: str) -> dict[str, Any]:
        self.get_task(task_id)
        return enqueue_public_web_job(self.queue, task_id=task_id, operation="search", query=query)

    def enqueue_public_read(self, task_id: str, url: str) -> dict[str, Any]:
        self.get_task(task_id)
        return enqueue_public_web_job(self.queue, task_id=task_id, operation="read", url=url)

    def enqueue_browser_ai(self, **request: Any) -> dict[str, Any]:
        task_id = request.get("task_id")
        self.get_task(task_id)
        return enqueue_browser_ai_job(self.queue, **request)

    def add_evidence(self, **record: Any) -> dict[str, Any]:
        """Append evidence using the current main EvidenceLedger contract.

        New evidence always starts UNVERIFIED. Legacy callers may pass an
        explicit UNVERIFIED marker, but cannot promote a record via this API.
        """
        from datetime import datetime, timezone

        values = dict(record)
        requested_status = values.pop("status", "UNVERIFIED")
        if requested_status not in (None, "UNVERIFIED"):
            raise ValueError("objective_evidence_must_start_unverified")
        notes = values.pop("notes", None)
        if "source_url" in values and "source_uri" not in values:
            values["source_uri"] = values.pop("source_url")
        observed_at = values.get("observed_at")
        if observed_at is None:
            values["observed_at"] = datetime.now(timezone.utc)
        elif isinstance(observed_at, str):
            parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ValueError("evidence_observed_at_must_be_timezone_aware")
            values["observed_at"] = parsed
        if notes:
            excerpt = values.get("excerpt", "")
            values["excerpt"] = (str(excerpt) + "\n" + str(notes)).strip() if excerpt else str(notes)
        try:
            result = self.evidence.add(**values)
            self.queue.connection.commit()
            return result
        except Exception:
            self.queue.connection.rollback()
            raise

    def list_evidence(self, task_id: str, *, claim: str | None = None) -> list[dict[str, Any]]:
        records = self.evidence.list_for_task(task_id)
        if claim is not None:
            records = [record for record in records if record.get("claim") == claim]
        return records

    def close(self) -> None:
        if self._owns_queue:
            self.queue.close()

    def __enter__(self) -> "ObjectiveRuntimeStore":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
