"""Persistent, fail-closed orchestration for bounded ABH self-improvement cycles.

The runtime owns durable state, task leases, checkpoints, cooldowns and evidence
gates. Builder, sandbox, independent reviewer and GitHub publisher are explicit
adapters: absent or invalid evidence blocks delivery. No paid model, secret
access, merge or deployment adapter is provided.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .proposal_package import build_proposal_packages
from .self_improvement import plan_improvements

MAX_EVIDENCE = 500
MAX_REPAIRS = 1
MAX_COOLDOWN_SECONDS = 86400
MAX_SCHEDULER_POLL_SECONDS = 30
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$", re.I)


class RuntimeErrorBase(RuntimeError):
    """Base exception for persistent self-improvement runtime."""


class RuntimeBlocked(RuntimeErrorBase):
    """A fail-closed policy or evidence gate blocked a task."""


def _now(value: datetime | None = None) -> datetime:
    result = value or datetime.now(timezone.utc)
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return result.astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _digest(value: str, field: str) -> str:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise RuntimeBlocked(f"{field}_digest_invalid")
    return value.lower()


def _candidate(value: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise RuntimeBlocked("builder_candidate_invalid")
    result = {}
    for key in ("branch", "commit_sha", "diff_sha256", "implementer_id", "workspace_ref"):
        item = value.get(key)
        if not isinstance(item, str) or not item.strip() or len(item) > 500:
            raise RuntimeBlocked(f"candidate_{key}_invalid")
        result[key] = item.strip()
    if not SHA_RE.fullmatch(result["commit_sha"]):
        raise RuntimeBlocked("candidate_commit_invalid")
    result["diff_sha256"] = _digest(result["diff_sha256"], "candidate_diff")
    branch = result["branch"]
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,150}", branch)
            or ".." in branch or "//" in branch or branch.endswith(("/", "."))
            or branch.endswith(".lock") or "@{" in branch
            or any(part in {"", ".", ".."} for part in branch.split("/"))):
        raise RuntimeBlocked("candidate_branch_invalid")
    if any(ord(char) < 32 for char in result["workspace_ref"]):
        raise RuntimeBlocked("candidate_workspace_ref_invalid")
    return result


def _tests(value: Mapping[str, Any], candidate: Mapping[str, str]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise RuntimeBlocked("test_evidence_invalid")
    if value.get("candidate_commit") != candidate["commit_sha"]:
        raise RuntimeBlocked("tests_for_different_commit")
    if value.get("diff_sha256") != candidate["diff_sha256"]:
        raise RuntimeBlocked("tests_for_different_diff")
    if value.get("passed") is not True:
        code = value.get("error_code", "tests_failed")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_.-]{1,80}", code):
            code = "tests_failed"
        return {"candidate_commit": candidate["commit_sha"],
                "diff_sha256": candidate["diff_sha256"], "passed": False,
                "error_code": code}
    for key in ("total", "passed_count", "failed", "skipped"):
        number = value.get(key)
        if isinstance(number, bool) or not isinstance(number, int) or number < 0:
            raise RuntimeBlocked(f"test_{key}_invalid")
    if value["total"] <= 0 or value["passed_count"] != value["total"] or value["failed"] or value["skipped"]:
        raise RuntimeBlocked("test_counts_not_fully_passing")
    for key in ("evidence_uri", "tool_version"):
        if not isinstance(value.get(key), str) or not value[key].strip():
            raise RuntimeBlocked(f"test_{key}_missing")
    output_digest = _digest(value.get("output_sha256"), "test_output")
    source_digest = _digest(value.get("source_sha256"), "test_source")
    return {
        "candidate_commit": candidate["commit_sha"], "diff_sha256": candidate["diff_sha256"],
        "passed": True, "total": value["total"], "passed_count": value["passed_count"],
        "failed": value["failed"], "skipped": value["skipped"],
        "evidence_uri": value["evidence_uri"][:500], "output_sha256": output_digest,
        "source_sha256": source_digest, "tool_version": value["tool_version"][:200],
    }


def _review(value: Mapping[str, Any], candidate: Mapping[str, str]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise RuntimeBlocked("independent_review_missing")
    reviewer = value.get("reviewer_id")
    implementer = value.get("implementer_id")
    if (not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 200
            or not isinstance(implementer, str) or not implementer.strip() or len(implementer) > 200):
        raise RuntimeBlocked("reviewer_identity_missing")
    if reviewer.casefold() == candidate["implementer_id"].casefold() or implementer.casefold() != candidate["implementer_id"].casefold():
        raise RuntimeBlocked("reviewer_not_independent")
    if value.get("candidate_commit") != candidate["commit_sha"]:
        raise RuntimeBlocked("review_for_different_commit")
    if value.get("reviewed_diff_sha256") != candidate["diff_sha256"]:
        raise RuntimeBlocked("review_for_different_diff")
    if (not isinstance(value.get("evidence_uri"), str) or not value["evidence_uri"].strip()
            or len(value["evidence_uri"]) > 500):
        raise RuntimeBlocked("review_evidence_missing")
    findings = value.get("findings", [])
    if not isinstance(findings, list) or len(findings) > 50:
        raise RuntimeBlocked("review_findings_invalid")
    unresolved = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise RuntimeBlocked("review_finding_invalid")
        severity = finding.get("severity")
        resolved = finding.get("resolved")
        description = finding.get("description")
        if (severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                or not isinstance(resolved, bool) or not isinstance(description, str)
                or not description.strip() or len(description) > 1000):
            raise RuntimeBlocked("review_finding_invalid")
        if severity in {"MEDIUM", "HIGH", "CRITICAL"} and not resolved:
            unresolved.append(severity)
    result = {
        "reviewer_id": reviewer, "implementer_id": implementer,
        "candidate_commit": candidate["commit_sha"],
        "reviewed_diff_sha256": candidate["diff_sha256"],
        "approved": value.get("approved") is True,
        "evidence_uri": value["evidence_uri"],
        "findings": [{"severity": item["severity"], "resolved": item["resolved"],
                      "description": item["description"]} for item in findings],
        "unresolved_findings": unresolved,
    }
    if value.get("approved") is not True or unresolved:
        raise RuntimeBlocked("independent_review_not_accepted")
    return result


class RuntimeStore:
    """SQLite-backed control plane; safe to reopen after process termination."""

    def __init__(self, database: str | Path):
        self.connection = sqlite3.connect(str(database), timeout=10)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout=10000")
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS runtime_control (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                paused INTEGER NOT NULL DEFAULT 1 CHECK(paused IN (0,1)),
                killed INTEGER NOT NULL DEFAULT 0 CHECK(killed IN (0,1)),
                reason TEXT NOT NULL DEFAULT '',
                cooldown_until TEXT,
                last_cycle_at TEXT,
                last_heartbeat_at TEXT,
                schedule_enabled INTEGER NOT NULL DEFAULT 0 CHECK(schedule_enabled IN (0,1)),
                schedule_interval_seconds INTEGER NOT NULL DEFAULT 300
                    CHECK(schedule_interval_seconds BETWEEN 30 AND 86400),
                next_scheduled_at TEXT
            );
            INSERT OR IGNORE INTO runtime_control(singleton) VALUES(1);
            CREATE TABLE IF NOT EXISTS runtime_lease (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                cycle_id TEXT NOT NULL,
                owner TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_cycles (
                cycle_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                stage TEXT NOT NULL,
                checkpoint_json TEXT NOT NULL,
                started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS runtime_tasks (
                task_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PENDING','LEASED','DRAFTED','BLOCKED','DEAD')),
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 2,
                available_at TEXT NOT NULL,
                lease_owner TEXT,
                lease_token_hash TEXT,
                lease_expires_at TEXT,
                result_json TEXT,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_runtime_task_ready
                ON runtime_tasks(status, available_at, created_at);
            CREATE TABLE IF NOT EXISTS runtime_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_id TEXT NOT NULL,
                task_id TEXT,
                event_type TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)

        # Additive migration keeps existing local runtime databases intact.
        columns = {row["name"] for row in self.connection.execute(
            "PRAGMA table_info(runtime_control)"
        ).fetchall()}
        migrations = (
            ("schedule_enabled", "INTEGER NOT NULL DEFAULT 0 CHECK(schedule_enabled IN (0,1))"),
            ("schedule_interval_seconds", "INTEGER NOT NULL DEFAULT 300 CHECK(schedule_interval_seconds BETWEEN 30 AND 86400)"),
            ("next_scheduled_at", "TEXT"),
        )
        for name, declaration in migrations:
            if name not in columns:
                self.connection.execute(
                    "ALTER TABLE runtime_control ADD COLUMN " + name + " " + declaration
                )
        self.connection.commit()

    def control(self) -> dict[str, Any]:
        row = self.connection.execute("SELECT * FROM runtime_control WHERE singleton=1").fetchone()
        return dict(row)

    def configure_schedule(self, *, enabled: bool, interval_seconds: int = 300,
                           now: datetime | None = None) -> None:
        """Persist a schedule; enabling it never resumes a paused or killed runtime."""
        if not isinstance(enabled, bool):
            raise ValueError("schedule_enabled_must_be_boolean")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int)
                or not 30 <= interval_seconds <= 86400):
            raise ValueError("schedule_interval_must_be_30_to_86400_seconds")
        current = _stamp(_now(now))
        self.connection.execute(
            "UPDATE runtime_control SET schedule_enabled=?,schedule_interval_seconds=?,next_scheduled_at=? WHERE singleton=1",
            (int(enabled), interval_seconds, current if enabled else None),
        )
        self.connection.commit()

    def heartbeat(self, *, now: datetime | None = None) -> None:
        self.connection.execute(
            "UPDATE runtime_control SET last_heartbeat_at=? WHERE singleton=1",
            (_stamp(_now(now)),),
        )
        self.connection.commit()

    def claim_scheduled_tick(self, *, now: datetime | None = None) -> str | None:
        """Atomically reserve one due tick; a crashed reservation expires after 30 seconds."""
        current = _now(now)
        stamp = _stamp(current)
        retry_at = _stamp(current + timedelta(seconds=30))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            control = self.connection.execute(
                "SELECT schedule_enabled,paused,killed,next_scheduled_at FROM runtime_control WHERE singleton=1"
            ).fetchone()
            if not control["schedule_enabled"]:
                self.connection.commit()
                return "schedule_disabled"
            if control["paused"] or control["killed"]:
                self.connection.commit()
                return "runtime_paused_or_killed"
            if not control["next_scheduled_at"] or control["next_scheduled_at"] > stamp:
                self.connection.commit()
                return "schedule_not_due"
            self.connection.execute(
                "UPDATE runtime_control SET next_scheduled_at=?,last_heartbeat_at=? WHERE singleton=1",
                (retry_at, stamp),
            )
            self.connection.commit()
            return None
        except Exception:
            self.connection.rollback()
            raise

    def advance_schedule(self, *, now: datetime | None = None) -> str | None:
        """Advance the next tick after a scheduler attempt; disabled schedules remain disabled."""
        current = _now(now)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            control = self.connection.execute(
                "SELECT schedule_enabled,schedule_interval_seconds FROM runtime_control WHERE singleton=1"
            ).fetchone()
            if not control["schedule_enabled"]:
                self.connection.commit()
                return None
            next_run = _stamp(current + timedelta(seconds=control["schedule_interval_seconds"]))
            self.connection.execute(
                "UPDATE runtime_control SET next_scheduled_at=? WHERE singleton=1", (next_run,)
            )
            self.connection.commit()
            return next_run
        except Exception:
            self.connection.rollback()
            raise

    def pause(self, reason: str = "operator_pause") -> None:
        self.connection.execute(
            "UPDATE runtime_control SET paused=1,reason=? WHERE singleton=1",
            (str(reason)[:200],),
        )
        self.connection.commit()

    def resume(self) -> None:
        if self.control()["killed"]:
            raise RuntimeBlocked("kill_switch_requires_explicit_reset")
        self.connection.execute(
            "UPDATE runtime_control SET paused=0,reason='' WHERE singleton=1"
        )
        self.connection.commit()

    def kill(self, reason: str = "operator_kill") -> None:
        self.connection.execute(
            "UPDATE runtime_control SET paused=1,killed=1,reason=? WHERE singleton=1",
            (str(reason)[:200],),
        )
        self.connection.commit()

    def reset_kill(self, *, operator_confirmed: bool) -> None:
        if operator_confirmed is not True:
            raise RuntimeBlocked("kill_reset_requires_operator_confirmation")
        self.connection.execute(
            "UPDATE runtime_control SET killed=0,paused=1,reason='kill_reset_requires_resume' WHERE singleton=1"
        )
        self.connection.commit()

    def enqueue(self, task: Mapping[str, Any], *, now: datetime | None = None) -> bool:
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not re.fullmatch(r"improve-[a-f0-9]{16}", task_id):
            raise RuntimeBlocked("task_id_invalid")
        payload = _json(task)
        current = _stamp(_now(now))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute("SELECT payload_json FROM runtime_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row:
                if row["payload_json"] != payload:
                    raise RuntimeBlocked("task_id_payload_conflict")
                self.connection.commit()
                return False
            self.connection.execute("""
                INSERT INTO runtime_tasks
                (task_id,payload_json,status,attempts,max_attempts,available_at,created_at,updated_at)
                VALUES(?,?,'PENDING',0,2,?,?,?)
            """, (task_id, payload, current, current, current))
            self.connection.commit()
            return True
        except Exception:
            self.connection.rollback()
            raise

    def list_pending_proposals(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Return bounded, review-only proposal payloads without claiming or executing them."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise ValueError("proposal_limit_must_be_1_to_50")
        rows = self.connection.execute(
            "SELECT payload_json FROM runtime_tasks WHERE status='PENDING' ORDER BY available_at,created_at,task_id LIMIT ?",
            (limit,),
        ).fetchall()
        proposals = []
        disabled_flags = (
            "execution_enabled", "filesystem_mutation_enabled", "network_access_enabled",
            "provider_calls_enabled", "external_actions_enabled", "pr_creation_enabled",
            "merge_enabled", "deployment_enabled",
        )
        for row in rows:
            payload = json.loads(row["payload_json"])
            if (isinstance(payload, dict) and payload.get("status") == "PROPOSAL_ONLY"
                    and payload.get("review_policy") == "HUMAN_REVIEW_REQUIRED"
                    and all(payload.get(flag) is False for flag in disabled_flags)):
                proposals.append(payload)
        return proposals

    def claim_cycle(self, owner: str, *, now: datetime | None = None, lease_seconds: int = 1800) -> tuple[str, str] | None:
        current = _now(now)
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner is required")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 30 <= lease_seconds <= 3600:
            raise ValueError("cycle lease must be 30..3600 seconds")
        expires = _stamp(current + timedelta(seconds=lease_seconds))
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            control = self.connection.execute("SELECT * FROM runtime_control WHERE singleton=1").fetchone()
            if control["paused"] or control["killed"]:
                self.connection.commit()
                return None
            if control["cooldown_until"] and control["cooldown_until"] > _stamp(current):
                self.connection.commit()
                return None
            lease = self.connection.execute("SELECT * FROM runtime_lease WHERE singleton=1").fetchone()
            if lease and lease["expires_at"] > _stamp(current):
                self.connection.commit()
                return None
            if lease:
                self.connection.execute("DELETE FROM runtime_lease WHERE singleton=1")
                self.connection.execute(
                    "UPDATE runtime_cycles SET status='INTERRUPTED',stage='recovered',updated_at=? WHERE cycle_id=? AND status='RUNNING'",
                    (_stamp(current), lease["cycle_id"]),
                )
            cycle_id = "cycle-" + uuid.uuid4().hex
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            self.connection.execute(
                "INSERT INTO runtime_lease VALUES(1,?,?,?,?)",
                (cycle_id, owner, token_hash, expires),
            )
            self.connection.execute(
                "INSERT INTO runtime_cycles VALUES(?, 'RUNNING','started','{}',?,?)",
                (cycle_id, _stamp(current), _stamp(current)),
            )
            self.connection.execute(
                "UPDATE runtime_control SET last_heartbeat_at=? WHERE singleton=1",
                (_stamp(current),),
            )
            self.connection.commit()
            return cycle_id, token
        except Exception:
            self.connection.rollback()
            raise

    def _assert_cycle(self, cycle_id: str, owner: str, token: str, now: datetime) -> None:
        row = self.connection.execute("SELECT * FROM runtime_lease WHERE singleton=1").fetchone()
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        if (not row or row["cycle_id"] != cycle_id or row["owner"] != owner
                or row["expires_at"] <= _stamp(now)
                or not secrets.compare_digest(row["token_hash"], token_hash)):
            raise RuntimeBlocked("cycle_lease_lost")

    def checkpoint(self, cycle_id: str, owner: str, token: str, stage: str,
                   payload: Mapping[str, Any], *, now: datetime | None = None) -> None:
        if not re.fullmatch(r"[a-z_]{2,40}", stage):
            raise ValueError("checkpoint stage invalid")
        current = _now(now)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self._assert_cycle(cycle_id, owner, token, current)
            control = self.connection.execute("SELECT paused,killed FROM runtime_control WHERE singleton=1").fetchone()
            if control["paused"] or control["killed"]:
                raise RuntimeBlocked("runtime_paused_or_killed")
            self.connection.execute(
                "UPDATE runtime_cycles SET stage=?,checkpoint_json=?,updated_at=? WHERE cycle_id=?",
                (stage, _json(payload), _stamp(current), cycle_id),
            )
            self.connection.execute(
                "UPDATE runtime_control SET last_heartbeat_at=? WHERE singleton=1",
                (_stamp(current),),
            )
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def claim_task(self, owner: str, *, now: datetime | None = None, lease_seconds: int = 1800) -> tuple[dict[str, Any], str] | None:
        current = _now(now)
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 30 <= lease_seconds <= 3600:
            raise ValueError("task lease must be 30..3600 seconds")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            stamp = _stamp(current)
            self.connection.execute("""
                UPDATE runtime_tasks SET status=CASE WHEN attempts>=max_attempts THEN 'DEAD' ELSE 'PENDING' END,
                    lease_owner=NULL,lease_token_hash=NULL,lease_expires_at=NULL,
                    last_error_code='lease_expired',updated_at=?
                WHERE status='LEASED' AND lease_expires_at<=?
            """, (stamp, stamp))
            row = self.connection.execute("""
                SELECT * FROM runtime_tasks WHERE status='PENDING' AND available_at<=?
                ORDER BY available_at,created_at,task_id LIMIT 1
            """, (stamp,)).fetchone()
            if not row:
                self.connection.commit()
                return None
            token = secrets.token_urlsafe(32)
            digest = hashlib.sha256(token.encode()).hexdigest()
            self.connection.execute("""
                UPDATE runtime_tasks SET status='LEASED',attempts=attempts+1,
                    lease_owner=?,lease_token_hash=?,lease_expires_at=?,updated_at=?
                WHERE task_id=? AND status='PENDING'
            """, (owner, digest, _stamp(current + timedelta(seconds=lease_seconds)), stamp, row["task_id"]))
            claimed = self.connection.execute("SELECT * FROM runtime_tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            self.connection.commit()
            return json.loads(claimed["payload_json"]), token
        except Exception:
            self.connection.rollback()
            raise

    def finish_task(self, task_id: str, owner: str, token: str, status: str,
                    result: Mapping[str, Any], *, now: datetime | None = None) -> None:
        if status not in {"DRAFTED", "BLOCKED", "DEAD"}:
            raise ValueError("invalid terminal task status")
        current = _now(now)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute("SELECT * FROM runtime_tasks WHERE task_id=?", (task_id,)).fetchone()
            if (not row or row["status"] != "LEASED" or row["lease_owner"] != owner
                    or row["lease_expires_at"] <= _stamp(current)
                    or not secrets.compare_digest(row["lease_token_hash"] or "", digest)):
                raise RuntimeBlocked("task_lease_lost")
            self.connection.execute("""
                UPDATE runtime_tasks SET status=?,result_json=?,lease_owner=NULL,
                    lease_token_hash=NULL,lease_expires_at=NULL,updated_at=?
                WHERE task_id=?
            """, (status, _json(result), _stamp(current), task_id))
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def event(self, cycle_id: str, event_type: str, detail: Mapping[str, Any],
              *, task_id: str | None = None, now: datetime | None = None) -> None:
        self.connection.execute(
            "INSERT INTO runtime_events(cycle_id,task_id,event_type,detail_json,created_at) VALUES(?,?,?,?,?)",
            (cycle_id, task_id, event_type, _json(detail), _stamp(_now(now))),
        )
        self.connection.commit()

    def release_cycle(self, cycle_id: str, owner: str, token: str, *,
                      status: str, cooldown_seconds: int, now: datetime | None = None) -> None:
        if status not in {"COMPLETED", "BLOCKED", "FAILED"}:
            raise ValueError("invalid cycle status")
        if isinstance(cooldown_seconds, bool) or not isinstance(cooldown_seconds, int) or not 0 <= cooldown_seconds <= MAX_COOLDOWN_SECONDS:
            raise ValueError("cooldown must be 0..86400 seconds")
        current = _now(now)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self._assert_cycle(cycle_id, owner, token, current)
            self.connection.execute("DELETE FROM runtime_lease WHERE singleton=1")
            self.connection.execute(
                "UPDATE runtime_cycles SET status=?,updated_at=? WHERE cycle_id=?",
                (status, _stamp(current), cycle_id),
            )
            self.connection.execute(
                "UPDATE runtime_control SET last_cycle_at=?,cooldown_until=? WHERE singleton=1",
                (_stamp(current), _stamp(current + timedelta(seconds=cooldown_seconds))),
            )
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def status(self) -> dict[str, Any]:
        control = self.control()
        counts = {row["status"]: row["total"] for row in self.connection.execute(
            "SELECT status,COUNT(*) AS total FROM runtime_tasks GROUP BY status"
        ).fetchall()}
        latest = self.connection.execute(
            "SELECT cycle_id,status,stage,updated_at FROM runtime_cycles ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
        return {"control": control, "task_counts": counts, "latest_cycle": dict(latest) if latest else None}

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "RuntimeStore":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class SelfImprovementRuntime:
    """One-task-per-cycle worker with bounded repair and evidence-bound delivery."""

    def __init__(self, store: RuntimeStore, *, worker_id: str,
                 collect_evidence: Callable[[], Sequence[Mapping[str, Any]]],
                 build: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 test: Callable[[Mapping[str, str]], Mapping[str, Any]] | None = None,
                 review: Callable[[Mapping[str, str], Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 repair: Callable[[Mapping[str, str], Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 publish_draft: Callable[[Mapping[str, str], Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 cleanup_candidate: Callable[[Mapping[str, Any]], None] | None = None,
                 cooldown_seconds: int = 300, max_repairs: int = 1,
                 proposal_only: bool = False):
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if not isinstance(proposal_only, bool):
            raise ValueError("proposal_only_must_be_boolean")
        adapters = (build, test, review, repair, publish_draft)
        if not proposal_only and any(not callable(adapter) for adapter in adapters):
            raise ValueError("builder_test_reviewer_repair_and_publisher_adapters_required")
        if isinstance(max_repairs, bool) or not isinstance(max_repairs, int) or not 0 <= max_repairs <= MAX_REPAIRS:
            raise ValueError("max_repairs must be 0 or 1")
        if isinstance(cooldown_seconds, bool) or not isinstance(cooldown_seconds, int) or not 0 <= cooldown_seconds <= MAX_COOLDOWN_SECONDS:
            raise ValueError("cooldown_seconds is invalid")
        self.store = store
        self.worker_id = worker_id
        self.collect_evidence = collect_evidence
        self.build = build
        self.test = test
        self.review = review
        self.repair = repair
        self.publish_draft = publish_draft
        self.cleanup_candidate = cleanup_candidate
        self.cooldown_seconds = cooldown_seconds
        self.max_repairs = max_repairs
        self.proposal_only = proposal_only

    def run_once(self) -> dict[str, Any]:
        lease = self.store.claim_cycle(self.worker_id)
        if lease is None:
            return {"status": "SKIPPED", "reason": "paused_killed_cooldown_or_cycle_leased"}
        cycle_id, cycle_token = lease
        task_id = None
        task_token = None
        candidate = None
        cycle_status = "COMPLETED"
        try:
            evidence = self.collect_evidence()
            if not isinstance(evidence, Sequence) or isinstance(evidence, (str, bytes)) or len(evidence) > MAX_EVIDENCE:
                raise RuntimeBlocked("evidence_collection_invalid_or_unbounded")
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "evidence",
                                  {"signals_received": len(evidence)})
            plan = plan_improvements(evidence, max_tasks=20)
            packages = build_proposal_packages(plan)
            enqueued = []
            already_present = []
            for package in packages["packages"]:
                if self.store.enqueue(package):
                    enqueued.append(package)
                else:
                    already_present.append(package)
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "planned",
                                  {"candidate_tasks": plan["candidate_tasks"],
                                   "packages_enqueued": packages["packages_generated"]})
            if self.proposal_only:
                proposals = self.store.list_pending_proposals(limit=50)
                result = {
                    "status": "PROPOSALS_QUEUED" if packages["packages_generated"] else "NO_PROPOSALS",
                    "cycle_id": cycle_id,
                    "proposals_created": len(enqueued),
                    "proposals_already_present": len(already_present),
                    "proposal_count_pending": len(proposals),
                    "proposal_task_ids": [package["task_id"] for package in packages["packages"]],
                    "review_required": True,
                    "execution_enabled": False,
                    "external_actions_enabled": False,
                }
                self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "proposals",
                                      {key: value for key, value in result.items() if key != "cycle_id"})
                self.store.event(cycle_id, "proposals_queued",
                                 {key: value for key, value in result.items() if key != "cycle_id"})
                return result
            if any(not callable(adapter) for adapter in
                   (self.build, self.test, self.review, self.repair, self.publish_draft)):
                raise RuntimeBlocked("execution_adapters_unavailable")
            claimed = self.store.claim_task(self.worker_id)
            if claimed is None:
                self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "idle", {"reason": "no_pending_tasks"})
                return {"status": "COMPLETED", "cycle_id": cycle_id, "task_id": None}
            package, task_token = claimed
            task_id = package["task_id"]
            candidate = _candidate(self.build(package))
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "implemented",
                                  {"task_id": task_id, "candidate_commit": candidate["commit_sha"],
                                   "diff_sha256": candidate["diff_sha256"], "branch": candidate["branch"]})
            repairs = 0
            while True:
                test_result = _tests(self.test(candidate), candidate)
                if test_result.get("passed") is True:
                    break
                if repairs >= self.max_repairs:
                    raise RuntimeBlocked("tests_failed_after_repair_budget")
                previous = candidate
                candidate = _candidate(self.repair(candidate, {"stage": "tests", "evidence": test_result}))
                if candidate["commit_sha"] == previous["commit_sha"]:
                    raise RuntimeBlocked("repair_did_not_create_new_commit")
                if (self.cleanup_candidate is not None
                        and previous.get("workspace_ref") != candidate.get("workspace_ref")):
                    self.cleanup_candidate(previous)
                    self.store.event(cycle_id, "replaced_candidate_workspace_cleaned",
                                     {"candidate_commit": previous["commit_sha"]}, task_id=task_id)
                repairs += 1
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "tested",
                                  {"task_id": task_id, "repairs": repairs, "test_output_sha256": test_result["output_sha256"]})
            while True:
                try:
                    review_result = _review(self.review(candidate, test_result), candidate)
                    break
                except RuntimeBlocked as exc:
                    if repairs >= self.max_repairs:
                        raise
                    previous = candidate
                    candidate = _candidate(self.repair(candidate, {"stage": "review", "reason": str(exc)}))
                    if candidate["commit_sha"] == previous["commit_sha"]:
                        raise RuntimeBlocked("repair_did_not_create_new_commit")
                    if (self.cleanup_candidate is not None
                            and previous.get("workspace_ref") != candidate.get("workspace_ref")):
                        self.cleanup_candidate(previous)
                        self.store.event(cycle_id, "replaced_candidate_workspace_cleaned",
                                         {"candidate_commit": previous["commit_sha"]}, task_id=task_id)
                    repairs += 1
                    test_result = _tests(self.test(candidate), candidate)
                    if test_result.get("passed") is not True:
                        raise RuntimeBlocked("repair_tests_failed")
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "reviewed",
                                  {"task_id": task_id, "reviewer_id": review_result["reviewer_id"],
                                   "reviewed_diff_sha256": review_result["reviewed_diff_sha256"],
                                   "repairs": repairs})
            delivery = self.publish_draft(candidate, test_result, review_result)
            if (not isinstance(delivery, Mapping) or delivery.get("draft") is not True
                    or delivery.get("merged") is not False
                    or delivery.get("head_sha") != candidate["commit_sha"]
                    or isinstance(delivery.get("number"), bool)
                    or not isinstance(delivery.get("number"), int) or delivery["number"] < 1
                    or not isinstance(delivery.get("url"), str)
                    or not delivery["url"].startswith("https://github.com/")):
                raise RuntimeBlocked("draft_pr_delivery_evidence_invalid")
            result = {"status": "DRAFTED", "pr_number": delivery["number"], "pr_url": delivery["url"],
                      "head_sha": candidate["commit_sha"], "diff_sha256": candidate["diff_sha256"],
                      "test_output_sha256": test_result["output_sha256"],
                      "reviewer_id": review_result["reviewer_id"], "repairs": repairs}
            self.store.finish_task(task_id, self.worker_id, task_token, "DRAFTED", result)
            self.store.event(cycle_id, "draft_created", result, task_id=task_id)
            self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "delivered", result)
            return {"status": "DRAFTED", "cycle_id": cycle_id, "task_id": task_id, **result}
        except Exception as exc:
            cycle_status = "BLOCKED"
            code = str(exc) if isinstance(exc, RuntimeBlocked) else type(exc).__name__.lower()
            safe_code = re.sub(r"[^a-z0-9_.-]", "_", code.lower())[:100] or "runtime_error"
            result = {"status": "BLOCKED", "error_code": safe_code}
            if task_id and task_token:
                try:
                    self.store.finish_task(task_id, self.worker_id, task_token, "BLOCKED", result)
                except Exception:
                    pass
            self.store.event(cycle_id, "task_blocked", result, task_id=task_id)
            try:
                self.store.checkpoint(cycle_id, self.worker_id, cycle_token, "blocked", result)
            except RuntimeBlocked:
                pass
            return {"status": "BLOCKED", "cycle_id": cycle_id, "task_id": task_id, **result}
        finally:
            if candidate is not None and self.cleanup_candidate is not None:
                try:
                    self.cleanup_candidate(candidate)
                    self.store.event(cycle_id, "candidate_workspace_cleaned",
                                     {"candidate_commit": candidate.get("commit_sha")}, task_id=task_id)
                except Exception as cleanup_exc:
                    cleanup_code = re.sub(r"[^a-z0-9_.-]", "_", type(cleanup_exc).__name__.lower())[:80]
                    try:
                        self.store.event(cycle_id, "candidate_workspace_cleanup_failed",
                                         {"error_code": cleanup_code}, task_id=task_id)
                    except Exception:
                        pass
            self.store.release_cycle(cycle_id, self.worker_id, cycle_token,
                                     status=cycle_status, cooldown_seconds=self.cooldown_seconds)

    def run_scheduled_once(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Run only when the persisted schedule is due and policy permits it."""
        current = _now(now)
        self.store.heartbeat(now=current)
        claim_error = self.store.claim_scheduled_tick(now=current)
        if claim_error:
            return {"status": "SKIPPED", "reason": claim_error,
                    "next_scheduled_at": self.store.control()["next_scheduled_at"]}
        result = self.run_once()
        # Advance even when run_once reports a cooldown/lease skip. Otherwise a
        # reserved tick would be retried every 30 seconds for the whole cooldown.
        schedule_time = current if now is not None else _now()
        result["next_scheduled_at"] = self.store.advance_schedule(now=schedule_time)
        return result

    def run_forever(self, *, interval_seconds: int = 300,
                    stop_event: threading.Event | None = None) -> None:
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int) or not 30 <= interval_seconds <= 86400:
            raise ValueError("interval_seconds must be 30..86400")
        stop = stop_event or threading.Event()
        while not stop.is_set():
            if self.store.control()["killed"]:
                return
            self.run_scheduled_once()
            control = self.store.control()
            configured_interval = control.get("schedule_interval_seconds", interval_seconds)
            stop.wait(min(interval_seconds, configured_interval, MAX_SCHEDULER_POLL_SECONDS))
