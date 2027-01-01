"""Bounded, deterministic non-AI worker tasks for ABH.

This MVP transforms supplied, already-collected evidence into summaries and
planner signals. It performs no filesystem, network, subprocess, AI, or external
side effects; collection/runtime wiring is a separate gated stage.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from stat import S_ISREG
from typing import Any

from .safe_text import sanitize_evidence

MAX_ITEMS = 500
MAX_TEXT = 500
ALLOWED_INVENTORY_STATUS = {"present", "missing", "blocked", "unknown"}
ALLOWED_TEST_STATUS = {"passed", "failed", "skipped", "not_run"}


class NonAIWorkerError(ValueError):
    """Invalid worker task or payload."""


def _bounded_text(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise NonAIWorkerError(f"{field} must be text")
    value = value.strip()
    if not value or len(value) > MAX_TEXT:
        raise NonAIWorkerError(f"{field} must be 1..{MAX_TEXT} characters")
    return sanitize_evidence(value, limit=MAX_TEXT)


def _bounded_items(value: Any, field: str) -> Sequence[Mapping[str, Any]]:
    if not isinstance(value, list):
        raise NonAIWorkerError(f"{field} must be a list")
    if len(value) > MAX_ITEMS:
        raise NonAIWorkerError(f"{field} exceeds {MAX_ITEMS} items")
    if any(not isinstance(item, Mapping) for item in value):
        raise NonAIWorkerError(f"{field} items must be objects")
    return value


def inventory_summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Summarize a bounded component inventory; never scans the filesystem."""
    items = _bounded_items(payload.get("items"), "items")
    normalized = []
    counts = {status: 0 for status in sorted(ALLOWED_INVENTORY_STATUS)}
    for index, item in enumerate(items):
        name = _bounded_text(item.get("name"), f"items[{index}].name")
        status = _bounded_text(item.get("status"), f"items[{index}].status").lower()
        if status not in ALLOWED_INVENTORY_STATUS:
            raise NonAIWorkerError(f"items[{index}].status is unsupported")
        evidence = item.get("evidence", "")
        if not isinstance(evidence, str) or len(evidence) > MAX_TEXT:
            raise NonAIWorkerError(f"items[{index}].evidence must be bounded text")
        counts[status] += 1
        normalized.append({"name": name, "status": status, "evidence": sanitize_evidence(evidence, limit=MAX_TEXT)})
    signals = []
    for item in normalized:
        if item["status"] in {"missing", "blocked"}:
            signals.append({
                "source": "audit",
                "signal_id": f"inventory:{item['name']}",
                "severity": "high" if item["status"] == "missing" else "medium",
                "confidence": "high" if item["evidence"] else "medium",
                "title": f"{item['status'].title()} component: {item['name']}",
                "recommendation": f"Verify and address {item['status']} status for {item['name']}.",
                "evidence": sanitize_evidence(item["evidence"], limit=MAX_TEXT),
            })
    return {
        "worker": "non-ai-inventory-summary",
        "items_received": len(items),
        "counts": counts,
        "signals": signals,
        "execution_enabled": False,
        "filesystem_access": False,
        "network_access": False,
        "external_actions_enabled": False,
    }


def test_result_signals(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Convert supplied test results into deterministic improvement signals."""
    results = _bounded_items(payload.get("results"), "results")
    normalized = []
    signals = []
    for index, result in enumerate(results):
        name = _bounded_text(result.get("name"), f"results[{index}].name")
        status = _bounded_text(result.get("status"), f"results[{index}].status").lower()
        if status not in ALLOWED_TEST_STATUS:
            raise NonAIWorkerError(f"results[{index}].status is unsupported")
        evidence = result.get("evidence", "")
        if not isinstance(evidence, str) or len(evidence) > MAX_TEXT:
            raise NonAIWorkerError(f"results[{index}].evidence must be bounded text")
        normalized.append({"name": name, "status": status, "evidence": sanitize_evidence(evidence, limit=MAX_TEXT)})
        if status == "failed":
            signals.append({
                "source": "tests",
                "signal_id": f"test:{name}",
                "severity": "high",
                "confidence": "high" if evidence else "medium",
                "title": f"Test failure: {name}",
                "recommendation": f"Investigate and fix failing test {name}.",
                "evidence": sanitize_evidence(evidence, limit=MAX_TEXT),
            })
    counts = {status: sum(item["status"] == status for item in normalized)
              for status in sorted(ALLOWED_TEST_STATUS)}
    return {
        "worker": "non-ai-test-result-summarizer",
        "results_received": len(results),
        "counts": counts,
        "signals": signals,
        "execution_enabled": False,
        "filesystem_access": False,
        "network_access": False,
        "external_actions_enabled": False,
    }

DEFAULT_INVENTORY = {
    "planner": "src/autonomous_bounty_hunter/self_improvement.py",
    "worker": "src/autonomous_bounty_hunter/non_ai_worker.py",
    "runtime_health": "src/autonomous_bounty_hunter/runtime_health.py",
    "runtime_probe": "src/autonomous_bounty_hunter/runtime_probe.py",
    "ai_gateway_policy": "src/autonomous_bounty_hunter/ai_gateway_policy.py",
    "ai_task_interface": "src/autonomous_bounty_hunter/ai_task_interface.py",
    "self_improvement_cycle": "src/autonomous_bounty_hunter/self_improvement_cycle.py",
    "ai_quota_ledger": "src/autonomous_bounty_hunter/ai_quota_ledger.py",
    "cloudflare_workers_ai_adapter": "src/autonomous_bounty_hunter/cloudflare_workers_ai.py",
    "ai_task_executor": "src/autonomous_bounty_hunter/ai_task_executor.py",
    "ai_task_executor_tests": "tests/test_ai_task_executor.py",
    "cloudflare_workers_ai_free_only_docs": "docs/CLOUDFLARE_WORKERS_AI_FREE_ONLY.md",
    "ai_quota_migration": "cloudflare/python-scout/migrations/0023_ai_provider_quota_ledger.sql",
    "self_audit_cli": "src/autonomous_bounty_hunter/self_audit.py",
    "redaction": "src/autonomous_bounty_hunter/safe_text.py",
    "planner_tests": "tests/test_self_improvement.py",
    "worker_tests": "tests/test_non_ai_worker.py",
    "runtime_health_tests": "tests/test_runtime_health.py",
    "runtime_probe_tests": "tests/test_runtime_probe.py",
    "ai_gateway_policy_tests": "tests/test_ai_gateway_policy.py",
    "ai_task_interface_tests": "tests/test_ai_task_interface.py",
    "self_improvement_cycle_tests": "tests/test_self_improvement_cycle.py",
    "self_improvement_runtime": "src/autonomous_bounty_hunter/self_improvement_runtime.py",
    "self_improvement_runtime_tests": "tests/test_self_improvement_runtime.py",
    "self_improvement_runtime_cli": "src/autonomous_bounty_hunter/self_improvement_runtime_cli.py",
    "self_improvement_runtime_cli_tests": "tests/test_self_improvement_runtime_cli.py",
    "ai_quota_ledger_tests": "tests/test_ai_quota_ledger.py",
    "cloudflare_workers_ai_tests": "tests/test_cloudflare_workers_ai.py",
    "redaction_tests": "tests/test_safe_text.py",
    "operations_room": "docs/OPERATIONS_ROOM.md",
    "pilot_roadmap": "docs/SELF_IMPROVEMENT_PILOT.md",
    "runtime_entrypoint": "cloudflare/python-scout/render_app.py",
    "objective_runtime": "src/autonomous_bounty_hunter/objective_runtime.py",
    "objective_runtime_tests": "tests/test_objective_runtime.py",
    "objective_planner": "src/autonomous_bounty_hunter/objective_planner.py",
    "objective_planner_tests": "tests/test_objective_planner.py",
    "skill_registry": "src/autonomous_bounty_hunter/skill_registry.py",
    "skill_registry_tests": "tests/test_skill_registry.py",
    "objective_browser_worker": "src/autonomous_bounty_hunter/objective_browser_worker.py",
    "objective_browser_worker_tests": "tests/test_objective_browser_worker.py",
    "open_task_verifier": "src/autonomous_bounty_hunter/open_task_verifier.py",
    "open_task_verifier_tests": "tests/test_open_task_verifier.py",
    "public_web_browser": "src/autonomous_bounty_hunter/public_web_browser.py",
    "public_web_browser_tests": "tests/test_public_web_browser.py",
    "opportunity_candidate_pipeline": "src/autonomous_bounty_hunter/opportunity_candidate_pipeline.py",
    "opportunity_candidate_pipeline_tests": "tests/test_opportunity_candidate_pipeline.py",
    "qualification_clue_extractor": "src/autonomous_bounty_hunter/qualification_clue_extractor.py",
    "qualification_clue_extractor_tests": "tests/test_qualification_clue_extractor.py",
    "blocker_recovery": "src/autonomous_bounty_hunter/blocker_recovery.py",
    "blocker_recovery_tests": "tests/test_blocker_recovery.py",
    "opportunity_qualification": "src/autonomous_bounty_hunter/opportunity_qualification.py",
    "opportunity_qualification_tests": "tests/test_opportunity_qualification.py",
    "provider_ui_bridge": "src/autonomous_bounty_hunter/web_session_provider.py",
    "provider_ui_bridge_tests": "tests/test_web_session_provider.py",
    "objective_runtime_foundation_docs": "docs/OBJECTIVE_RUNTIME_FOUNDATION.md",
}


def collect_project_inventory(root: str | Path) -> dict[str, Any]:
    """Read-only check of a fixed allowlist of project files; never reads file contents."""
    root_path = Path(root)
    if root_path.is_symlink():
        raise NonAIWorkerError("project root must not be a symlink")
    try:
        resolved_root = root_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise NonAIWorkerError("project root is unavailable") from exc
    if not resolved_root.is_dir():
        raise NonAIWorkerError("project root must be a directory")
    inventory = []
    for name, relative in DEFAULT_INVENTORY.items():
        target = resolved_root / relative
        current = resolved_root
        symlink_found = False
        missing = False
        for part in Path(relative).parts:
            current = current / part
            try:
                mode = current.lstat().st_mode
            except FileNotFoundError:
                missing = True
                break
            except OSError:
                symlink_found = True
                break
            if current.is_symlink():
                symlink_found = True
                break
        if symlink_found:
            status, evidence = "blocked", "symlink in allowlisted path"
        elif missing:
            status, evidence = "missing", relative
        else:
            try:
                status = "present" if S_ISREG(target.lstat().st_mode) else "blocked"
                evidence = relative if status == "present" else "allowlisted path is not a regular file"
            except OSError:
                status, evidence = "blocked", "filesystem metadata read failed"
        inventory.append({"name": name, "status": status, "evidence": evidence})
    summary = inventory_summary({"items": inventory})
    return {
        "worker": "non-ai-project-inventory",
        "collector_version": "1",
        "items": inventory,
        "counts": summary["counts"],
        "signals": summary["signals"],
        "execution_enabled": False,
        "file_contents_read": False,
        "filesystem_mutation_enabled": False,
        "network_access": False,
        "external_actions_enabled": False,
    }

def run_non_ai_task(task_name: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Dispatch only two allowlisted pure tasks; fail closed for other names."""
    if not isinstance(payload, Mapping):
        raise NonAIWorkerError("payload must be an object")
    if task_name == "project_inventory":
        return collect_project_inventory(payload.get("root", "."))
    if task_name == "inventory_summary":
        return inventory_summary(payload)
    if task_name == "test_result_signals":
        return test_result_signals(payload)
    if task_name == "runtime_health_signals":
        from .runtime_health import runtime_health_signals
        return runtime_health_signals(payload)
    raise NonAIWorkerError("task name is not allowlisted")
