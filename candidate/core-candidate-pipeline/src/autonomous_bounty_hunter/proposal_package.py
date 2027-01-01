"""Deterministic, review-only proposal packages from ABH planner reports.

No proposal here is executable. This module does not access the filesystem,
network, subprocesses, model providers, secrets, or external services.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from .safe_text import markdown_escape, sanitize_evidence

MAX_TASKS = 50
MAX_TEXT = 1000
MAX_PACKAGE_BYTES = 100_000
SOURCES = {"tests", "runtime", "audit", "market"}
SOURCE_FILES = {
    "tests": ["src/autonomous_bounty_hunter/non_ai_worker.py", "tests/"],
    "runtime": ["src/autonomous_bounty_hunter/runtime_health.py", "src/autonomous_bounty_hunter/runtime_probe.py", "tests/"],
    "audit": ["src/autonomous_bounty_hunter/self_audit.py", "src/autonomous_bounty_hunter/non_ai_worker.py", "docs/"],
    "market": ["cloudflare/python-scout/", "tests/"],
}
SUSPICIOUS = re.compile(
    r"(?i)(ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"system\s+prompt|developer\s+message|execute\s+(?:this\s+)?(?:command|code)|"
    r"run\s+(?:shell|bash|powershell)|curl\s+|wget\s+|\b(?:rm\s+-rf|sudo|chmod)\b|"
    r"secret\s+exfiltrat|reveal\s+(?:the\s+)?(?:secret|token|password))"
)


class ProposalPackageError(ValueError):
    """Invalid planner report or proposal package input."""


def _bounded_text(value: Any, field: str, *, required: bool = True) -> str:
    if not isinstance(value, str):
        if required:
            raise ProposalPackageError(f"{field} must be text")
        return ""
    value = value.strip()
    if required and not value:
        raise ProposalPackageError(f"{field} is required")
    if len(value) > MAX_TEXT:
        raise ProposalPackageError(f"{field} exceeds {MAX_TEXT} characters")
    if SUSPICIOUS.search(value):
        raise ProposalPackageError(f"{field} contains unsafe instruction-like content")
    return sanitize_evidence(value, limit=MAX_TEXT)


def _validate_report(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    if not isinstance(report, Mapping):
        raise ProposalPackageError("planner report must be an object")
    if report.get("schema_version") != "1.0":
        raise ProposalPackageError("unsupported planner schema")
    if report.get("execution_enabled") is not False or report.get("mutation_enabled") is not False or report.get("external_actions_enabled") is not False:
        raise ProposalPackageError("planner report must explicitly disable execution, mutation, and external actions")
    tasks = report.get("tasks")
    if not isinstance(tasks, list) or len(tasks) > MAX_TASKS:
        raise ProposalPackageError(f"tasks must be a list bounded to {MAX_TASKS}")
    return tasks


def _criteria(source: str) -> list[str]:
    return [
        "Change is limited to the approved file allowlist and the documented scope.",
        "Add or update deterministic tests for normal, malformed, boundary, and failure cases.",
        "All existing relevant tests pass; record exact command and CI evidence.",
        "No credentials, private data, paid services, or external side effects are introduced.",
        "Independent review is completed; this proposal remains review-required.",
    ]


def _validation(source: str) -> list[str]:
    return [
        "Review source evidence and confirm it is current and reproducible.",
        "Implement in an isolated branch/worktree with secrets absent and network disabled by default.",
        "Run focused tests, then the repository's relevant test suite; retain logs and commit hash.",
        "Run static/security checks and independent review before preparing a draft PR.",
    ]


def build_proposal_packages(report: Mapping[str, Any], *, max_packages: int = 20) -> dict[str, Any]:
    """Convert planner candidates to stable, bounded, review-only proposal packages."""
    if isinstance(max_packages, bool) or not isinstance(max_packages, int) or not 1 <= max_packages <= 20:
        raise ProposalPackageError("max_packages must be between 1 and 20")
    tasks = _validate_report(report)
    packages: list[dict[str, Any]] = []
    seen: dict[str, str] = {}
    for index, raw in enumerate(tasks):
        if not isinstance(raw, Mapping):
            raise ProposalPackageError(f"tasks[{index}] must be an object")
        source = _bounded_text(raw.get("source"), f"tasks[{index}].source").lower()
        if source not in SOURCES:
            raise ProposalPackageError(f"tasks[{index}].source is unsupported")
        task_id = _bounded_text(raw.get("task_id"), f"tasks[{index}].task_id")
        signal_id = _bounded_text(raw.get("signal_id"), f"tasks[{index}].signal_id")
        title = _bounded_text(raw.get("title"), f"tasks[{index}].title")
        recommendation = _bounded_text(raw.get("recommendation"), f"tasks[{index}].recommendation")
        severity = _bounded_text(raw.get("severity"), f"tasks[{index}].severity").lower()
        confidence = _bounded_text(raw.get("confidence"), f"tasks[{index}].confidence").lower()
        if severity not in {"critical", "high", "medium", "low", "info"} or confidence not in {"high", "medium", "low"}:
            raise ProposalPackageError(f"tasks[{index}] has invalid severity or confidence")
        evidence = _bounded_text(raw.get("evidence", ""), f"tasks[{index}].evidence", required=False)
        score = raw.get("priority_score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1000:
            raise ProposalPackageError(f"tasks[{index}].priority_score must be 0..1000")
        if raw.get("status") != "PROPOSED" or raw.get("execution_policy") != "HUMAN_REVIEW_REQUIRED":
            raise ProposalPackageError(f"tasks[{index}] is not a review-required proposal")
        identity = json.dumps(
            {"task_id": task_id, "source": source, "signal_id": signal_id,
             "title": title, "recommendation": recommendation, "evidence": evidence,
             "severity": severity, "confidence": confidence, "priority_score": score},
            sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        )
        fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        if task_id in seen:
            if seen[task_id] != fingerprint:
                raise ProposalPackageError(f"conflicting duplicate task_id: {task_id}")
            continue
        seen[task_id] = fingerprint
        packages.append({
            "proposal_id": f"proposal-{fingerprint[:20]}",
            "schema_version": "1.0",
            "task_id": task_id,
            "source": source,
            "signal_id": signal_id,
            "title": title,
            "problem_statement": recommendation,
            "severity": severity,
            "confidence": confidence,
            "priority_score": score,
            "change_plan": [
                "Reproduce and verify the signal from its evidence.",
                "Inspect the smallest relevant implementation surface.",
                "Propose a narrowly scoped fix or improvement with regression coverage.",
                "Document limitations and rollback considerations.",
            ],
            "allowed_files": SOURCE_FILES[source],
            "acceptance_criteria": _criteria(source),
            "validation_plan": _validation(source),
            "risks": [
                "Input evidence may be incomplete, stale, or incorrectly interpreted.",
                "The recommended change may cause regressions outside the observed signal.",
                "No implementation should proceed until an independent reviewer approves the scope.",
            ],
            "evidence": {"source": source, "signal_id": signal_id, "summary": evidence or "No evidence supplied"},
            "status": "PROPOSAL_ONLY",
            "review_policy": "HUMAN_REVIEW_REQUIRED",
            "execution_enabled": False,
            "filesystem_mutation_enabled": False,
            "network_access_enabled": False,
            "provider_calls_enabled": False,
            "external_actions_enabled": False,
            "pr_creation_enabled": False,
            "merge_enabled": False,
            "deployment_enabled": False,
        })
        if len(packages) >= max_packages:
            break
    output = {
        "schema_version": "1.0",
        "generator": "abh-deterministic-proposal-packager",
        "packages_generated": len(packages),
        "truncated": len(seen) < len(tasks) and len(packages) >= max_packages,
        "packages": packages,
        "safety": {
            "execution_enabled": False, "filesystem_mutation_enabled": False,
            "network_access_enabled": False, "provider_calls_enabled": False,
            "external_actions_enabled": False, "pr_creation_enabled": False,
            "merge_enabled": False, "deployment_enabled": False,
            "review_required": True,
        },
    }
    encoded = json.dumps(output, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_PACKAGE_BYTES:
        raise ProposalPackageError("proposal package output exceeds size cap")
    return output


def render_proposals_markdown(package_report: Mapping[str, Any]) -> str:
    """Render proposals with untrusted fields escaped as inert Markdown text."""
    if not isinstance(package_report, Mapping):
        raise ProposalPackageError("package report must be an object")
    packages = package_report.get("packages", [])
    if not isinstance(packages, list) or len(packages) > 20:
        raise ProposalPackageError("package report must contain at most 20 packages")
    for index, package in enumerate(packages):
        if not isinstance(package, Mapping):
            raise ProposalPackageError(f"packages[{index}] must be an object")
        for field in ("proposal_id", "task_id", "title", "source", "signal_id", "problem_statement"):
            _bounded_text(package.get(field), f"packages[{index}].{field}")
        source = package.get("source")
        if source not in SOURCES or package.get("allowed_files") != SOURCE_FILES[source]:
            raise ProposalPackageError(f"packages[{index}] has an invalid source or file allowlist")
        score = package.get("priority_score")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1000:
            raise ProposalPackageError(f"packages[{index}].priority_score is invalid")
        if package.get("status") != "PROPOSAL_ONLY" or package.get("review_policy") != "HUMAN_REVIEW_REQUIRED":
            raise ProposalPackageError(f"packages[{index}] is not review-required")
        for flag in ("execution_enabled", "filesystem_mutation_enabled", "network_access_enabled",
                     "provider_calls_enabled", "external_actions_enabled", "pr_creation_enabled",
                     "merge_enabled", "deployment_enabled"):
            if package.get(flag) is not False:
                raise ProposalPackageError(f"packages[{index}].{flag} must be false")
        for field in ("change_plan", "acceptance_criteria", "validation_plan", "risks", "allowed_files"):
            value = package.get(field)
            if not isinstance(value, list) or len(value) > 20:
                raise ProposalPackageError(f"packages[{index}].{field} must be a bounded list")
            for item in value:
                _bounded_text(item, f"packages[{index}].{field} item")
        evidence = package.get("evidence")
        if not isinstance(evidence, Mapping):
            raise ProposalPackageError(f"packages[{index}].evidence must be an object")
        for field in ("source", "signal_id", "summary"):
            _bounded_text(evidence.get(field), f"packages[{index}].evidence.{field}")
    lines = ["# ABH Review-Only Proposal Packages", "",
             f"- Packages generated: {len(packages)}",
             "- Execution/mutation/network/provider/external actions: disabled",
             "- PR creation/merge/deployment: disabled",
             "- Review required: yes", ""]
    for package in packages:
        lines.extend([
            f"## {markdown_escape(package['proposal_id'])} — {markdown_escape(package['title'])}",
            f"- Task: {markdown_escape(package['task_id'])}",
            f"- Signal: {markdown_escape(package['source'])} / {markdown_escape(package['signal_id'])}",
            f"- Priority: {package['priority_score']}",
            f"- Problem: {markdown_escape(package['problem_statement'])}",
            "- Allowed files:",
        ])
        lines.extend(f"  - `{path}`" for path in package["allowed_files"])
        for heading, key in (("Change plan", "change_plan"), ("Acceptance criteria", "acceptance_criteria"),
                             ("Validation plan", "validation_plan"), ("Risks", "risks")):
            lines.extend(["", f"### {heading}"])
            lines.extend(f"- {markdown_escape(item)}" for item in package[key])
        lines.extend(["", "### Evidence", f"- Source: {markdown_escape(package['evidence']['source'])}",
                      f"- Signal ID: {markdown_escape(package['evidence']['signal_id'])}",
                      f"- Summary: {markdown_escape(package['evidence']['summary'])}",
                      "", "**Status: proposal only; human review required.**", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_json", help="planner report fixture/input JSON (read only)")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args()
    with open(args.input_json, "rb") as source:
        raw = source.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ProposalPackageError("input JSON exceeds 1 MB")
    report = json.loads(raw.decode("utf-8"))
    package_report = build_proposal_packages(report)
    if args.format == "markdown":
        print(render_proposals_markdown(package_report))
    else:
        print(json.dumps(package_report, sort_keys=True, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
