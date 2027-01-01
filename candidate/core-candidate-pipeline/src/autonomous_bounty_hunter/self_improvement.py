"""Deterministic backlog planner for ABH's supervised self-improvement loop.

This module turns repository, CI, runtime, and market signals into bounded,
stable improvement candidates. It deliberately does not call an LLM, modify files,
run code, open PRs, merge, deploy, or perform external actions.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from typing import Any

from .safe_text import markdown_escape, sanitize_evidence

SEVERITY_WEIGHT = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5}
CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.65, "low": 0.35}
SOURCE_WEIGHT = {"tests": 1.25, "runtime": 1.2, "audit": 1.0, "market": 0.8}
MAX_SIGNALS = 500
MAX_TEXT = 1000
MAX_TASKS = 50


class ImprovementPlanningError(ValueError):
    """Invalid input to the bounded self-improvement planner."""


def _text(value: Any, field: str, *, required: bool = True) -> str:
    if not isinstance(value, str):
        if required:
            raise ImprovementPlanningError(f"{field} must be text")
        return ""
    value = value.strip()
    if required and not value:
        raise ImprovementPlanningError(f"{field} is required")
    if len(value) > MAX_TEXT:
        raise ImprovementPlanningError(f"{field} exceeds {MAX_TEXT} characters")
    return sanitize_evidence(value, limit=MAX_TEXT)


def _task_id(source: str, signal_id: str) -> str:
    digest = hashlib.sha256(f"{source}:{signal_id}".encode("utf-8")).hexdigest()[:16]
    return f"improve-{digest}"


def plan_improvements(
    signals: Iterable[Mapping[str, Any]], *, max_tasks: int = 20,
) -> dict[str, Any]:
    """Create a deterministic, prioritized, non-executing improvement backlog."""
    if isinstance(max_tasks, bool) or not isinstance(max_tasks, int) or not 1 <= max_tasks <= MAX_TASKS:
        raise ImprovementPlanningError(f"max_tasks must be between 1 and {MAX_TASKS}")
    if isinstance(signals, (str, bytes, Mapping)):
        raise ImprovementPlanningError("signals must be an iterable of signal objects")

    collected: list[dict[str, Any]] = []
    seen: set[str] = set()
    received = 0
    for index, raw in enumerate(signals):
        if index >= MAX_SIGNALS:
            raise ImprovementPlanningError(f"signals exceed {MAX_SIGNALS} items")
        received += 1
        if not isinstance(raw, Mapping):
            raise ImprovementPlanningError(f"signal[{index}] must be an object")
        source = _text(raw.get("source"), f"signal[{index}].source")
        if source not in SOURCE_WEIGHT:
            raise ImprovementPlanningError(f"signal[{index}].source is unsupported")
        signal_id = _text(raw.get("signal_id"), f"signal[{index}].signal_id")
        severity = _text(raw.get("severity", "medium"), f"signal[{index}].severity").lower()
        confidence = _text(raw.get("confidence", "medium"), f"signal[{index}].confidence").lower()
        if severity not in SEVERITY_WEIGHT:
            raise ImprovementPlanningError(f"signal[{index}].severity is unsupported")
        if confidence not in CONFIDENCE_WEIGHT:
            raise ImprovementPlanningError(f"signal[{index}].confidence is unsupported")
        title = _text(raw.get("title"), f"signal[{index}].title")
        recommendation = _text(raw.get("recommendation", title), f"signal[{index}].recommendation")
        evidence_value = raw.get("evidence", "")
        evidence = _text(evidence_value, f"signal[{index}].evidence", required=False)
        if evidence_value != "" and not isinstance(evidence_value, str):
            raise ImprovementPlanningError(f"signal[{index}].evidence must be text")
        key = f"{source}:{signal_id}"
        if key in seen:
            continue
        seen.add(key)
        score = round(
            SEVERITY_WEIGHT[severity] * CONFIDENCE_WEIGHT[confidence] * SOURCE_WEIGHT[source],
            2,
        )
        collected.append({
            "task_id": _task_id(source, signal_id),
            "source": source,
            "signal_id": signal_id,
            "severity": severity,
            "confidence": confidence,
            "priority_score": score,
            "title": title,
            "recommendation": recommendation,
            "evidence": evidence,
            "status": "PROPOSED",
            "execution_policy": "HUMAN_REVIEW_REQUIRED",
        })

    collected.sort(key=lambda task: (-task["priority_score"], task["task_id"]))
    selected = collected[:max_tasks]
    return {
        "schema_version": "1.0",
        "planner": "deterministic-self-improvement-backlog",
        "signals_received": received,
        "candidate_tasks": len(collected),
        "tasks_returned": len(selected),
        "truncated": len(collected) > len(selected),
        "execution_enabled": False,
        "mutation_enabled": False,
        "external_actions_enabled": False,
        "tasks": selected,
        "limitations": [
            "Signals are inputs and are not independently verified by this planner.",
            "Scores are prioritization heuristics, not expected-value estimates.",
            "Candidates require review; this planner cannot execute or apply changes.",
        ],
    }


def render_plan_markdown(plan: Mapping[str, Any]) -> str:
    """Render a planner report without interpreting signal text as markup."""
    tasks = plan.get("tasks", [])
    lines = [
        "# ABH Self-Improvement Backlog",
        "",
        f"- Candidate signals: {plan.get('signals_received', 0)}",
        f"- Tasks proposed: {plan.get('tasks_returned', 0)}",
        f"- Truncated: {bool(plan.get('truncated', False))}",
        "- Execution: disabled",
        "- File mutation: disabled",
        "- External actions: disabled",
        "",
        "## Prioritized candidates",
        "",
    ]
    if not tasks:
        lines.append("No candidates were generated.")
    for task in tasks:
        lines.extend([
            f"### {markdown_escape(task['task_id'])} — {markdown_escape(task['title'])}",
            f"- Priority score: {task['priority_score']}",
            f"- Signal: {markdown_escape(task['source'])} / {markdown_escape(task['signal_id'])}",
            f"- Severity/confidence: {markdown_escape(task['severity'])} / {markdown_escape(task['confidence'])}",
            f"- Recommendation: {markdown_escape(task['recommendation'])}",
            f"- Evidence: {markdown_escape(task['evidence']) or 'Not supplied'}",
            "- Status: PROPOSED (human review required)",
            "",
        ])
    lines.extend(["## Limitations", ""])
    lines.extend(f"- {item}" for item in plan.get("limitations", []))
    return "\n".join(lines)
