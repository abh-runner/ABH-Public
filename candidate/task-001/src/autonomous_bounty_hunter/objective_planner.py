"""Bounded objective-to-plan compiler for ABH's P0 digital-worker foundation.

This deterministic scaffold converts a high-level objective into observable
steps, acceptance criteria, capability requirements, and approval gates. It is
not an LLM and does not execute steps or claim the plan is contextually optimal.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

MAX_OBJECTIVE = 2_000
MAX_CRITERIA = 20
MAX_CAPABILITIES = 50
MAX_BUDGET_SECONDS = 86_400
MAX_STEPS = 8

SENSITIVE_ACTION_TERMS = (
    "sign up", "signup", "register", "apply", "application", "submit",
    "send", "contact", "outreach", "purchase", "buy", "pay", "payment",
    "transfer", "withdraw", "delete", "deploy", "merge", "publish",
    "commitment", "negotiate", "identity", "passport", "tax form",
)
BLOCKED_CAPABILITIES = {"payment", "account_creation", "external_submission",
                        "external_messaging", "deployment", "merge", "identity_data"}


class ObjectivePlanningError(ValueError):
    """Invalid or unsafe objective-planning input."""


def _bounded_text(value: Any, field: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ObjectivePlanningError(f"{field}_must_be_text")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > limit:
        raise ObjectivePlanningError(f"{field}_length_invalid")
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in cleaned):
        raise ObjectivePlanningError(f"{field}_contains_control_chars")
    return cleaned


def _bounded_list(value: Any, field: str, limit: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or len(value) > limit:
        raise ObjectivePlanningError(f"{field}_list_invalid")
    result = []
    for index, item in enumerate(value):
        result.append(_bounded_text(item, f"{field}_{index}", 300))
    return result


def _task_id(objective: str) -> str:
    return "goal-" + hashlib.sha256(objective.encode("utf-8")).hexdigest()[:20]


def _contains_sensitive_action(objective: str) -> bool:
    normalized = objective.casefold()
    return any(term in normalized for term in SENSITIVE_ACTION_TERMS)


def compile_objective(
    objective: str,
    *,
    acceptance_criteria: Iterable[str] | None = None,
    available_capabilities: Iterable[str] | None = None,
    budget_seconds: int = 1_800,
    max_steps: int = 6,
) -> dict[str, Any]:
    """Create a deterministic plan; execution is always disabled in this MVP."""
    objective = _bounded_text(objective, "objective", MAX_OBJECTIVE)
    criteria = _bounded_list(acceptance_criteria, "acceptance_criteria", MAX_CRITERIA)
    capabilities = _bounded_list(available_capabilities, "available_capabilities", MAX_CAPABILITIES)
    if isinstance(budget_seconds, bool) or not isinstance(budget_seconds, int) or not 1 <= budget_seconds <= MAX_BUDGET_SECONDS:
        raise ObjectivePlanningError("budget_seconds_out_of_range")
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 3 <= max_steps <= MAX_STEPS:
        raise ObjectivePlanningError("max_steps_out_of_range")

    sensitive = _contains_sensitive_action(objective)
    normalized_capabilities = sorted(set(capabilities))
    missing = ["objective_planner"] if "objective_planner" not in normalized_capabilities else []
    if not {"research", "browser_read", "public_web_search", "public_web_read"} & set(normalized_capabilities):
        missing.append("research_or_browser_read")
    if "verification" not in normalized_capabilities:
        missing.append("independent_verification")
    if "artifact_output" not in normalized_capabilities:
        missing.append("artifact_output")

    stages = [
        ("understand", "Interpret objective and constraints",
         "Extract the requested outcome, constraints, risks, and unknowns."),
        ("discover", "Discover relevant information and tools",
         "Collect primary-source evidence and identify allowed capabilities."),
        ("plan", "Select strategy and define checkpoints",
         "Choose a bounded approach; record alternatives and blocker rules."),
        ("execute", "Perform permitted work",
         "Only use capabilities explicitly available and within scope."),
        ("verify", "Verify outcome independently",
         "Check each acceptance criterion against evidence; mark unknowns."),
        ("deliver", "Produce result and handoff",
         "Create a tangible artifact and report evidence, gaps, and next action."),
    ][:max_steps]

    steps = []
    for index, (stage, title, detail) in enumerate(stages, 1):
        required = {
            "understand": ["objective_planner"],
            "discover": ["research_or_browser_read"],
            "plan": ["objective_planner"],
            "execute": ["task_execution"],
            "verify": ["verification"],
            "deliver": ["artifact_output"],
        }[stage]
        available = all(
            req in normalized_capabilities or
            (req == "research_or_browser_read" and
             bool({"research", "browser_read", "public_web_search", "public_web_read"} & set(normalized_capabilities)))
            for req in required
        )
        steps.append({
            "step_id": f"{index:02d}-{stage}",
            "stage": stage,
            "title": title,
            "description": detail,
            "required_capabilities": required,
            "capability_available": available,
            "status": "READY" if available and stage != "execute" else "BLOCKED",
            "blocker": None if available else "required_capability_missing",
            "checkpoint_required": stage in {"discover", "execute", "verify", "deliver"},
        })

    if sensitive:
        approval_gates = [{
            "gate": "owner_approval",
            "reason": "Objective appears to involve a sensitive or external/irreversible action.",
            "action_terms_detected": True,
            "approved": False,
            "must_stop_before_action": True,
        }]
        steps = [dict(step, status="BLOCKED", blocker="owner_approval_required")
                 if step["stage"] == "execute" else step for step in steps]
    else:
        approval_gates = []

    if not criteria:
        criteria = [
            "Produce a tangible result or artifact.",
            "Provide source/evidence for factual claims.",
            "Clearly label unknowns, blockers, and unverified statements.",
            "Complete an independent verification pass.",
        ]

    return {
        "schema_version": "1.0",
        "planner": "deterministic-objective-plan-scaffold",
        "task_id": _task_id(objective),
        "objective": objective,
        "acceptance_criteria": criteria,
        "available_capabilities": normalized_capabilities,
        "missing_capabilities": sorted(set(missing)),
        "budget": {"max_seconds": budget_seconds, "max_steps": max_steps},
        "steps": steps,
        "approval_gates": approval_gates,
        "status": "PLANNED" if not missing and not sensitive else "PLANNED_WITH_BLOCKERS",
        "execution_enabled": False,
        "external_actions_enabled": False,
        "capability_assessment": "Input declarations only; capability availability is not independently tested.",
        "limitations": [
            "This planner is deterministic scaffolding, not autonomous reasoning.",
            "It does not execute tasks, use tools, or persist checkpoints.",
            "The plan requires runtime integration and capability verification before execution.",
        ],
    }


def render_objective_plan(plan: Mapping[str, Any]) -> str:
    """Render a safely escaped Markdown summary of a compiled plan."""
    objective = str(plan.get("objective", ""))
    objective = objective.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lines = [
        "# Objective plan",
        "",
        f"**Task:** {plan.get('task_id', 'unknown')}",
        f"**Status:** {plan.get('status', 'unknown')}",
        "**Execution:** disabled",
        "",
        "## Goal",
        objective,
        "",
        "## Steps",
    ]
    for step in plan.get("steps", []):
        title = str(step.get("title", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        lines.append(f"- [{step.get('status', 'UNKNOWN')}] {step.get('step_id')}: {title}")
        lines.append(f"  - Stage: {step.get('stage')}")
        lines.append(f"  - Blocker: {step.get('blocker') or 'none'}")
    lines.extend(["", "## Acceptance criteria"])
    for criterion in plan.get("acceptance_criteria", []):
        criterion = str(criterion).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        lines.append(f"- {criterion}")
    if plan.get("approval_gates"):
        lines.extend(["", "## Approval gates"])
        for gate in plan["approval_gates"]:
            lines.append(f"- {gate.get('gate')}: required before action")
    lines.extend(["", "## Limitations", *[f"- {item}" for item in plan.get("limitations", [])]])
    return "\n".join(lines) + "\n"
