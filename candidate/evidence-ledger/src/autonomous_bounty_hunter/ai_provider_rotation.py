"""Policy-only selector for compliant, zero-cost AI provider rotation.

It selects among providers whose free quota, terms, session readiness and task
eligibility were explicitly verified. It does not invoke providers, automate
consumer UI, or retry a task after quota exhaustion.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

_ALLOWED_ROLES = {"planner", "researcher", "builder", "reviewer", "qa"}


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _exact_zero_cost(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == 0


def choose_free_provider(
    providers: Sequence[Mapping[str, Any]],
    *,
    role: str,
    input_class: str | None = None,
) -> dict[str, Any]:
    """Return one eligible provider or a fail-closed STOP result.

    Candidate fields are supplied by trusted owner-side configuration/status,
    not by task text or model output. Unknown quota is never treated as free.
    """
    if role not in _ALLOWED_ROLES:
        return {"decision": "STOP", "reason": "role_not_allowlisted", "provider": None}
    if not isinstance(input_class, str) or input_class != "public":
        return {"decision": "STOP", "reason": "only_public_data_allowed", "provider": None}
    if not isinstance(providers, Sequence) or isinstance(providers, (str, bytes)):
        return {"decision": "STOP", "reason": "provider_registry_invalid", "provider": None}

    eligible: list[tuple[int, int, str, Mapping[str, Any]]] = []
    for candidate in providers:
        if not isinstance(candidate, Mapping):
            continue
        provider_id = candidate.get("provider_id")
        if not isinstance(provider_id, str) or not provider_id or len(provider_id) > 100:
            continue
        # Every assertion must be independently verified by the operator.
        if any(candidate.get(flag) is not True for flag in (
            "enabled", "provider_allowlisted", "free_tier_verified", "terms_authorized",
            "session_ready", "task_role_supported", "data_policy_accepted",
        )):
            continue
        if not _exact_zero_cost(candidate.get("estimated_cost_usd")):
            continue
        quota_remaining = candidate.get("quota_remaining")
        if not _positive_int(quota_remaining):
            continue
        quota_unit = candidate.get("quota_unit")
        if not isinstance(quota_unit, str) or not quota_unit.strip():
            continue
        usage_count = candidate.get("usage_count", 0)
        if not isinstance(usage_count, int) or isinstance(usage_count, bool) or usage_count < 0:
            continue
        priority = candidate.get("priority", 100)
        if not isinstance(priority, int) or isinstance(priority, bool):
            continue
        eligible.append((usage_count, priority, provider_id, candidate))

    if not eligible:
        return {
            "decision": "STOP",
            "reason": "no_provider_with_verified_free_quota_and_permission",
            "provider": None,
            "paid_fallback_enabled": False,
            "quota_bypass_enabled": False,
        }

    # Fairness: prefer the least-used eligible provider, then owner-set priority,
    # then a deterministic ID tie-break. This is rotation, not quota evasion.
    usage, priority, provider_id, chosen = min(eligible, key=lambda item: (item[0], item[1], item[2]))
    return {
        "decision": "SELECT",
        "reason": "verified_free_provider_available",
        "provider": provider_id,
        "quota_remaining": chosen["quota_remaining"],
        "quota_unit": chosen["quota_unit"],
        "usage_count": usage,
        "paid_fallback_enabled": False,
        "quota_bypass_enabled": False,
        "automatic_retry_enabled": False,
        "task_execution_enabled": False,
    }
