"""Fail-closed rotating dispatcher for already-approved free AI adapters.

This composes provider selection with injected adapters. It intentionally does
not implement browser automation, login, quota scraping, or network access.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .ai_provider_rotation import choose_free_provider

_ALLOWED_ROLES = {"planner", "researcher", "builder", "reviewer", "qa"}
MAX_PROMPT_CHARS = 12000


class FreeAIRotationDispatchError(RuntimeError):
    """Dispatch blocked by free-only provider policy."""


def make_free_ai_dispatcher(
    *,
    providers: Callable[[], Sequence[Mapping[str, Any]]],
    adapters: Mapping[str, Callable[[str, str], Mapping[str, Any]]],
    owner_approved: Callable[[], bool],
    prompt_data_class: Callable[[str, str], str] | None = None,
) -> Callable[[str, str, str], Mapping[str, Any]]:
    """Create a role/task dispatcher over injected, already-approved adapters.

    Adapters receive only (task_id, prompt). Provider status must be refreshed
    per call. This factory never discovers or activates adapters on its own.
    """
    if not isinstance(adapters, Mapping) or any(not isinstance(key, str) or not callable(value) for key, value in adapters.items()):
        raise FreeAIRotationDispatchError("adapter_registry_invalid")

    def dispatch(role: str, task_id: str, prompt: str) -> Mapping[str, Any]:
        if not callable(owner_approved) or owner_approved() is not True:
            raise FreeAIRotationDispatchError("owner_approval_missing")
        if role not in _ALLOWED_ROLES:
            raise FreeAIRotationDispatchError("role_not_allowlisted")
        if not isinstance(task_id, str) or not task_id or len(task_id) > 100:
            raise FreeAIRotationDispatchError("task_id_invalid")
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
            raise FreeAIRotationDispatchError("prompt_invalid_or_too_large")
        if not callable(prompt_data_class):
            raise FreeAIRotationDispatchError("prompt_data_classification_required")
        try:
            data_class = prompt_data_class(role, task_id)
        except Exception:
            raise FreeAIRotationDispatchError("data_classification_unavailable") from None
        if not isinstance(data_class, str) or data_class != "public":
            raise FreeAIRotationDispatchError("only_public_data_allowed")
        try:
            registry = providers()
        except Exception:
            raise FreeAIRotationDispatchError("provider_status_unavailable") from None
        selected = choose_free_provider(registry, role=role, input_class=data_class)
        if selected.get("decision") != "SELECT":
            raise FreeAIRotationDispatchError(selected.get("reason", "no_eligible_free_provider"))
        provider_id = selected["provider"]
        adapter = adapters.get(provider_id)
        if not callable(adapter):
            raise FreeAIRotationDispatchError("selected_provider_adapter_missing")
        try:
            result = adapter(task_id, prompt)
        except Exception:
            # No automatic retries, provider switching after errors, or paid fallback.
            raise FreeAIRotationDispatchError("provider_call_failed_no_retry") from None
        if not isinstance(result, Mapping) or not isinstance(result.get("text"), str) or not result["text"].strip():
            raise FreeAIRotationDispatchError("provider_output_invalid")
        return {
            "provider": provider_id,
            "role": role,
            "task_id": task_id,
            "text": result["text"][:20000],
            "quota_remaining_at_selection": selected["quota_remaining"],
            "quota_unit": selected["quota_unit"],
            "paid_fallback_enabled": False,
            "automatic_retry_enabled": False,
        }

    return dispatch
