"""Policy-gated provider bridge for human-facing AI web sessions.

This is an adapter contract, not browser automation. A host may inject a
supported, already-authenticated UI session callback. It must not bypass login,
CAPTCHA, MFA, rate limits, provider controls, or terms; interrupted sessions
fail closed. No API keys, credentials, raw prompts, or responses are persisted.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any

ALLOWED_UI_PROVIDERS = {"chatgpt_web", "claude_web", "gemini_web"}
UI_AUTOMATION_BLOCKED_PROVIDERS = {"chatgpt_web"}
ALLOWED_ROLES = {"planner", "researcher", "builder", "reviewer", "qa"}
MAX_PROMPT_CHARS = 8_000
MAX_OUTPUT_CHARS = 20_000


class WebSessionProviderError(RuntimeError):
    """Sanitized failure from an interactive AI web-session bridge."""


class ClassifiedPatch(str):
    """Patch text tagged with the data class actually used to build its prompt."""

    def __new__(cls, text: str, data_class: str) -> "ClassifiedPatch":
        patch = super().__new__(cls, text)
        patch.data_class = data_class
        return patch


def invoke_web_session_provider(
    *,
    provider: str,
    role: str,
    prompt: str,
    task_id: str,
    session_ready: bool,
    owner_approved: bool,
    free_usage_confirmed: bool,
    provider_terms_authorized: bool = False,
    data_class: str | None = None,
    invoke_session: Callable[[str, str], Mapping[str, Any]] | None,
) -> dict[str, Any]:
    """Call an injected UI-session connector only after strict local checks.

    The injected connector receives (role, prompt) and returns {text, completed}.
    It is responsible for using an official/supported browser interaction path.
    This adapter never performs login or retries and rejects incomplete sessions.
    """
    if provider not in ALLOWED_UI_PROVIDERS:
        raise WebSessionProviderError("provider_not_allowlisted")
    if provider in UI_AUTOMATION_BLOCKED_PROVIDERS:
        raise WebSessionProviderError("provider_ui_automation_disallowed")
    if role not in ALLOWED_ROLES:
        raise WebSessionProviderError("role_not_allowlisted")
    if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", task_id):
        raise WebSessionProviderError("task_id_invalid")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
        raise WebSessionProviderError("prompt_invalid_or_too_large")
    if data_class not in {"public", "owner_approved_repo_code"}:
        raise WebSessionProviderError("data_class_not_allowlisted")
    if data_class == "owner_approved_repo_code" and owner_approved is not True:
        raise WebSessionProviderError("private_code_requires_owner_approval")
    if session_ready is not True or owner_approved is not True or free_usage_confirmed is not True:
        raise WebSessionProviderError("session_or_owner_preflight_missing")
    if provider_terms_authorized is not True:
        raise WebSessionProviderError("provider_terms_not_verified")
    if invoke_session is None or not callable(invoke_session):
        raise WebSessionProviderError("ui_session_connector_unavailable")
    try:
        result = invoke_session(role, prompt)
    except Exception as exc:
        # Deliberately discard connector exception text (could contain sensitive data).
        raise WebSessionProviderError("ui_session_invocation_failed") from None
    if not isinstance(result, Mapping) or result.get("completed") is not True:
        raise WebSessionProviderError("ui_session_incomplete_or_interrupted")
    text = result.get("text")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_OUTPUT_CHARS:
        raise WebSessionProviderError("provider_output_invalid")
    return {
        "provider": provider,
        "role": role,
        "task_id": task_id,
        "status": "COMPLETED",
        "text": text,
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        "output_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "prompt_persisted": False,
        "credentials_persisted": False,
        "api_used": False,
        "retry_count": 0,
        "external_actions_enabled": False,
    }


def make_candidate_patch_provider(
    *,
    provider: str,
    session_ready: Callable[[], bool],
    owner_approved: Callable[[], bool],
    free_usage_confirmed: Callable[[], bool],
    invoke_session: Callable[[str, str], Mapping[str, Any]],
    context_reader: Callable[[Mapping[str, Any]], str] | None = None,
    provider_terms_authorized: Callable[[], bool] = lambda: False,
) -> Callable[[Mapping[str, Any]], str]:
    """Create a candidate-patch callback for CandidateSandboxPipeline.

    Owner/session/free-tier facts are checked for each task, not cached. Every
    prompt must be explicitly classified as public or owner-approved repo code.
    The returned text must look like a
    unified diff; the downstream candidate builder independently validates it.
    """
    def provide(payload: Mapping[str, Any]) -> str:
        if not isinstance(payload, Mapping):
            raise WebSessionProviderError("candidate_task_invalid")
        task_id = payload.get("task_id")
        summary = payload.get("summary", payload.get("title"))
        details = payload.get("description", payload.get("acceptance_criteria", ""))
        repair_feedback = payload.get("repair_feedback", "")
        if not isinstance(summary, str) or not summary.strip() or len(summary) > 2000:
            raise WebSessionProviderError("candidate_summary_invalid")
        if not isinstance(details, str) or len(details) > 5000:
            raise WebSessionProviderError("candidate_details_invalid")
        if not isinstance(repair_feedback, str) or len(repair_feedback) > 4000:
            raise WebSessionProviderError("candidate_repair_feedback_invalid")
        context = ""
        data_class = payload.get("data_class")
        if context_reader is not None:
            try:
                context = context_reader(payload)
            except Exception:
                raise WebSessionProviderError("repository_context_unavailable") from None
            if not isinstance(context, str) or len(context) > 3500:
                raise WebSessionProviderError("repository_context_invalid_or_too_large")
            if context.strip():
                data_class = "owner_approved_repo_code"
        if data_class not in {"public", "owner_approved_repo_code"}:
            raise WebSessionProviderError("candidate_data_classification_required")
        prompt = (
            "Generate a minimal unified diff only. Do not execute commands, "
            "request secrets, alter deployment configuration, or add external actions.\n"
            f"Task: {summary[:1200]}\nAcceptance/details: {details[:1800]}\n"
            f"Repair feedback (if any): {repair_feedback[:1000]}\n"
            f"Repository source context (owner-approved, redacted):\n{context}\n"
            "Output a unified diff with file paths and hunks; no markdown fences."
        )
        if len(prompt) > MAX_PROMPT_CHARS:
            raise WebSessionProviderError("candidate_prompt_size_limit")
        result = invoke_web_session_provider(
            provider=provider, role="builder", prompt=prompt, task_id=task_id,
            session_ready=session_ready(), owner_approved=owner_approved(),
            free_usage_confirmed=free_usage_confirmed(),
            provider_terms_authorized=provider_terms_authorized(), data_class=data_class,
            invoke_session=invoke_session,
        )
        patch = result["text"].strip() + "\n"
        if not (patch.startswith("diff --git ") or patch.startswith("--- ")) or "\n+++ " not in patch or "\n@@ " not in patch:
            raise WebSessionProviderError("provider_output_not_unified_diff")
        return ClassifiedPatch(patch, data_class)
    return provide


def make_independent_review_provider(
    *,
    provider: str,
    implementer_provider: str,
    session_ready: Callable[[], bool],
    owner_approved: Callable[[], bool],
    free_usage_confirmed: Callable[[], bool],
    invoke_session: Callable[[str, str], Mapping[str, Any]],
    read_candidate_diff: Callable[[Mapping[str, Any]], str],
    provider_terms_authorized: Callable[[], bool] = lambda: False,
) -> Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]]:
    """Create a separate-provider reviewer callback for the runtime.

    The reviewer provider must differ from the implementer provider. Review is
    bound to the exact commit and diff hash and must return strict JSON.
    """
    if provider not in ALLOWED_UI_PROVIDERS or implementer_provider not in ALLOWED_UI_PROVIDERS:
        raise WebSessionProviderError("review_provider_not_allowlisted")
    if provider == implementer_provider:
        raise WebSessionProviderError("review_provider_must_be_independent")

    def review(candidate: Mapping[str, Any], test_result: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(candidate, Mapping) or not isinstance(test_result, Mapping):
            raise WebSessionProviderError("review_input_invalid")
        commit = candidate.get("commit_sha")
        diff_hash = candidate.get("diff_sha256")
        implementer = candidate.get("implementer_id")
        if (not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)
                or not isinstance(diff_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", diff_hash)
                or not isinstance(implementer, str) or not implementer.strip()):
            raise WebSessionProviderError("review_candidate_binding_invalid")
        if test_result.get("candidate_commit") != commit or test_result.get("diff_sha256") != diff_hash or test_result.get("passed") is not True:
            raise WebSessionProviderError("review_requires_matching_passed_tests")
        data_class = candidate.get("data_class")
        if data_class not in {"public", "owner_approved_repo_code"}:
            raise WebSessionProviderError("review_data_classification_required")
        if not callable(read_candidate_diff):
            raise WebSessionProviderError("review_diff_reader_unavailable")
        try:
            diff = read_candidate_diff(candidate)
        except Exception:
            raise WebSessionProviderError("review_diff_read_failed") from None
        if not isinstance(diff, str) or not diff.strip() or len(diff) > 4_000:
            raise WebSessionProviderError("review_diff_invalid_or_too_large")
        prompt = (
            "Act as an independent security and quality reviewer. Do not implement changes. "
            "Review only the exact candidate metadata below. Return ONLY valid JSON with keys "
            "approved (boolean), findings (array of objects with severity INFO|LOW|MEDIUM|HIGH|CRITICAL, "
            "resolved (boolean), description (string)). Flag correctness, security, tests, scope, "
            "secret leakage, unsafe paths, and regressions. Reject if uncertain.\n"
            f"Candidate commit: {commit}\nDiff SHA256: {diff_hash}\n"
            f"Implementer identity: {implementer}\nTest evidence: {json.dumps(dict(test_result), sort_keys=True)[:1000]}\n"
            "Exact candidate diff follows:\n" + diff
        )
        result = invoke_web_session_provider(
            provider=provider, role="reviewer", prompt=prompt,
            task_id="review-" + commit[:16], session_ready=session_ready(),
            owner_approved=owner_approved(), free_usage_confirmed=free_usage_confirmed(),
            provider_terms_authorized=provider_terms_authorized(),
            data_class=data_class, invoke_session=invoke_session,
        )
        try:
            parsed = json.loads(result["text"])
        except (json.JSONDecodeError, TypeError):
            raise WebSessionProviderError("review_output_not_json") from None
        if not isinstance(parsed, Mapping) or not isinstance(parsed.get("approved"), bool) or not isinstance(parsed.get("findings"), list):
            raise WebSessionProviderError("review_output_schema_invalid")
        return {
            "reviewer_id": provider + ":independent-ui-reviewer",
            "implementer_id": implementer,
            "candidate_commit": commit,
            "reviewed_diff_sha256": diff_hash,
            "approved": parsed["approved"],
            "findings": parsed["findings"],
            "evidence_uri": "sha256://" + result["output_sha256"],
        }
    return review
