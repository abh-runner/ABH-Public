"""Wire the persistent runtime's builder and test callbacks to isolated adapters.

The patch proposer remains an explicit dependency. Reviewer and publisher are
not provided here; the runtime must fail closed until independent adapters exist.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .candidate_builder import CandidateBuildError, IsolatedCandidateBuilder
from .sandbox_runner import DockerTestSandbox, SandboxUnavailable
from .web_session_provider import make_candidate_patch_provider, make_independent_review_provider


class CandidatePipelineError(RuntimeError):
    """Candidate pipeline failed closed."""


class CandidateSandboxPipeline:
    """Runtime-compatible candidate build and exact-commit test adapters.

    patch_provider(payload) must return a unified diff. It is deliberately not
    implemented as an AI call here: providers remain optional and policy-bound.
    """

    IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$")
    SHA_RE = re.compile(r"^[0-9a-f]{40}$")
    DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

    def __init__(
        self,
        *,
        builder: IsolatedCandidateBuilder,
        sandbox: DockerTestSandbox,
        patch_provider: Callable[[Mapping[str, Any]], str],
    ) -> None:
        self.builder = builder
        self.sandbox = sandbox
        self.patch_provider = patch_provider

    def build(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(payload, Mapping):
            raise CandidatePipelineError("task_payload_invalid")
        base = payload.get("base_commit")
        task_id = payload.get("task_id")
        data_class = payload.get("data_class")
        if (not isinstance(base, str) or not self.SHA_RE.fullmatch(base)
                or not isinstance(task_id, str)
                or not re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", task_id)):
            raise CandidatePipelineError("task_base_or_id_invalid")
        if data_class is not None and (not isinstance(data_class, str) or data_class not in {"public", "owner_approved_repo_code"}):
            raise CandidatePipelineError("candidate_data_classification_invalid")
        try:
            payload_bytes = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError):
            raise CandidatePipelineError("task_payload_not_serializable") from None
        if len(payload_bytes) > 64_000:
            raise CandidatePipelineError("task_payload_size_limit")
        patch = self.patch_provider(payload)
        if not isinstance(patch, str) or not patch.strip():
            raise CandidatePipelineError("patch_provider_empty")
        branch_suffix = re.sub(r"[^a-z0-9-]", "-", task_id.lower()).strip("-")[:40]
        if not branch_suffix:
            raise CandidatePipelineError("task_id_branch_invalid")
        try:
            result = self.builder.build(
                base_commit=base,
                branch="abh-candidate/" + branch_suffix + "-" + uuid.uuid4().hex[:10],
                patch=patch,
                task_id=task_id,
            )
        except CandidateBuildError as exc:
            raise CandidatePipelineError(str(exc)) from exc
        if (not isinstance(result, Mapping)
                or not self.SHA_RE.fullmatch(str(result.get("commit_sha", "")))
                or not self.DIGEST_RE.fullmatch(str(result.get("diff_sha256", "")))
                or not self.SHA_RE.fullmatch(str(result.get("source_sha256", "")))):
            raise CandidatePipelineError("builder_candidate_digest_invalid")
        candidate = dict(result)
        if data_class is not None:
            # Preserve the caller's explicit classification for the independent reviewer.
            # The provider adapter separately enforces owner approval for private code.
            candidate["data_class"] = data_class
        return candidate

    def read_diff_for_review(self, candidate: Mapping[str, Any]) -> str:
        """Read the exact candidate commit diff for a separate reviewer, without executing it."""
        if not isinstance(candidate, Mapping):
            raise CandidatePipelineError("review_candidate_invalid")
        workspace = candidate.get("workspace_ref")
        commit = candidate.get("commit_sha")
        expected = candidate.get("diff_sha256")
        if (not isinstance(workspace, str) or not isinstance(commit, str)
                or not self.SHA_RE.fullmatch(commit) or not isinstance(expected, str)
                or not self.DIGEST_RE.fullmatch(expected)):
            raise CandidatePipelineError("review_candidate_identity_invalid")
        head, _, _ = self._inspect_candidate(workspace)
        if head != commit:
            raise CandidatePipelineError("review_workspace_commit_mismatch")
        try:
            diff = subprocess.run(
                ["git", "-C", workspace, "show", "--format=", "--no-ext-diff", "--binary", "HEAD"],
                shell=False, check=True, capture_output=True, timeout=30,
            ).stdout.decode("utf-8").strip()
        except (OSError, subprocess.SubprocessError, UnicodeError):
            raise CandidatePipelineError("review_diff_read_failed") from None
        if not diff or len(diff) > 20_000:
            raise CandidatePipelineError("review_diff_size_limit")
        if hashlib.sha256(diff.encode("utf-8")).hexdigest() != expected:
            raise CandidatePipelineError("review_diff_digest_mismatch")
        return diff

    def cleanup_candidate(self, candidate: Mapping[str, Any]) -> None:
        """Remove a candidate worktree only if it is inside the builder-managed parent."""
        if not isinstance(candidate, Mapping):
            raise CandidatePipelineError("cleanup_candidate_invalid")
        workspace = candidate.get("workspace_ref")
        if not isinstance(workspace, str) or not workspace:
            raise CandidatePipelineError("cleanup_workspace_ref_missing")
        try:
            self.builder.cleanup(workspace)
        except CandidateBuildError as exc:
            raise CandidatePipelineError("candidate_workspace_cleanup_failed") from exc

    def _inspect_candidate(self, workspace: str) -> tuple[str, str, str]:
        path = Path(workspace)
        if (not path.is_absolute() or path.is_symlink()
                or path.parent.resolve(strict=True) != self.builder.parent
                or not path.is_dir()):
            raise CandidatePipelineError("candidate_workspace_outside_managed_parent")
        try:
            head = subprocess.run(
                ["git", "-C", str(path), "rev-parse", "HEAD"],
                shell=False, check=True, capture_output=True, timeout=15,
            ).stdout.decode("ascii").strip()
            tree = subprocess.run(
                ["git", "-C", str(path), "rev-parse", "HEAD^{tree}"],
                shell=False, check=True, capture_output=True, timeout=15,
            ).stdout.decode("ascii").strip()
            archive = subprocess.run(
                ["git", "-C", str(path), "archive", "--format=tar", "HEAD"],
                shell=False, check=True, capture_output=True, timeout=30,
            ).stdout
        except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
            raise CandidatePipelineError("candidate_commit_inspection_failed") from exc
        if not self.SHA_RE.fullmatch(head) or not self.SHA_RE.fullmatch(tree):
            raise CandidatePipelineError("candidate_git_digest_invalid")
        return head, tree, hashlib.sha256(archive).hexdigest()

    def test(self, candidate: Mapping[str, str]) -> Mapping[str, Any]:
        required = ("commit_sha", "diff_sha256", "workspace_ref")
        if not isinstance(candidate, Mapping) or any(
            not isinstance(candidate.get(key), str) or not candidate[key]
            for key in required
        ):
            raise CandidatePipelineError("candidate_evidence_fields_missing")
        if (not self.SHA_RE.fullmatch(candidate["commit_sha"]) or not self.DIGEST_RE.fullmatch(candidate["diff_sha256"]) ):
            raise CandidatePipelineError("candidate_digest_invalid")
        head, tree, source_sha256 = self._inspect_candidate(candidate["workspace_ref"])
        if head != candidate["commit_sha"]:
            raise CandidatePipelineError("candidate_workspace_commit_mismatch")
        expected_tree = candidate.get("source_sha256")
        if expected_tree is not None and (not isinstance(expected_tree, str) or not self.SHA_RE.fullmatch(expected_tree) or tree != expected_tree):
            raise CandidatePipelineError("candidate_workspace_evidence_mismatch")
        try:
            result = self.sandbox.run(candidate["workspace_ref"], "unit")
        except SandboxUnavailable as exc:
            raise CandidatePipelineError("sandbox_unavailable_fail_closed") from exc
        if not isinstance(result, Mapping) or result.get("profile") != "unit":
            raise CandidatePipelineError("sandbox_result_invalid")
        image = result.get("image")
        if not isinstance(image, str) or not self.IMAGE_RE.fullmatch(image):
            raise CandidatePipelineError("sandbox_image_not_pinned")
        output = (str(result.get("stdout", "")) + chr(10) + str(result.get("stderr", "")))[:128_000]
        count_match = re.search(r"Ran (\d+) tests?", output)
        total = int(count_match.group(1)) if count_match else 0
        skipped_match = re.search(r"skipped=(\d+)", output)
        skipped = int(skipped_match.group(1)) if skipped_match else 0
        passed = result.get("passed") is True and total > 0 and skipped == 0
        output_digest = result.get("output_sha256")
        if not isinstance(output_digest, str) or not self.DIGEST_RE.fullmatch(output_digest):
            raise CandidatePipelineError("sandbox_output_digest_missing")
        # Re-check immutable identity after the sandbox to detect unexpected workspace mutation.
        post_head, post_tree, post_source_sha256 = self._inspect_candidate(candidate["workspace_ref"])
        if post_head != head or post_tree != tree or post_source_sha256 != source_sha256:
            raise CandidatePipelineError("candidate_workspace_mutated_during_test")
        return {
            "candidate_commit": head,
            "diff_sha256": candidate["diff_sha256"],
            "passed": passed,
            "total": total,
            "passed_count": total if passed else 0,
            "failed": 0 if passed else max(1, total),
            "skipped": skipped,
            "evidence_uri": "sha256://" + output_digest,
            "output_sha256": output_digest,
            "source_sha256": source_sha256,
            "source_tree_id": tree,
            "tool_version": image[:200],
            "error_code": result.get("error_code"),
        }


def create_ui_session_runtime_adapters(
    *,
    builder: IsolatedCandidateBuilder,
    sandbox: DockerTestSandbox,
    implementer_provider: str,
    reviewer_provider: str,
    implementer_session_ready: Callable[[], bool],
    implementer_owner_approved: Callable[[], bool],
    implementer_free_usage_confirmed: Callable[[], bool],
    implementer_session: Callable[[str, str], Mapping[str, Any]],
    implementer_terms_authorized: Callable[[], bool] = lambda: False,
    reviewer_session_ready: Callable[[], bool],
    reviewer_owner_approved: Callable[[], bool],
    reviewer_free_usage_confirmed: Callable[[], bool],
    reviewer_session: Callable[[str, str], Mapping[str, Any]],
    reviewer_terms_authorized: Callable[[], bool] = lambda: False,
) -> dict[str, Any]:
    """Wire actual UI-session callbacks into the runtime's build/test/review/repair slots.

    Provider sessions must be separately configured and reviewer provider must
    differ from builder provider. Publishing remains deliberately unimplemented.
    """
    patch_provider = make_candidate_patch_provider(
        provider=implementer_provider,
        session_ready=implementer_session_ready,
        owner_approved=implementer_owner_approved,
        free_usage_confirmed=implementer_free_usage_confirmed,
        invoke_session=implementer_session,
        context_reader=builder.read_task_context,
        provider_terms_authorized=implementer_terms_authorized,
    )
    pipeline = CandidateSandboxPipeline(
        builder=builder, sandbox=sandbox, patch_provider=patch_provider,
    )
    review = make_independent_review_provider(
        provider=reviewer_provider,
        implementer_provider=implementer_provider,
        session_ready=reviewer_session_ready,
        owner_approved=reviewer_owner_approved,
        free_usage_confirmed=reviewer_free_usage_confirmed,
        invoke_session=reviewer_session,
        read_candidate_diff=pipeline.read_diff_for_review,
        provider_terms_authorized=reviewer_terms_authorized,
    )

    def repair(candidate: Mapping[str, Any], feedback: Mapping[str, Any]) -> Mapping[str, Any]:
        branch = candidate.get("branch", "")
        prefix = "abh-candidate/"
        if not isinstance(branch, str) or not branch.startswith(prefix):
            raise CandidatePipelineError("repair_candidate_branch_invalid")
        tail = branch[len(prefix):]
        match = re.fullmatch(r"([a-z0-9-]{1,50})-([a-f0-9]{10})", tail)
        if not match:
            raise CandidatePipelineError("repair_task_id_unrecoverable")
        task_id = match.group(1)
        try:
            feedback_text = json.dumps(feedback, sort_keys=True, ensure_ascii=False, allow_nan=False)[:3500]
        except (TypeError, ValueError, OverflowError):
            raise CandidatePipelineError("repair_feedback_invalid") from None
        repair_payload = {
            "task_id": task_id,
            "base_commit": candidate.get("commit_sha"),
            "title": "Repair previous candidate",
            "description": "Make the smallest corrective change to the candidate based on the review/test feedback.",
            "repair_feedback": feedback_text,
            "target_paths": candidate.get("changed_paths", []),
        }
        return pipeline.build(repair_payload)

    return {
        "pipeline": pipeline,
        "build": pipeline.build,
        "test": pipeline.test,
        "review": review,
        "repair": repair,
        "cleanup_candidate": pipeline.cleanup_candidate,
        "publish_draft": None,
        "runtime_ready": False,
        "blocked_reason": (
            "provider_terms_not_verified" if not (implementer_terms_authorized() and reviewer_terms_authorized())
            else "draft_publisher_and_evidence_source_not_connected"
        ),
    }
