"""Build bounded candidate commits in disposable Git worktrees.

This adapter applies a supplied unified diff only to explicitly allowed,
non-protected paths. It never pushes, opens PRs, or runs candidate code.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .safe_text import sanitize_evidence

MAX_PATCH_BYTES = 256_000
MAX_CHANGED_FILES = 30
DEFAULT_ALLOWED_ROOTS = ("src/", "tests/", "docs/")
PROTECTED_PATHS = (
    ".github/", "secrets/", "infra/production/", "deploy/", "cloudflare/",
    # The autonomous builder must never rewrite its own safety boundary or
    # runtime control plane. These paths require a human-maintained change.
    "src/autonomous_bounty_hunter/candidate_builder.py",
    "src/autonomous_bounty_hunter/candidate_pipeline.py",
    "src/autonomous_bounty_hunter/sandbox_runner.py",
    "src/autonomous_bounty_hunter/self_improvement_runtime.py",
    "src/autonomous_bounty_hunter/ai_gateway_policy.py",
    "src/autonomous_bounty_hunter/ai_provider_rotation.py",
    "src/autonomous_bounty_hunter/ai_quota_ledger.py",
    "src/autonomous_bounty_hunter/free_ai_dispatcher.py",
    "src/autonomous_bounty_hunter/free_ai_candidate_adapter.py",
    "src/autonomous_bounty_hunter/web_session_provider.py",
    "src/autonomous_bounty_hunter/playwright_web_session_connector.py",
    "src/autonomous_bounty_hunter/runtime_health.py",
    "src/autonomous_bounty_hunter/runtime_probe.py",
    "src/autonomous_bounty_hunter/self_audit.py",
    "src/autonomous_bounty_hunter/self_improvement_cycle.py",
    "tests/test_candidate_builder.py",
    "tests/test_candidate_pipeline.py",
    "tests/test_sandbox_runner.py",
    "tests/test_self_improvement_runtime.py",
    "tests/test_ai_gateway_policy.py",
    "tests/test_ai_provider_rotation.py",
    "tests/test_ai_quota_ledger.py",
    "tests/test_free_ai_dispatcher.py",
    "tests/test_free_ai_candidate_adapter.py",
    "tests/test_web_session_provider.py",
    "tests/test_playwright_web_session_connector.py",
)
DIFF_PATH_RE = re.compile(r"^diff --git a/(.+) b/(.+)$")


class CandidateBuildError(RuntimeError):
    """Candidate creation failed closed."""


def _run_git(repo: Path, *args: str, timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args], shell=False, check=False,
            capture_output=True, timeout=timeout,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CandidateBuildError("git_command_unavailable_or_timeout") from exc
    if proc.returncode:
        raise CandidateBuildError("git_command_failed:" + proc.stderr.decode("utf-8", "replace")[-1500:])
    return proc.stdout.decode("utf-8", "replace").strip()


def _safe_path(path: str, roots: tuple[str, ...]) -> bool:
    if (not path or path.startswith("/") or "\\" in path or
            any(ord(c) < 32 for c in path) or
            any(part in {"", ".", ".."} for part in path.split("/"))):
        return False
    if path.startswith(PROTECTED_PATHS) or path in {".git", ".gitmodules"}:
        return False
    return any(path.startswith(root) for root in roots)


def validate_patch(patch: str, allowed_roots: tuple[str, ...] = DEFAULT_ALLOWED_ROOTS) -> list[str]:
    if not isinstance(patch, str) or not patch.strip():
        raise CandidateBuildError("patch_empty")
    if len(patch.encode("utf-8")) > MAX_PATCH_BYTES:
        raise CandidateBuildError("patch_size_limit")
    if "GIT binary patch" in patch or "Binary files " in patch:
        raise CandidateBuildError("binary_patch_rejected")
    if re.search(r"^(?:new file mode|deleted file mode|old mode|new mode) 120000|^(?:new file mode|deleted file mode|old mode|new mode) 160000", patch, re.M):
        raise CandidateBuildError("symlink_or_submodule_change_rejected")
    blocks = re.split(r"(?m)(?=^diff --git )", patch)
    paths: list[str] = []
    for block in blocks:
        if not block.strip():
            continue
        lines = block.splitlines()
        if not lines or not lines[0].startswith("diff --git "):
            raise CandidateBuildError("diff_block_unexpected_content")
        match = DIFF_PATH_RE.fullmatch(lines[0])
        if not match:
            raise CandidateBuildError("diff_header_invalid")
        old, new = match.groups()
        if old != new:
            raise CandidateBuildError("rename_rejected")
        if not _safe_path(new, allowed_roots):
            raise CandidateBuildError("path_not_allowlisted:" + new[:180])
        file_headers = [line for line in lines if line.startswith("--- ") or line.startswith("+++ ")]
        if len(file_headers) != 2 or not file_headers[0].startswith("--- a/") or not file_headers[1].startswith("+++ b/"):
            raise CandidateBuildError("patch_file_headers_invalid")
        old_header = file_headers[0][6:]
        new_header = file_headers[1][6:]
        if old_header != old or new_header != new:
            raise CandidateBuildError("patch_file_header_mismatch")
        paths.append(new)
    if not paths:
        raise CandidateBuildError("no_diff_file_headers")
    if len(paths) > MAX_CHANGED_FILES or len(set(paths)) != len(paths):
        raise CandidateBuildError("changed_file_count_or_duplicate_path")
    return paths


class IsolatedCandidateBuilder:
    """Create a private branch/worktree and commit an allowlisted patch."""

    def __init__(self, *, repo_path: str | Path, workspace_parent: str | Path | None = None,
                 allowed_roots: tuple[str, ...] = DEFAULT_ALLOWED_ROOTS,
                 implementer_id: str = "abh-deterministic-builder"):
        repo = Path(repo_path)
        if not repo.is_absolute() or repo.is_symlink():
            raise CandidateBuildError("repo_path_must_be_absolute_non_symlink")
        try:
            self.repo = repo.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise CandidateBuildError("repo_path_unavailable") from exc
        if not (self.repo / ".git").exists():
            raise CandidateBuildError("repo_not_git_worktree")
        if not allowed_roots or any(not root.endswith("/") or root.startswith("/") for root in allowed_roots):
            raise CandidateBuildError("allowed_roots_invalid")
        self.allowed_roots = allowed_roots
        self.implementer_id = implementer_id[:200]
        parent = Path(workspace_parent) if workspace_parent else Path(tempfile.gettempdir()) / "abh-candidates"
        if not parent.is_absolute() or parent.is_symlink():
            raise CandidateBuildError("workspace_parent_invalid")
        parent.mkdir(parents=True, exist_ok=True)
        self.parent = parent.resolve(strict=True)

    def read_task_context(self, payload: dict[str, Any]) -> str:
        """Read only explicitly targeted, bounded, allowlisted source files for an AI task."""
        if not isinstance(payload, dict):
            raise CandidateBuildError("context_payload_invalid")
        paths = payload.get("target_paths", payload.get("files", []))
        if not isinstance(paths, list) or len(paths) > 5:
            raise CandidateBuildError("context_paths_invalid")
        output = []
        total = 0
        blocked_names = {".env", "credentials.json", "secrets.json", "id_rsa", "id_ed25519"}
        blocked_terms = ("secret", "credential", "token", "password", "private_key", "wallet")
        for raw in paths:
            if not isinstance(raw, str) or not raw or len(raw) > 240 or raw.startswith("/") or chr(92) in raw:
                raise CandidateBuildError("context_path_invalid")
            parts = raw.split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise CandidateBuildError("context_path_traversal")
            if raw in blocked_names or any(term in raw.lower() for term in blocked_terms):
                raise CandidateBuildError("context_sensitive_path_blocked")
            if not any(raw.startswith(root) for root in self.allowed_roots):
                raise CandidateBuildError("context_path_outside_allowed_roots")
            file_path = self.repo / raw
            if file_path.is_symlink():
                raise CandidateBuildError("context_symlink_blocked")
            try:
                resolved = file_path.resolve(strict=True)
                if not resolved.is_relative_to(self.repo):
                    raise CandidateBuildError("context_path_escape")
                if not resolved.is_file() or resolved.stat().st_size > 3_000:
                    raise CandidateBuildError("context_file_size_or_type_blocked")
                text = resolved.read_text(encoding="utf-8")
            except CandidateBuildError:
                raise
            except (OSError, UnicodeError, RuntimeError):
                raise CandidateBuildError("context_file_unavailable") from None
            safe = sanitize_evidence(text, limit=3_000)
            section = "File: " + raw + "\n" + safe + "\n\n"
            if total + len(section) > 3_500:
                raise CandidateBuildError("context_total_size_limit")
            output.append(section)
            total += len(section)
        return "".join(output)

    def build(self, *, base_commit: str, branch: str, patch: str, task_id: str) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{40}", base_commit):
            raise CandidateBuildError("base_commit_sha_invalid")
        if not re.fullmatch(r"abh-candidate/[a-z0-9][a-z0-9-]{0,50}", branch):
            raise CandidateBuildError("candidate_branch_name_invalid")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", task_id):
            raise CandidateBuildError("task_id_invalid")
        paths = validate_patch(patch, self.allowed_roots)
        if _run_git(self.repo, "status", "--porcelain"):
            raise CandidateBuildError("source_repository_dirty")
        if _run_git(self.repo, "rev-parse", base_commit) != base_commit:
            raise CandidateBuildError("base_commit_not_resolved")
        workspace = self.parent / (task_id + "-" + hashlib.sha256(branch.encode()).hexdigest()[:10])
        if workspace.exists() or workspace.is_symlink():
            raise CandidateBuildError("workspace_already_exists")
        try:
            _run_git(self.repo, "worktree", "add", "--detach", str(workspace), base_commit, timeout=120)
            _run_git(workspace, "switch", "-c", branch)
            patch_file = workspace / ".abh-candidate.patch"
            patch_file.write_text(patch, encoding="utf-8")
            # Reject any pre-existing symlink in the path chain before applying.
            for rel in paths:
                cursor = workspace
                for part in rel.split("/")[:-1]:
                    cursor = cursor / part
                    if cursor.is_symlink():
                        raise CandidateBuildError("patch_parent_symlink_rejected")
                target = workspace / rel
                if target.is_symlink():
                    raise CandidateBuildError("patch_target_symlink_rejected")
            _run_git(workspace, "apply", "--check", "--whitespace=error", str(patch_file))
            _run_git(workspace, "apply", "--whitespace=error", str(patch_file))
            patch_file.unlink()
            changed = _run_git(workspace, "diff", "--name-only", "-z").split("\0")
            changed = [p for p in changed if p]
            if not changed or set(changed) != set(paths) or any(not _safe_path(p, self.allowed_roots) for p in changed):
                raise CandidateBuildError("post_apply_path_policy_failed")
            raw = _run_git(workspace, "diff", "--raw")
            if re.search(r"(?m)^:.* (?:120000|160000) ", raw):
                raise CandidateBuildError("symlink_or_submodule_change_rejected")
            _run_git(workspace, "add", "--", *changed)
            _run_git(workspace, "-c", "user.name=ABH Candidate Builder",
                     "-c", "user.email=abh-builder@users.noreply.github.com",
                     "commit", "--no-verify", "-m", "ABH candidate: " + task_id)
            commit = _run_git(workspace, "rev-parse", "HEAD")
            diff = _run_git(workspace, "show", "--format=", "--no-ext-diff", "--binary", "HEAD")
            diff_hash = hashlib.sha256(diff.encode()).hexdigest()
            source_hash = _run_git(workspace, "rev-parse", "HEAD^{tree}")
            return {
                "branch": branch, "commit_sha": commit, "diff_sha256": diff_hash,
                "implementer_id": self.implementer_id, "workspace_ref": str(workspace),
                "changed_paths": changed, "source_sha256": source_hash,
                "status": "CANDIDATE_COMMITTED_NOT_PUSHED",
            }
        except Exception:
            if workspace.exists():
                try:
                    _run_git(self.repo, "worktree", "remove", "--force", str(workspace), timeout=30)
                except CandidateBuildError:
                    shutil.rmtree(workspace, ignore_errors=True)
            raise

    def cleanup(self, workspace_ref: str) -> None:
        path = Path(workspace_ref)
        if not path.is_absolute() or path.parent != self.parent or path.is_symlink():
            raise CandidateBuildError("workspace_ref_outside_managed_parent")
        _run_git(self.repo, "worktree", "remove", "--force", str(path), timeout=30)
