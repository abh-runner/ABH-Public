"""Fail-closed Docker runner for bounded repository verification.

This adapter is intentionally test-only: it never executes task-supplied commands,
mounts the source workspace read-only, disables networking, and requires an
immutable image digest. Docker must be installed and configured by the host.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

MAX_OUTPUT_BYTES = 64_000
MAX_TIMEOUT_SECONDS = 900
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$")
PROFILES: dict[str, tuple[str, ...]] = {
    "unit": ("python", "-m", "unittest", "discover", "-s", "tests", "-v"),
    "compile": ("python", "-m", "compileall", "-q", "src", "tests"),
}


class SandboxUnavailable(RuntimeError):
    """Sandbox requirements are missing or invalid; execution must not fall back."""


def _validated_workspace(path: str | Path) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise SandboxUnavailable("workspace_must_be_absolute")
    cursor = Path(candidate.anchor)
    for part in candidate.parts[1:]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise SandboxUnavailable("workspace_symlink_rejected")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SandboxUnavailable("workspace_path_unavailable") from exc
    git_dir = resolved / ".git"
    if git_dir.is_symlink():
        raise SandboxUnavailable("workspace_git_metadata_symlink_rejected")
    if not resolved.is_dir() or not git_dir.exists():
        raise SandboxUnavailable("workspace_must_be_git_repository")
    return resolved


def _bounded_output(value: bytes) -> str:
    clipped = value[-MAX_OUTPUT_BYTES:]
    text = clipped.decode("utf-8", errors="replace")
    if len(value) > MAX_OUTPUT_BYTES:
        return "[output truncated to last 64 KiB]\n" + text
    return text


class DockerTestSandbox:
    """Run a fixed verification profile in a hardened, networkless container."""

    def __init__(
        self,
        *,
        image: str,
        docker_binary: str = "docker",
        timeout_seconds: int = 300,
        cpu_limit: str = "1",
        memory_limit: str = "1g",
        pids_limit: int = 128,
    ) -> None:
        if not IMAGE_RE.fullmatch(image):
            raise SandboxUnavailable("image_must_be_pinned_by_sha256_digest")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout_seconds must be 1..900")
        if not re.fullmatch(r"(?:0\.[1-9]|[1-9][0-9]?)", cpu_limit):
            raise ValueError("cpu_limit invalid")
        if not re.fullmatch(r"[1-9][0-9]*(?:m|g)", memory_limit):
            raise ValueError("memory_limit invalid")
        if isinstance(pids_limit, bool) or not isinstance(pids_limit, int) or not 16 <= pids_limit <= 512:
            raise ValueError("pids_limit must be 16..512")
        self.image = image
        self.docker_binary = docker_binary
        self.timeout_seconds = timeout_seconds
        self.cpu_limit = cpu_limit
        self.memory_limit = memory_limit
        self.pids_limit = pids_limit

    def run(self, workspace: str | Path, profile: str) -> dict[str, Any]:
        if profile not in PROFILES:
            raise SandboxUnavailable("verification_profile_not_allowlisted")
        root = _validated_workspace(workspace)
        docker = shutil.which(self.docker_binary)
        if docker is None:
            raise SandboxUnavailable("docker_not_found_no_unsandboxed_fallback")
        command = [
            docker, "run", "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65532:65532",
            f"--pids-limit={self.pids_limit}",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--volume", f"{root}:/workspace:ro",
            "--workdir=/workspace",
            "--env=HOME=/tmp",
            "--env=PYTHONDONTWRITEBYTECODE=1",
            self.image,
            *PROFILES[profile],
        ]
        try:
            completed = subprocess.run(
                command, shell=False, check=False, capture_output=True,
                timeout=self.timeout_seconds, env={"PATH": os.environ.get("PATH", "")},
            )
        except subprocess.TimeoutExpired as exc:
            return {
                "passed": False, "profile": profile, "error_code": "sandbox_timeout",
                "exit_code": None, "stdout": _bounded_output(exc.stdout or b""),
                "stderr": _bounded_output(exc.stderr or b""),
            }
        except OSError as exc:
            return {
                "passed": False, "profile": profile, "error_code": "sandbox_start_failed",
                "exit_code": None, "stdout": "", "stderr": str(exc)[:1000],
            }
        stdout = _bounded_output(completed.stdout)
        stderr = _bounded_output(completed.stderr)
        return {
            "passed": completed.returncode == 0, "profile": profile,
            "error_code": None if completed.returncode == 0 else "sandbox_command_failed",
            "exit_code": completed.returncode, "stdout": stdout, "stderr": stderr,
            "output_sha256": hashlib.sha256(completed.stdout + b"\0" + completed.stderr).hexdigest(),
            "command_profile": profile, "image": self.image,
        }
