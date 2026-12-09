from __future__ import annotations

import os
import subprocess
from pathlib import Path


def _git_dir(root: Path) -> Path:
    dot_git = root / ".git"
    if dot_git.is_file():
        try:
            text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            text = ""
        if text.startswith("gitdir:"):
            candidate = Path(text.split(":", 1)[1].strip()).expanduser()
            if not candidate.is_absolute():
                candidate = root / candidate
            return candidate.resolve()
    return dot_git.resolve()


def _git_environment(root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_DIR"] = str(_git_dir(root))
    env["GIT_WORK_TREE"] = str(root.resolve())
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run_git(root: Path, args: list[str], *, timeout: float = 20) -> str | None:
    completed = _execute_git(root, args, timeout=timeout, binary=False)
    return completed.stdout if completed is not None else None


def run_git_bytes(root: Path, args: list[str], *, timeout: float = 20) -> bytes | None:
    completed = _execute_git(root, args, timeout=timeout, binary=True)
    return completed.stdout if completed is not None else None


def _execute_git(root: Path, args: list[str], *, timeout: float, binary: bool):
    safe_args = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "gc.auto=0",
        *args,
    ]
    try:
        completed = subprocess.run(
            safe_args,
            cwd=str(root),
            capture_output=True,
            text=not binary,
            errors="replace" if not binary else None,
            timeout=timeout,
            check=False,
            env=_git_environment(root),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed


def index_file_bytes(root: Path, rel: str) -> bytes | None:
    return run_git_bytes(root, ["show", f":{rel}"])


def is_git_repo(root: Path) -> bool:
    if not (root / ".git").exists():
        return False
    output = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    return bool(output and output.strip() == "true")


def tracked_files(root: Path) -> list[str] | None:
    output = run_git(root, ["ls-files", "-z"])
    if output is None:
        return None
    return [item for item in output.split("\0") if item]


def staged_files(root: Path) -> list[str] | None:
    output = run_git(root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
    if output is None:
        return None
    return [item for item in output.split("\0") if item]


def file_size_in_git(root: Path, rel: str) -> int:
    path = root / rel
    try:
        return path.stat().st_size
    except OSError:
        return 0
