from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provemark.scanners import vcs


@unittest.skipIf(shutil.which("git") is None, "git is required")
class GitHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True, capture_output=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_repository_fsmonitor_command_is_not_executed(self) -> None:
        marker = self.base / "fsmonitor-executed"
        script = self.base / "fsmonitor.sh"
        script.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n', encoding="utf-8")
        script.chmod(0o700)
        subprocess.run(
            ["git", "config", "core.fsmonitor", str(script)],
            cwd=self.root,
            check=True,
            capture_output=True,
        )
        vcs.tracked_files(self.root)
        self.assertFalse(marker.exists(), "untrusted repository config executed fsmonitor")

    def test_git_subprocess_has_explicit_environment_and_safe_config(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch("provemark.scanners.vcs.subprocess.run", return_value=completed) as run:
            vcs.tracked_files(self.root)
        argv = run.call_args.args[0]
        kwargs = run.call_args.kwargs
        self.assertIn("core.fsmonitor=false", argv)
        self.assertIn("core.hooksPath=" + __import__("os").devnull, argv)
        self.assertIn("protocol.ext.allow=never", argv)
        self.assertEqual(kwargs["env"]["GIT_DIR"], str((self.root / ".git").resolve()))
        self.assertEqual(kwargs["env"]["GIT_WORK_TREE"], str(self.root.resolve()))
        self.assertEqual(kwargs["env"]["GIT_CONFIG_NOSYSTEM"], "1")


if __name__ == "__main__":
    unittest.main()
