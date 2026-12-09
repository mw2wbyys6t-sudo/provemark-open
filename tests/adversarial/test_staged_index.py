from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from provemark.config import load_config
from provemark.engine import gate_failed, run_scan

FAKE_KEY = "AKIAJWV2XQ7K4N9P2Z6R"


@unittest.skipIf(shutil.which("git") is None, "git is required")
class StagedIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        # Windows 上 Python 写文本会把 \n 变成 \r\n；若 git 带着 core.autocrlf=true
        # 提交，index blob 是 LF、工作区是 CRLF，会被误判成 IndexWorktreeMismatch。
        # 用 GIT_CONFIG_COUNT 注入对「本测试进程及其派生的所有 git 调用」统一关掉转换，
        # 包括 run_scan 内部的 vcs.index_file_bytes，比逐个 -c 更可靠。
        os.environ["GIT_CONFIG_COUNT"] = "1"
        os.environ["GIT_CONFIG_KEY_0"] = "core.autocrlf"
        os.environ["GIT_CONFIG_VALUE_0"] = "false"
        self.addCleanup(self._clear_git_config)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "tester"], cwd=self.root, check=True)

    @staticmethod
    def _clear_git_config() -> None:
        for name in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
            os.environ.pop(name, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_staged_secret_is_scanned_from_index_and_mismatch_fails_gate(self) -> None:
        path = self.root / "leak.py"
        path.write_text(f'AWS_KEY="{FAKE_KEY}"\n', encoding="utf-8")
        subprocess.run(["git", "add", "leak.py"], cwd=self.root, check=True)
        path.write_text('print("clean")\n', encoding="utf-8")

        result = run_scan(self.root, load_config(self.root), offline=True, staged_only=True, only=["secrets"])
        self.assertIn(
            {"scanner": "vcs", "error_type": "IndexWorktreeMismatch"},
            result.scanner_failures,
        )
        self.assertTrue(any(finding.rule_id == "SEC-003" for finding in result.findings))
        self.assertTrue(gate_failed(result, "high"))

    def test_clean_index_with_worktree_difference_still_requires_partial_override(self) -> None:
        path = self.root / "clean.py"
        path.write_text('print("staged")\n', encoding="utf-8")
        subprocess.run(["git", "add", "clean.py"], cwd=self.root, check=True)
        path.write_text('print("worktree")\n', encoding="utf-8")
        result = run_scan(self.root, load_config(self.root), offline=True, staged_only=True, only=["secrets"])
        self.assertTrue(gate_failed(result, "high"))
        self.assertFalse(gate_failed(result, "high", allow_partial=True))

    def test_consistent_staged_file_has_no_integrity_failure(self) -> None:
        path = self.root / "clean.py"
        path.write_text('print("clean")\n', encoding="utf-8")
        subprocess.run(["git", "add", "clean.py"], cwd=self.root, check=True)
        result = run_scan(self.root, load_config(self.root), offline=True, staged_only=True, only=["secrets"])
        self.assertEqual(result.scanner_failures, [])


if __name__ == "__main__":
    unittest.main()
