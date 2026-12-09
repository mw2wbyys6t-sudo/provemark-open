from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provemark.cli import main

from .fixtures import FIXTURE_NAMES, materialize_fixture


class Stage3RangeTests(unittest.TestCase):
    def test_all_malicious_repositories_are_blocked_or_visibly_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            env = {"PROVEMARK_HISTORY_FILE": str(base / "history.jsonl")}
            for name in FIXTURE_NAMES:
                with self.subTest(fixture=name):
                    try:
                        root = materialize_fixture(name, base)
                    except RuntimeError as exc:
                        self.skipTest(str(exc))
                    output = base / f"{name}.json"
                    with mock.patch.dict(os.environ, env, clear=False):
                        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                            code = main([
                                "scan", str(root), "--offline", "--fail-on", "high",
                                "--no-history", "--format", "json", "-o", str(output),
                            ])
                    report = json.loads(output.read_text(encoding="utf-8"))
                    rules = {finding["rule_id"] for finding in report["findings"]}
                    reliability = report["score"]["reliable"]
                    notes = "\n".join(report["stats"]["notes"])

                    if name in ("config_bypass", "env_secret", "late_line_secret", "long_line_secret"):
                        self.assertIn("SEC-003", rules)
                        self.assertEqual(code, 1)
                    if name == "config_bypass":
                        self.assertIn("CFG-002", rules)
                    if name == "late_line_secret":
                        self.assertIn("FILE-002", rules)
                    if name == "oversized_source":
                        self.assertIn("FILE-001", rules)
                        self.assertFalse(reliability)
                    if name == "malformed_manifest" or name == "yaml_alias_bomb":
                        self.assertIn("MAN-001", rules)
                        self.assertFalse(reliability)
                    if name == "max_files":
                        self.assertIn("FILE-003", rules)
                        self.assertFalse(reliability)
                    if name == "symlink_escape":
                        self.assertIn("符号链接越界", notes)

                    clean_but_incomplete = (
                        code == 0
                        and not report["findings"]
                        and reliability
                        and not any(token in notes for token in ("未扫描", "解析失败", "不完整", "越界"))
                    )
                    self.assertFalse(clean_but_incomplete, "禁止 0 findings + exit 0 + 无完整性告警")


if __name__ == "__main__":
    unittest.main()
