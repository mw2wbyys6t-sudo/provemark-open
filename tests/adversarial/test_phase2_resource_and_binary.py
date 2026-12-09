from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from provemark import yaml_lite
from provemark.config import load_config
from provemark.engine import run_scan
from provemark.rules import ai_patterns

from .support import write_file

FAKE_KEY = "AKIAJWV2XQ7K4N9P2Z6R"


class ResourceAndBinaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_nul_prefix_does_not_make_text_source_invisible(self) -> None:
        content = "\x00" + "# comment\n" * 400 + f'AWS_KEY="{FAKE_KEY}"\n'
        write_file(self.root, "leak.py", content)
        result = run_scan(self.root, load_config(self.root), offline=True, only=["secrets"])
        self.assertTrue(any(finding.rule_id == "SEC-003" for finding in result.findings))

    def test_max_files_limit_is_an_incomplete_scan_finding(self) -> None:
        write_file(self.root, ".provemark.toml", '[scan]\nmax_files = 2\n')
        write_file(self.root, "a.py", "print('a')\n")
        write_file(self.root, "b.py", "print('b')\n")
        write_file(self.root, "src/leak.py", f'AWS_KEY="{FAKE_KEY}"\n')
        result = run_scan(self.root, load_config(self.root), offline=True, only=["secrets"])
        warning = next(finding for finding in result.findings if finding.rule_id == "FILE-003")
        self.assertEqual(warning.severity, "medium")
        self.assertFalse(result.stats.reliable)

    def test_import_pattern_does_not_backtrack_cubically_on_long_whitespace(self) -> None:
        line = "import " + " " * 3072 + "!"
        started = time.monotonic()
        match = ai_patterns.IMPORT_PATTERNS["js"][1].search(line)
        elapsed = time.monotonic() - started
        self.assertIsNone(match)
        self.assertLess(elapsed, 2.0)
        valid = ai_patterns.IMPORT_PATTERNS["js"][1].search('import { x } from "lodash";')
        self.assertIsNotNone(valid)
        self.assertEqual(valid.group(1), "lodash")  # type: ignore[union-attr]

    def test_yaml_alias_bomb_is_bounded(self) -> None:
        lines = ["a0: &a0 {x: 1}"]
        for index in range(1, 19):
            lines.append(f"a{index}: &a{index} [*a{index - 1}, *a{index - 1}]")
        with self.assertRaises(yaml_lite.YamlParseError):
            yaml_lite.load("\n".join(lines) + "\n", strict=True)


if __name__ == "__main__":
    unittest.main()
