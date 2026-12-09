from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from provemark.config import load_config
from provemark.engine import run_scan
from provemark.report import render

from .support import write_file

FAKE_KEY = "AKIAJWV2XQ7K4N9P2Z6R"


class TruncationIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write_file(self.root, "LICENSE", "MIT License\nPermission is hereby granted, free of charge")
        write_file(self.root, "README.md", "# fixture\n")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_secret_after_legacy_line_limit_is_scanned_and_flagged(self) -> None:
        lines = ["value = 1"] * 20000 + [f'aws_access_key_id = "{FAKE_KEY}"']
        write_file(self.root, "src/late.py", "\n".join(lines) + "\n")
        result = run_scan(self.root, load_config(self.root), offline=True)

        secret = next((finding for finding in result.findings if finding.rule_id == "SEC-003"), None)
        self.assertIsNotNone(secret)
        self.assertEqual(secret.line, 20001)  # type: ignore[union-attr]
        warning = next(finding for finding in result.findings if finding.rule_id == "FILE-002")
        self.assertEqual(warning.severity, "medium")
        self.assertEqual(warning.path, "src/late.py")
        self.assertEqual(result.stats.truncated_files, 1)
        self.assertFalse(result.stats.reliable)
        for fmt in ("table", "json", "markdown", "html", "sarif"):
            self.assertIn("FILE-002", render(result, fmt, verbose=True))

    def test_file_over_byte_limit_is_visible_instead_of_silently_skipped(self) -> None:
        large = "# padding\n" * 160000 + f'AWS_KEY = "{FAKE_KEY}"\n'
        write_file(self.root, "src/huge.py", large)
        result = run_scan(self.root, load_config(self.root), offline=True)

        warning = next(finding for finding in result.findings if finding.rule_id == "FILE-001")
        self.assertEqual(warning.severity, "medium")
        self.assertEqual(warning.path, "src/huge.py")
        self.assertEqual(result.stats.skipped_large_files, 1)
        self.assertFalse(result.stats.reliable)
        self.assertNotIn(FAKE_KEY, str(result.to_dict()))
        self.assertTrue(any("超过体积上限" in note for note in result.stats.notes))


if __name__ == "__main__":
    unittest.main()
