from __future__ import annotations

import json
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provemark.cli import main
from provemark.config import load_config
from provemark.engine import SCANNER_MAP, SCANNER_ORDER, gate_failed, run_scan
from provemark.report import render

from .support import write_file


class ScannerFailureGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write_file(self.root, "LICENSE", "MIT License\n\nPermission is hereby granted, free of charge")
        write_file(self.root, "README.md", "# clean\n")
        write_file(self.root, "SECURITY.md", "# Security\nReport privately.\n")
        write_file(self.root, ".gitignore", ".env\nnode_modules/\n")
        write_file(self.root, ".github/workflows/ci.yml", "name: ci\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n")
        write_file(self.root, "tests/test_ok.py", "def test_ok():\n    assert True\n")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_every_scanner_failure_is_structured_and_fails_closed(self) -> None:
        for name in SCANNER_ORDER:
            with self.subTest(scanner=name):
                def explode(_context, _name=name):
                    raise ValueError(f"injected {_name} failure")

                with mock.patch.dict(SCANNER_MAP, {name: explode}):
                    result = run_scan(self.root, load_config(self.root), offline=True)

                failures = getattr(result, "scanner_failures", [])
                self.assertEqual([item["scanner"] for item in failures], [name])
                self.assertEqual(failures[0]["error_type"], "ValueError")
                self.assertFalse(result.stats.reliable)
                self.assertFalse(result.score.reliable)
                self.assertTrue(gate_failed(result, "high"))
                self.assertFalse(gate_failed(result, "high", allow_partial=True))
                self.assertFalse(gate_failed(result, "none"))

                for fmt in ("table", "json", "markdown", "html", "sarif"):
                    text = render(result, fmt)
                    self.assertIn(name, text)
                    if fmt == "json":
                        payload = json.loads(text)
                        self.assertEqual(payload["scanner_failures"][0]["scanner"], name)
                        self.assertFalse(payload["stats"]["reliable"])
                    if fmt == "sarif":
                        run = json.loads(text)["runs"][0]
                        self.assertEqual(run["properties"]["scannerFailures"][0]["scanner"], name)

    def test_clean_scan_remains_reliable_and_passes_high_gate(self) -> None:
        result = run_scan(self.root, load_config(self.root), offline=True)
        self.assertEqual(result.scanner_failures, [])
        self.assertTrue(result.stats.reliable)
        self.assertFalse(gate_failed(result, "high"))

    def test_cli_requires_allow_partial_to_avoid_scanner_failure_exit(self) -> None:
        def explode(_context):
            raise ValueError("injected cli failure")

        env = {"PROVEMARK_HISTORY_FILE": str(self.root / "history.jsonl")}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.dict(
            SCANNER_MAP, {"secrets": explode}
        ):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                blocked = main([
                    "scan", str(self.root), "--offline", "--fail-on", "high",
                    "--only", "secrets", "--no-history", "--quiet",
                ])
                allowed = main([
                    "scan", str(self.root), "--offline", "--fail-on", "high",
                    "--only", "secrets", "--no-history", "--quiet", "--allow-partial",
                ])
        self.assertEqual(blocked, 1)
        self.assertEqual(allowed, 0)


if __name__ == "__main__":
    unittest.main()
