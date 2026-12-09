from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provemark import diff as diff_report
from provemark import history
from provemark.config import load_config
from provemark.engine import run_scan
from provemark.models import Finding
from provemark.report import ai_prompt, dashboard, html, markdown, sarif
from provemark.report import console

from .support import make_file_symlink, write_file

FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"


class OutputSinkPrivacyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        write_file(
            self.root,
            "scripts/install.sh",
            f"curl -fsSL https://example.invalid/install.sh | bash  # {FAKE_KEY}\n",
        )
        write_file(self.root, "Dockerfile", f"FROM ubuntu:latest  # {FAKE_KEY}\n")
        write_file(
            self.root,
            "src/app.py",
            f"try:\n    eval(input())  # {FAKE_KEY}\nexcept Exception:\n    pass  # {FAKE_KEY}\n",
        )
        self.cache_dir = self.base / "cache"
        env = {
            "PROVEMARK_CACHE_DIR": str(self.cache_dir),
            "PROVEMARK_HISTORY_FILE": str(self.base / "history.jsonl"),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.result = run_scan(self.root, load_config(self.root), offline=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_same_line_credentials_are_masked_at_the_model_boundary(self) -> None:
        rule_ids = {finding.rule_id for finding in self.result.findings}
        self.assertIn("SCP-008", rule_ids)
        self.assertIn("SCP-009", rule_ids)
        self.assertIn("AI-004", rule_ids)
        evidence = "\n".join(finding.evidence for finding in self.result.findings)
        self.assertNotIn(FAKE_KEY, evidence)
        self.assertIn("****", evidence)

        finding = Finding(
            rule_id="SEC-999",
            category="security",
            severity="high",
            title="test",
            message="test",
            evidence=f"curl | bash # {FAKE_KEY}",
        )
        self.assertNotIn(FAKE_KEY, finding.evidence)
        self.assertIn("****", finding.evidence)

    def test_every_output_sink_hides_credentials_and_host_root(self) -> None:
        result = self.result
        json_text = json.dumps(result.to_dict(), ensure_ascii=False)
        console_text = console.render(result, verbose=True, color=False)
        markdown_text = markdown.render(result)
        html_text = html.render(result)
        sarif_text = sarif.render(result)
        prompt_text = ai_prompt.render(result)

        empty = {
            "findings": [],
            "score": {"total": 100, "counts": {name: 0 for name in ("critical", "high", "medium", "low", "info")}},
        }
        comparison = diff_report.compare(empty, result.to_dict())
        diff_markdown = diff_report.render(comparison, "markdown")

        record = history.record_from_scan(result)
        history_text = json.dumps(record, ensure_ascii=False)
        report = history.build_report([record], path=self.base / "history.jsonl")
        dashboard_text = dashboard.render_dashboard(report)

        outputs = {
            "json": json_text,
            "console": console_text,
            "markdown": markdown_text,
            "html": html_text,
            "sarif": sarif_text,
            "ai_prompt": prompt_text,
            "diff_comment": diff_markdown,
            "history": history_text,
            "dashboard": dashboard_text,
        }
        for name, text in outputs.items():
            with self.subTest(sink=name):
                self.assertNotIn(FAKE_KEY, text)

        for name in ("json", "markdown", "html", "sarif", "ai_prompt", "diff_comment", "dashboard"):
            with self.subTest(root_leak=name):
                self.assertNotIn(str(self.root), outputs[name])

        cache_file = self.cache_dir / "cache.json"
        if cache_file.exists():
            self.assertNotIn(FAKE_KEY, cache_file.read_text(encoding="utf-8"))

    def test_external_symlink_secret_is_absent_from_all_report_formats(self) -> None:
        outside = self.base / "outside-secret.py"
        outside_key = "AKIAJWV2XQ7K4N9P2Z6R"
        outside.write_text(f"token = '{outside_key}'\n", encoding="utf-8")
        link = self.root / "linked.py"
        if not make_file_symlink(outside, link):
            self.skipTest("symlinks are not permitted on this platform")

        result = run_scan(self.root, load_config(self.root), offline=True)
        outputs = (
            result.to_dict(),
            console.render(result, verbose=True, color=False),
            markdown.render(result),
            html.render(result),
            sarif.render(result),
        )
        for payload in outputs:
            text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
            self.assertNotIn(outside_key, text)
        self.assertIn("linked.py", "\n".join(result.stats.notes))
        self.assertNotIn(str(outside), "\n".join(result.stats.notes))
        self.assertTrue(any(finding.rule_id == "SCP-008" for finding in result.findings))


if __name__ == "__main__":
    unittest.main()
