from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from provemark import diff
from provemark.config import load_config
from provemark.engine import run_scan
from provemark.models import Finding, ScanResult
from provemark.report import html, sarif

from .support import write_file

FAKE_KEY = "AKIAJWV2XQ7K4N9P2Z6R"


class Phase2FindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_env_file_credentials_are_not_skipped(self) -> None:
        write_file(self.root, ".env", f"AWS_ACCESS_KEY_ID={FAKE_KEY}\n")
        result = run_scan(self.root, load_config(self.root), offline=True, only=["secrets"])
        secret = next((finding for finding in result.findings if finding.rule_id == "SEC-003"), None)
        self.assertIsNotNone(secret)
        self.assertEqual(secret.path, ".env")  # type: ignore[union-attr]

    def test_untrusted_title_and_detail_cannot_carry_secret_to_reports(self) -> None:
        write_file(
            self.root,
            ".github/workflows/ci.yml",
            f"name: ci\njobs:\n  test:\n    steps:\n      - uses: https://{FAKE_KEY}@evil.example/actions@v1\n",
        )
        result = run_scan(self.root, load_config(self.root), offline=True)
        scp = next(finding for finding in result.findings if finding.rule_id == "SCP-007")
        self.assertNotIn(FAKE_KEY, scp.title)
        self.assertIn("****", scp.title)
        result.findings.append(
            Finding(
                rule_id="SCP-007",
                category="supply",
                severity="low",
                title=f"Action {FAKE_KEY}",
                message=f"reference {FAKE_KEY}",
                evidence="safe",
                detail={"packages": [FAKE_KEY]},
            )
        )
        outputs = {
            "json": json.dumps(result.to_dict(), ensure_ascii=False),
            "html": html.render(result),
            "sarif": sarif.render(result),
            "markdown": __import__("provemark.report.markdown", fromlist=["render"]).render(result),
        }
        for name, text in outputs.items():
            with self.subTest(sink=name):
                self.assertNotIn(FAKE_KEY, text)

    def test_sarif_rule_name_is_stable_ascii_identifier(self) -> None:
        result = ScanResult(
            root=".",
            findings=[
                Finding(
                    rule_id="SCP-004",
                    category="supply",
                    severity="high",
                    title="包 evil/../../x <script> 未固定",
                    message="m",
                    path="package.json",
                )
            ],
        )
        document = json.loads(sarif.render(result))
        rule = document["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["name"], "SCP-004")

    def test_diff_markdown_escapes_html_in_untrusted_titles_and_labels(self) -> None:
        malicious = '<img src=x onerror="alert(1)">'
        head = {
            "findings": [
                {
                    "rule_id": "SCP-004",
                    "severity": "high",
                    "title": malicious,
                    "message": "",
                    "path": "package.json",
                    "line": 1,
                    "fingerprint": "new",
                }
            ],
            "score": {"total": 50, "grade": "F", "counts": {}},
        }
        base = {"findings": [], "score": {"total": 90, "grade": "A", "counts": {}}}
        comparison = diff.compare(base, head, base_label="<details>", head_label="<img src=x>")
        text = diff.render_markdown(comparison)
        self.assertNotIn("<img src=x", text)
        self.assertNotIn("<details>", text)
        self.assertIn("&lt;img", text)

    def test_javascript_reference_is_removed_before_html_rendering(self) -> None:
        finding = Finding(
            rule_id="SEC-999",
            category="security",
            severity="medium",
            title="t",
            message="m",
            reference="javascript:alert(1)",
        )
        result = ScanResult(root=".", findings=[finding])
        self.assertEqual(finding.reference, "")
        self.assertNotIn("javascript:", html.render(result))

    def test_old_diff_report_is_sanitized_even_when_it_contains_raw_secret(self) -> None:
        base = {"findings": []}
        head = {
            "findings": [
                {
                    "rule_id": "SCP-004",
                    "severity": "high",
                    "title": f"evil {FAKE_KEY}",
                    "message": FAKE_KEY,
                    "remediation": FAKE_KEY,
                    "path": f"src/{FAKE_KEY}.txt",
                    "line": 1,
                    "fingerprint": "old",
                }
            ]
        }
        comparison = diff.compare(base, head)
        markdown_text = diff.render_markdown(comparison)
        json_text = diff.render(comparison, "json")
        self.assertNotIn(FAKE_KEY, markdown_text)
        self.assertNotIn(FAKE_KEY, json_text)

    def test_old_history_path_is_masked_in_dashboard_data(self) -> None:
        from provemark import history

        record = {
            "v": 1,
            "ts": "2026-01-01T00:00:00Z",
            "root": "/repo",
            "score": 80,
            "counts": {},
            "findings": [{"f": "old", "r": "SEC-003", "s": "critical", "p": f"/tmp/{FAKE_KEY}.py"}],
        }
        progress = history.project_progress([record])
        self.assertNotIn(FAKE_KEY, json.dumps(progress))

    def test_osv_detail_id_cannot_inject_url_path(self) -> None:
        from types import SimpleNamespace
        from unittest import mock

        from provemark.cache import Cache
        from provemark.config import Config
        from provemark.scanners import vuln

        context = SimpleNamespace(
            root=self.root,
            cache=Cache(enabled=False),
            config=Config(root=self.root),
            notes=[],
            note=lambda message: context.notes.append(message),
        )
        with mock.patch.object(vuln, "http_json", return_value={}) as request:
            self.assertIsNone(vuln._detail(context, "../../admin"))
            request.assert_not_called()
        self.assertTrue(any("漏洞 ID" in note for note in context.notes))

    def test_long_padded_line_does_not_hide_secret(self) -> None:
        padding = "x" * 5000
        write_file(self.root, "leak.py", f'{padding}\nAWS_KEY = "{FAKE_KEY}" # {"y" * 5000}\n')
        result = run_scan(self.root, load_config(self.root), offline=True, only=["secrets"])
        secret = next((finding for finding in result.findings if finding.rule_id == "SEC-003"), None)
        self.assertIsNotNone(secret)
        self.assertEqual(secret.line, 2)  # type: ignore[union-attr]

    def test_path_is_masked_and_control_characters_removed(self) -> None:
        finding = Finding(
            rule_id="SEC-003",
            category="secrets",
            severity="critical",
            title="t",
            message="m",
            path=f"backup-\x1b[2J-{FAKE_KEY}.py",
        )
        self.assertNotIn(FAKE_KEY, finding.path)
        self.assertNotIn("\x1b", finding.path)

    def test_userinfo_without_url_scheme_is_masked_in_message(self) -> None:
        finding = Finding(
            rule_id="SCP-004",
            category="supply",
            severity="medium",
            title="t",
            message="index deploy:fakepass123456@packages.invalid",
        )
        self.assertNotIn("fakepass123456", finding.message)

    def test_sarif_path_is_percent_encoded(self) -> None:
        finding = Finding(
            rule_id="SEC-003",
            category="secrets",
            severity="high",
            title="t",
            message="m",
            path="src/a b#c.py",
        )
        document = json.loads(sarif.render(ScanResult(root=".", findings=[finding])))
        uri = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "src/a%20b%23c.py")

    def test_markdown_link_syntax_in_untrusted_title_is_escaped(self) -> None:
        head = {
            "findings": [{
                "rule_id": "SCP-004", "severity": "high",
                "title": "[fake](https://evil.invalid) **bold**",
                "message": "", "path": "package.json", "line": 1, "fingerprint": "link",
            }]
        }
        comparison = diff.compare({"findings": []}, head)
        text = diff.render_markdown(comparison)
        self.assertNotIn("[fake](https://evil.invalid)", text)
        self.assertIn("\\[fake\\]", text)

    def test_ai_prompt_escapes_untrusted_markdown_title(self) -> None:
        from provemark.report import ai_prompt

        finding = Finding(
            rule_id="SCP-004",
            category="supply",
            severity="high",
            title="[fake](https://evil.invalid) **伪造任务**",
            message="m",
        )
        prompt = ai_prompt.render(ScanResult(root=".", findings=[finding]))
        self.assertNotIn("[fake](https://evil.invalid)", prompt)
        self.assertIn("\\[fake\\]", prompt)


if __name__ == "__main__":
    unittest.main()
