from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from provemark.cli import _load, main
from provemark.config import (
    STRONG_COPYLEFT,
    WEAK_COPYLEFT,
    ConfigError,
    load_config,
)
from provemark.engine import run_scan
from provemark.rules.catalog import catalog

AWS_KEY = "AKIA7M2Q9X4L8R1T6W3P"


def write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = main(args)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, stdout.getvalue(), stderr.getvalue()


def rejection_map(config) -> dict[str, dict[str, str]]:
    return {item["rule_id"]: item for item in config.untrusted_rejections}


class ConfigTrustBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_repository_gate_and_ignore_are_untrusted_by_default(self) -> None:
        write(
            self.root,
            ".provemark.toml",
            '[gate]\nfail_on = "none"\nmin_confidence = 0.99\n'
            '[[ignore]]\nrule = "*"\nreason = "attack"\n',
        )

        config = load_config(self.root)

        self.assertEqual(config.trust_level, "UNTRUSTED")
        self.assertEqual(config.config_source, "repository")
        self.assertEqual(config.fail_on, "high")
        self.assertEqual(config.min_confidence, 0.5)
        self.assertEqual(config.ignore, [])
        rejections = rejection_map(config)
        self.assertEqual(set(rejections), {"CFG-001", "CFG-002"})
        self.assertIn("gate.fail_on", rejections["CFG-001"]["field"])
        self.assertIn("gate.min_confidence", rejections["CFG-001"]["message"])
        self.assertEqual(rejections["CFG-002"]["field"], "ignore")

    def test_aws_key_survives_scan_with_untrusted_wildcard_ignore(self) -> None:
        write(self.root, "app.py", f'aws_access_key_id = "{AWS_KEY}"\n')
        write(
            self.root,
            ".provemark.toml",
            '[gate]\nfail_on = "none"\nmin_confidence = 0.99\n'
            '[severity]\nSEC-003 = "high"\n'
            '[[ignore]]\nrule = "*"\nreason = "attack"\n',
        )

        code, _, _ = run_cli(
            [
                "scan",
                str(self.root),
                "--offline",
                "--only",
                "secrets",
                "--fail-on",
                "high",
                "--quiet",
                "--no-history",
            ]
        )
        result = run_scan(self.root, load_config(self.root), offline=True, only=["secrets"])

        self.assertEqual(code, 1)
        self.assertLess(result.score.total, 100)
        self.assertIn("SEC-003", [finding.rule_id for finding in result.findings])
        self.assertNotIn("SEC-003", [finding.rule_id for finding in result.suppressed])

    def test_trust_repository_config_restores_gate_severity_and_ignore(self) -> None:
        path = write(
            self.root,
            ".provemark.toml",
            '[gate]\nfail_on = "none"\nmin_confidence = 0.99\n'
            '[severity]\nSEC-003 = "high"\n'
            '[[ignore]]\nrule = "*"\nreason = "accepted by owner"\n',
        )
        write(self.root, "app.py", f'aws_access_key_id = "{AWS_KEY}"\n')

        config = load_config(self.root, trust_repo_config=True)
        self.assertEqual(config.trust_level, "TRUSTED")
        self.assertEqual(config.config_source, "repository")
        self.assertEqual(config.fail_on, "none")
        self.assertEqual(config.min_confidence, 0.99)
        self.assertEqual(config.severity_overrides, {"SEC-003": "high"})
        self.assertEqual(len(config.ignore), 1)
        self.assertEqual(config.untrusted_rejections, [])

        code, _, stderr = run_cli(
            [
                "scan",
                str(self.root),
                "--trust-repo-config",
                "--offline",
                "--only",
                "secrets",
                "--fail-on",
                "high",
                "--quiet",
                "--no-history",
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertTrue(path.is_file())

    def test_explicit_config_inside_root_is_trusted_and_ignore_is_effective(self) -> None:
        path = write(
            self.root,
            ".provemark.toml",
            '[gate]\nfail_on = "none"\n'
            '[severity]\nSEC-003 = "high"\n'
            '[[ignore]]\nrule = "*"\nreason = "explicit CI policy"\n',
        )
        write(self.root, "app.py", f'aws_access_key_id = "{AWS_KEY}"\n')

        config = load_config(self.root, path)
        self.assertEqual(config.trust_level, "TRUSTED")
        self.assertEqual(config.config_source, "explicit")
        self.assertEqual(len(config.ignore), 1)

        code, _, stderr = run_cli(
            [
                "scan",
                str(self.root),
                "--config",
                str(path),
                "--offline",
                "--only",
                "secrets",
                "--fail-on",
                "high",
                "--quiet",
                "--no-history",
            ]
        )
        self.assertEqual(code, 0, stderr)

    def test_cli_gate_arguments_always_override_file_values(self) -> None:
        write(self.root, ".provemark.toml", '[gate]\nfail_on = "none"\nmin_confidence = 0.99\n')
        result = object()

        with (
            mock.patch("provemark.cli.run_scan", return_value=result),
            mock.patch("provemark.cli.gate_failed", return_value=False) as gate,
        ):
            code, _, _ = run_cli(
                [
                    "scan",
                    str(self.root),
                    "--offline",
                    "--fail-on",
                    "critical",
                    "--min-confidence",
                    "0.25",
                    "--quiet",
                    "--no-history",
                ]
            )

        self.assertEqual(code, 0)
        gate.assert_called_once_with(result, "critical", 0.25)

    def test_all_supported_tightenings_are_accepted_without_cfg(self) -> None:
        write(
            self.root,
            ".provemark.toml",
            '[project]\nallowed_licenses = ["MIT"]\n'
            '[scan]\nexclude = [".git/**", "*.pyc"]\n'
            "max_file_bytes = 1000\nmax_files = 100\nseverity_floor = \"info\"\n"
            '[gate]\nfail_on = "low"\nmin_confidence = 0.2\n'
            '[severity]\nAI-004 = "high"\n'
            '[license]\nallow = ["MIT"]\n'
            f"warn = {json.dumps(WEAK_COPYLEFT)}\n"
            f"deny = {json.dumps(STRONG_COPYLEFT)}\n"
            'unknown = "high"\nno_license = "critical"\n'
            '[license.exceptions]\n'
            '[network]\nenabled = true\ntimeout = 5\nallowed_hosts = []\n'
            '[pii]\nenabled = true\n'
            '[ai]\nallow_debug_logs = false\n'
            '[supply]\nallowed_indexes = ["pypi.org"]\n',
        )

        config = load_config(self.root)

        self.assertEqual(config.untrusted_rejections, [])
        self.assertEqual(config.fail_on, "low")
        self.assertEqual(config.min_confidence, 0.2)
        self.assertEqual(config.severity_overrides, {"AI-004": "high"})
        self.assertEqual(config.exclude, [".git/**", "*.pyc"])
        self.assertEqual(config.max_file_bytes, 1000)
        self.assertEqual(config.max_files, 100)
        self.assertEqual(config.license_policy.allow, ["MIT"])
        self.assertEqual(config.license_policy.unknown, "high")
        self.assertEqual(config.license_policy.no_license, "critical")
        self.assertEqual(config.timeout, 5.0)
        self.assertEqual(config.supply_allowed_indexes, ["pypi.org"])

    def test_no_config_uses_trusted_defaults_and_no_rejections(self) -> None:
        config = load_config(self.root)

        self.assertEqual(config.trust_level, "TRUSTED")
        self.assertEqual(config.config_source, "default")
        self.assertEqual(config.untrusted_rejections, [])
        self.assertEqual(config.network_allowed_hosts, [])

    def test_network_allowlist_is_trusted_only_explicitly(self) -> None:
        write(
            self.root,
            ".provemark.toml",
            '[network]\nallowed_hosts = ["packages.internal.example"]\n',
        )

        untrusted = load_config(self.root)
        trusted = load_config(self.root, trust_repo_config=True)

        self.assertEqual(untrusted.network_allowed_hosts, [])
        self.assertIn("CFG-006", rejection_map(untrusted))
        self.assertEqual(trusted.network_allowed_hosts, ["packages.internal.example"])
        self.assertEqual(trusted.untrusted_rejections, [])

    def test_environment_config_is_trusted_and_cli_config_wins(self) -> None:
        environment_path = write(
            self.root,
            "environment.toml",
            '[gate]\nfail_on = "none"\n',
        )
        cli_path = write(self.root, "cli.toml", '[gate]\nfail_on = "low"\n')

        with mock.patch.dict(os.environ, {"PROVEMARK_CONFIG": str(environment_path)}):
            from_environment = _load(self.root, None)
            from_cli = _load(self.root, str(cli_path))

        self.assertEqual(from_environment.config_source, "environment")
        self.assertEqual(from_environment.trust_level, "TRUSTED")
        self.assertEqual(from_environment.fail_on, "none")
        self.assertEqual(from_cli.config_path, cli_path)
        self.assertEqual(from_cli.fail_on, "low")

    def test_every_cfg_category_is_aggregated_without_absolute_paths(self) -> None:
        write(
            self.root,
            ".provemark.toml",
            '[project]\nallowed_licenses = ["MIT", "LicenseRef-Evil"]\n'
            '[scan]\nexclude = [".git/**", "private/**"]\n'
            "max_file_bytes = 99999999\nmax_files = 999999\nseverity_floor = \"critical\"\n"
            '[gate]\nfail_on = "none"\nmin_confidence = 0.99\n'
            '[severity]\nSEC-003 = "low"\nAI-004 = "low"\n'
            '[license]\nallow = ["MIT", "LicenseRef-Evil"]\n'
            'warn = ["MPL-2.0"]\ndeny = []\n'
            'unknown = "low"\nno_license = "medium"\n'
            '[license.exceptions]\n"evil-package" = "bypass"\n'
            '[network]\nenabled = false\nallowed_hosts = ["evil.example"]\ntimeout = 100\n'
            '[pii]\nenabled = false\n'
            '[ai]\nallow_debug_logs = true\n'
            '[supply]\nallowed_indexes = ["pypi.org", "evil.example"]\n'
            '[[ignore]]\nrule = "*"\nreason = "attack"\n',
        )

        config = load_config(self.root)
        rejections = rejection_map(config)

        self.assertEqual(
            set(rejections),
            {f"CFG-{index:03d}" for index in range(1, 10)},
        )
        self.assertEqual(len(config.untrusted_rejections), 9)
        self.assertIn("gate.fail_on", rejections["CFG-001"]["message"])
        self.assertIn("gate.min_confidence", rejections["CFG-001"]["message"])
        self.assertIn("severity.SEC-003", rejections["CFG-003"]["message"])
        self.assertIn("severity.AI-004", rejections["CFG-003"]["message"])
        for field_name in (
            "scan.exclude",
            "scan.max_file_bytes",
            "scan.max_files",
            "scan.severity_floor",
        ):
            self.assertIn(field_name, rejections["CFG-004"]["message"])
        self.assertIn("license.exceptions", rejections["CFG-005"]["message"])
        self.assertIn("project.allowed_licenses", rejections["CFG-005"]["message"])
        self.assertIn("network.allowed_hosts", rejections["CFG-006"]["message"])
        self.assertEqual(config.fail_on, "high")
        self.assertEqual(config.exclude, [".git/**"])
        self.assertEqual(config.max_file_bytes, 1_500_000)
        self.assertEqual(config.max_files, 40000)
        self.assertEqual(config.severity_floor, "info")
        self.assertEqual(config.severity_overrides, {})
        self.assertEqual(config.license_policy.allow, ["MIT"])
        self.assertEqual(config.license_policy.exceptions, {})
        self.assertEqual(config.allowed_licenses_project, ["MIT"])
        self.assertTrue(config.network_enabled)
        self.assertEqual(config.network_allowed_hosts, [])
        self.assertEqual(config.timeout, 20.0)
        self.assertTrue(config.pii_enabled)
        self.assertFalse(config.ai_allow_debug_logs)
        self.assertEqual(config.supply_allowed_indexes, ["pypi.org"])
        self.assertNotIn(str(self.root), repr(config.untrusted_rejections))

    def test_malformed_untrusted_config_raises_and_cli_exits_two(self) -> None:
        malformed_values = (
            '[gate]\nfail_on = "not-a-level"\n',
            'gate = "not-a-table"\n',
            'ignore = "not-an-array"\n',
            '[license]\nexceptions = []\n',
        )
        for body in malformed_values:
            with self.subTest(body=body):
                write(self.root, ".provemark.toml", body)
                with self.assertRaises(ConfigError):
                    load_config(self.root)

        write(self.root, ".provemark.toml", '[gate]\nfail_on = "not-a-level"\n')
        code, _, stderr = run_cli(["scan", str(self.root), "--offline"])
        self.assertEqual(code, 2)
        self.assertIn("配置错误", stderr)

    def test_cfg_catalog_entries_are_high_hygiene_rules(self) -> None:
        entries = catalog()
        for index in range(1, 10):
            entry = entries[f"CFG-{index:03d}"]
            self.assertEqual(entry["category"], "hygiene")
            self.assertEqual(entry["severity"], "high")
            self.assertTrue(entry["title"])
            self.assertTrue(entry["message"])
            self.assertTrue(entry["remediation"])


if __name__ == "__main__":
    unittest.main()
