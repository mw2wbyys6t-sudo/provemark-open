from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from provemark.config import load_config
from provemark.engine import run_scan
from provemark.scanners import deps

from .support import write_file


class ParserCoordinateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_packages_config_package_element_is_extracted(self) -> None:
        write_file(
            self.root,
            "packages.config",
            '<?xml version="1.0" encoding="utf-8"?>'
            '<packages><package id="Newtonsoft.Json" version="12.0.3" targetFramework="net48" /></packages>',
        )
        result = deps.collect(self.root, load_config(self.root))
        self.assertIn(("Newtonsoft.Json", "12.0.3"), {(p.name, p.version) for p in result.packages})

    def test_pnpm9_quoted_scoped_key_keeps_coordinates(self) -> None:
        write_file(
            self.root,
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\npackages:\n  '@babel/traverse@7.23.0':\n    resolution: {integrity: sha512-test}\n",
        )
        result = deps.collect(self.root, load_config(self.root))
        self.assertIn(("@babel/traverse", "7.23.0"), {(p.name, p.version) for p in result.packages})

    def test_npm_exact_version_is_not_left_unknown(self) -> None:
        write_file(self.root, "package.json", json.dumps({"dependencies": {"@babel/traverse": "7.23.0"}}))
        result = deps.collect(self.root, load_config(self.root))
        package = next(package for package in result.packages if package.name == "@babel/traverse")
        self.assertEqual(package.version, "7.23.0")

    def test_pypi_case_normalization_cannot_bypass_known_malicious_name(self) -> None:
        write_file(self.root, "requirements.txt", "jeIlyfish==1.0.0\n")
        result = run_scan(self.root, load_config(self.root), offline=True)
        self.assertTrue(any(finding.rule_id == "SCP-003" for finding in result.findings))

    def test_npm_git_ssh_locator_reaches_source_dependency_rule(self) -> None:
        write_file(
            self.root,
            "package.json",
            json.dumps({"dependencies": {"internal-lib": "git+ssh://git@example.invalid/internal-lib.git"}}),
        )
        result = run_scan(self.root, load_config(self.root), offline=True)
        self.assertTrue(any(finding.rule_id == "SCP-010" for finding in result.findings))

    def test_surrogate_package_name_cannot_crash_json_report(self) -> None:
        write_file(self.root, "package.json", '{"dependencies":{"\\ud800":"1.0.0"}}')
        result = run_scan(self.root, load_config(self.root), offline=True)
        text = json.dumps(result.to_dict(), ensure_ascii=False)
        text.encode("utf-8")
        self.assertNotIn("\ud800", text)

    def test_conda_non_sequence_dependencies_are_a_parse_failure(self) -> None:
        write_file(self.root, "environment.yml", 'dependencies: "requests==2.32.3"\n')
        result = run_scan(self.root, load_config(self.root), offline=True)
        self.assertTrue(any(finding.rule_id == "MAN-001" for finding in result.findings))

    def test_gradle_named_arguments_are_extracted(self) -> None:
        write_file(
            self.root,
            "build.gradle",
            "dependencies {\n"
            "  implementation group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1'\n"
            "}\n",
        )
        result = deps.collect(self.root, load_config(self.root))
        self.assertIn(("org.apache.logging.log4j:log4j-core", "2.14.1"), {(p.name, p.version) for p in result.packages})

    def test_nuget_packages_lock_is_registered_and_parsed(self) -> None:
        write_file(
            self.root,
            "packages.lock.json",
            '{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":'
            '{"type":"Direct","requested":"12.0.3","resolved":"12.0.3"}}}}',
        )
        result = deps.collect(self.root, load_config(self.root))
        self.assertIn(("Newtonsoft.Json", "12.0.3"), {(p.name, p.version) for p in result.packages})
        self.assertTrue(result.lockfiles)


if __name__ == "__main__":
    unittest.main()
