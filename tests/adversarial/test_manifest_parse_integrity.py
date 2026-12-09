from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from provemark import yaml_lite
from provemark.config import load_config
from provemark.engine import gate_failed, run_scan
from provemark.scanners import deps

from .support import write_file


class ManifestParseIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_malformed_composer_is_a_visible_completeness_finding(self) -> None:
        write_file(self.root, "composer.json", '{"require": {"monolog/monolog": "^3.0"}\n')
        collected = deps.collect(self.root, load_config(self.root))
        failures = getattr(collected, "parse_failures", [])
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["path"], "composer.json")

        result = run_scan(self.root, load_config(self.root), offline=True)
        warning = next(finding for finding in result.findings if finding.rule_id == "MAN-001")
        self.assertEqual(warning.severity, "medium")
        self.assertFalse(result.stats.reliable)
        self.assertTrue(gate_failed(result, "medium"))

    def test_pubspec_block_anchor_keeps_dependencies_visible(self) -> None:
        write_file(
            self.root,
            "pubspec.yaml",
            "name: demo\ndependencies: &deps\n  http: &http ^1.2.0\n  logging: *http\n"
            "dev_dependencies:\n  test: ^1.0.0\n",
        )
        collected = deps.collect(self.root, load_config(self.root))
        names = {package.name for package in collected.packages}
        self.assertIn("http", names)
        self.assertIn("logging", names)
        self.assertIn("test", names)
        self.assertEqual(getattr(collected, "parse_failures", []), [])

    def test_deeply_nested_package_json_cannot_abort_dependency_collection(self) -> None:
        write_file(self.root, "package.json", "[" * 2000 + "]" * 2000)
        collected = deps.collect(self.root, load_config(self.root))
        self.assertEqual(len(collected.parse_failures), 1)
        self.assertEqual(collected.parse_failures[0]["path"], "package.json")
        result = run_scan(self.root, load_config(self.root), offline=True)
        self.assertTrue(any(finding.rule_id == "MAN-001" for finding in result.findings))
        self.assertFalse(result.stats.reliable)

    def test_json_style_pubspec_flow_map_keeps_dependencies(self) -> None:
        write_file(
            self.root,
            "pubspec.yaml",
            'name: demo\ndependencies: {"http":"^1.2.0","crypto":"^3.0.0"}\n',
        )
        collected = deps.collect(self.root, load_config(self.root))
        names = {package.name for package in collected.packages}
        self.assertIn("http", names)
        self.assertIn("crypto", names)
        self.assertEqual(collected.parse_failures, [])

    def test_nested_flow_sequence_keeps_conda_pip_dependencies(self) -> None:
        write_file(
            self.root,
            "environment.yml",
            "name: demo\ndependencies:\n"
            "  - {pip: [colourama==0.0.1, requests==2.31.0]}\n",
        )
        collected = deps.collect(self.root, load_config(self.root))
        names = {package.name for package in collected.packages}
        self.assertIn("colourama", names)
        self.assertIn("requests", names)

    def test_maven_profile_dependencies_are_collected(self) -> None:
        write_file(
            self.root,
            "pom.xml",
            "<project><modelVersion>4.0.0</modelVersion>"
            "<groupId>com.example</groupId><artifactId>demo</artifactId><version>1.0</version>"
            "<profiles><profile><id>prod</id><activation><activeByDefault>true</activeByDefault></activation>"
            "<dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
            "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
            "</dependencies></profile></profiles></project>",
        )
        collected = deps.collect(self.root, load_config(self.root))
        packages = {(package.name, package.version) for package in collected.packages}
        self.assertIn(("org.apache.logging.log4j:log4j-core", "2.14.1"), packages)

    def test_inline_yaml_map_in_sequence_is_not_mangled(self) -> None:
        value = yaml_lite.load("dependencies:\n  - {name: http, version: 1.2.0}\n")
        self.assertEqual(
            value,
            {"dependencies": [{"name": "http", "version": "1.2.0"}]},
        )

    def test_excessive_yaml_depth_and_unconsumed_entries_fail_closed(self) -> None:
        text = "dependencies:\n" + "".join(
            "  " * index + f"k{index}:\n" for index in range(1, 46)
        )
        with self.assertRaises(yaml_lite.YamlParseError):
            yaml_lite.load(text, strict=True)
        with self.assertRaises(yaml_lite.YamlParseError):
            yaml_lite.load("dependencies:\n  http:^1.2.0\n", strict=True)


if __name__ == "__main__":
    unittest.main()
