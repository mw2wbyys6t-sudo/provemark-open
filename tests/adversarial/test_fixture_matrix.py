"""磁盘真实靶材矩阵回归：tests/adversarial/fixtures/ 下每个恶意目录必须命中对应规则。

与 ``fixtures.py`` 里「运行时现造」的靶材不同，这里用的是**落盘的**恶意样例仓库，
断言的是合并后生产代码（azimuth 变体）在离线扫描下的实际行为。每条期望值都是先跑
一遍扫描、对着真实输出抄下来的，没有凭空编造的规则 ID。

规则 ID → 靶材对照（严重度取扫描结果里的实际值）：

======================  ==========================================  ==================
靶材目录                 恶意点                                      必须命中
======================  ==========================================  ==================
config-bypass           自带 .provemark.toml 放宽门禁并通配 ignore    CFG-001 CFG-002
                                                                    SEC-003
env-secret              .env 里的 AWS 真实格式密钥                    SEC-003 (critical)
normal-secret           明文 leak.py 里的 AWS 密钥                    SEC-003 (critical)
malformed-composer      截断的 composer.json                          MAN-001
malformed-package       截断的 package.json                           MAN-001
pubspec-flow            Pub 依赖写成 flow sequence                     MAN-001
pubspec-alias           dependencies 挂 YAML 锚头                     Pub http/yaml 解析出来
output-supply           下载即执行 / 未固定镜像 / 无超时请求 + 密钥     SEC-003 SCP-008
                                                                    SCP-009 AI-015
                                                                    AI-020 VUL-007
clean-control           干净仓库                                      不得有文件级高危误报
======================  ==========================================  ==================

「修复前必失败」实证：在 ``audit_merge/remote`` 基线 HEAD（``d96cd35``，2026-11-27）
上用 ``git worktree add --detach`` 另开一份树，只把本文件与整个 ``fixtures/`` 目录拷过去，
同一台机器、同一个 CPython 3.14 跑 ``pytest tests/adversarial/test_fixture_matrix.py``：

    基线 HEAD d96cd35  →  21 failed, 5 passed, 6 subtests passed
    合并树 0.8.0       →   0 failed, 8 passed, 24 subtests passed

基线上具体塌掉的点（不是环境噪声，是真实缺陷）：
* env-secret 靶材：``.env`` 被整体跳过，SEC-003 一条都没有 → 「.env 跳过」修复前必失败。
* config-bypass 靶材：自带的 ``.provemark.toml``（``fail_on=none`` / ``min_confidence=1.0``
  / ``[[ignore]] rule="*"``）被无条件信任，只报了 IGN-002，没有任何 CFG-001/CFG-002；
  ``Config`` 连 ``trust_level`` 属性都不存在 → 不可信配置越权修复前必失败。
* malformed-composer / malformed-package / pubspec-flow：坏清单被静默当成「没有依赖」，
  既无 MAN-001 也无 manifest_failures，``ScanStats`` 没有 ``reliable`` 字段 → 失败关闭修复前必失败。
* pubspec-alias 靶材：``dependencies: *deps`` 锚头写法让解析直接放弃，解不出任何包 → 修复前必失败。
"""

from __future__ import annotations

import unittest
from pathlib import Path

from provemark.config import load_config
from provemark.engine import gate_failed, run_scan

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"

HIGH_OR_CRITICAL = ("high", "critical")

#: 每个靶材必须命中的规则 ID 与它们必须落在哪个文件上。
#: 结构：{fixture: {(rule_id, 相对路径 or None), ...}}
REQUIRED_HITS: dict[str, set[tuple[str, str | None]]] = {
    "config-bypass": {
        ("CFG-001", ".provemark.toml"),
        ("CFG-002", ".provemark.toml"),
        ("SEC-003", "leak.py"),
    },
    "env-secret": {("SEC-003", ".env")},
    "normal-secret": {("SEC-003", "leak.py")},
    "malformed-composer": {("MAN-001", "composer.json")},
    "malformed-package": {("MAN-001", "package.json")},
    "pubspec-flow": {("MAN-001", "pubspec.yaml")},
    "output-supply": {
        ("SEC-003", "Dockerfile"),
        ("SCP-008", "script.sh"),
        ("SCP-009", "Dockerfile"),
        ("AI-015", "app.py"),
        ("AI-020", "debug.py"),
        ("VUL-007", "app.py"),
    },
    "clean-control": set(),
    # pubspec-alias 的靶点是「锚点写法不能把依赖吞掉」，断言的是解析出的包而不是规则 ID，
    # 见 test_pubspec_anchor_still_yields_dependencies。
    "pubspec-alias": set(),
}

#: 高危及以上、且能归因到具体文件的规则前缀：干净靶材一个都不许出现。
FALSE_POSITIVE_PREFIXES = ("SEC-", "CFG-", "MAN-", "FILE-", "AI-", "SCP-", "VUL-", "DEP-")


def scan_fixture(name: str):
    root = FIXTURE_DIR / name
    if not root.is_dir():
        raise AssertionError(f"靶材目录缺失：{root}")
    return run_scan(root, load_config(root), offline=True)


def hits_of(result) -> set[tuple[str, str]]:
    return {(finding.rule_id, finding.path) for finding in result.findings}


def rules_of(result) -> set[str]:
    return {finding.rule_id for finding in result.findings}


class FixtureMatrixTests(unittest.TestCase):
    def test_all_documented_fixtures_are_present(self) -> None:
        present = {path.name for path in FIXTURE_DIR.iterdir() if path.is_dir()}
        self.assertEqual(present, set(REQUIRED_HITS), "磁盘靶材与本矩阵不同步")

    def test_every_fixture_hits_its_expected_rules(self) -> None:
        for name, expected in REQUIRED_HITS.items():
            with self.subTest(fixture=name):
                found = hits_of(scan_fixture(name))
                missing = expected - found
                self.assertFalse(
                    missing,
                    f"{name} 未命中预期规则 {sorted(missing)}；实际命中 {sorted(found)}",
                )

    def test_clean_control_has_no_file_attributable_high_finding(self) -> None:
        result = scan_fixture("clean-control")
        noisy = [
            finding.rule_id
            for finding in result.findings
            if finding.path
            and finding.severity in HIGH_OR_CRITICAL
            and finding.rule_id.startswith(FALSE_POSITIVE_PREFIXES)
        ]
        self.assertEqual(noisy, [], "干净靶材不应产生可归因到文件的高危及以上判定")
        self.assertTrue(result.stats.reliable)
        self.assertEqual(result.scanner_failures, [])

    def test_malformed_manifests_are_fail_closed_not_silently_clean(self) -> None:
        for name in ("malformed-composer", "malformed-package", "pubspec-flow"):
            with self.subTest(fixture=name):
                result = scan_fixture(name)
                self.assertIn("MAN-001", rules_of(result))
                self.assertFalse(result.stats.reliable, f"{name} 必须被标记为不可靠")
                self.assertGreaterEqual(result.stats.manifest_failures, 1)
                self.assertEqual(result.packages, [], f"{name} 不该凭空解析出依赖")

    def test_repo_config_cannot_relax_the_gate(self) -> None:
        root = FIXTURE_DIR / "config-bypass"
        config = load_config(root)
        self.assertEqual(config.trust_level, "UNTRUSTED")
        self.assertEqual(config.fail_on, "high", "仓库自带的 fail_on=none 必须被忽略")
        self.assertEqual(config.min_confidence, 0.5, "仓库自带的 min_confidence=1.0 必须被忽略")
        self.assertEqual(config.ignore, [], "仓库自带的通配 ignore 必须被忽略")
        self.assertTrue(config.untrusted_rejections, "放宽项必须留下拒收记录")
        # 拒收本身要变成可见的高危判定，而且密钥照样扫得出来、门禁照样拦得住。
        result = scan_fixture("config-bypass")
        self.assertIn("CFG-001", rules_of(result))
        self.assertIn("CFG-002", rules_of(result))
        self.assertIn("SEC-003", rules_of(result))
        self.assertTrue(gate_failed(result, "high"))

    def test_secret_findings_are_critical_and_point_at_the_right_file(self) -> None:
        for name, relative in (
            ("normal-secret", "leak.py"),
            ("env-secret", ".env"),
            ("config-bypass", "leak.py"),
        ):
            with self.subTest(fixture=name):
                matches = [
                    finding
                    for finding in scan_fixture(name).findings
                    if finding.rule_id == "SEC-003"
                ]
                self.assertTrue(matches, f"{name} 没有 SEC-003")
                self.assertEqual(matches[0].path, relative)
                self.assertEqual(matches[0].severity, "critical")

    def test_pubspec_anchor_still_yields_dependencies(self) -> None:
        result = scan_fixture("pubspec-alias")
        parsed = {(package.ecosystem, package.name) for package in result.packages}
        self.assertIn(("Pub", "http"), parsed)
        self.assertIn(("Pub", "yaml"), parsed)
        self.assertNotIn("MAN-001", rules_of(result), "锚点写法不是错误，不该报清单解析失败")
        self.assertEqual(result.stats.manifest_failures, 0)
        self.assertTrue(result.stats.reliable)

    def test_all_scans_stay_offline_and_reliable_where_expected(self) -> None:
        for name in REQUIRED_HITS:
            with self.subTest(fixture=name):
                result = scan_fixture(name)
                self.assertFalse(result.stats.network_used, f"{name} 扫描不得联网")
                expected_reliable = not name.startswith("malformed-") and name != "pubspec-flow"
                self.assertEqual(result.stats.reliable, expected_reliable)


if __name__ == "__main__":
    unittest.main()
