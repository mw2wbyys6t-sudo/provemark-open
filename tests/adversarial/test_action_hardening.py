from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION_FILE = ROOT / "action" / "action.yml"
WORKFLOW_DIR = ROOT / ".github" / "workflows"

EXPECTED_INPUTS = {
    "path": (".", "要扫描的仓库路径"),
    "fail-on": (
        "high",
        "达到该严重度及以上时让 job 失败（none / low / medium / high / critical）",
    ),
    "min-confidence": ("0.5", "低于该置信度的问题不参与门禁（0-1）"),
    "sarif-file": ("provemark.sarif", "SARIF 输出路径"),
    "upload-sarif": (
        "true",
        "是否上传到 GitHub Code Scanning（需要 security-events write 权限）",
    ),
}

RESERVED_EXTRA_ARGS = (
    "--config /tmp/evil.toml",
    "--config=/tmp/evil.toml",
    "--output /tmp/x",
    "--output=/tmp/x",
    "-o /tmp/x",
    "-o/tmp/x",
    "--format json",
    "--format=json",
    "-f json",
    "-fjson",
    "--fail-on none",
    "--fail-on=none",
    "--min-confidence 0",
    "--min-confidence=0",
    "--trust-repo-config",
)

ALLOWED_SCANNERS = "repo,secrets,pii,security,ai,dependency,license,supply,fossa"


def load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _bash_usable() -> bool:
    """真正的 bash 解释器：退出码 0 且回显 ok。

    Windows 上 ``C:\\Windows\\system32\\bash.EXE`` 只是 WSL 的残根，未安装发行版时
    会以非 0 退出并报 ``execvpe(/bin/bash) failed``，不能被当作可用。
    """
    if shutil.which("bash") is None:
        return False
    try:
        result = subprocess.run(
            ["bash", "--norc", "-c", "echo ok"],
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and "ok" in result.stdout


BASH_USABLE = _bash_usable()
SKIP_BASH = "需要可用的 bash 解释器（本机 WSL 残根不算）"


def scan_step() -> dict[str, Any]:
    action = load_yaml(ACTION_FILE)
    return next(step for step in action["runs"]["steps"] if step.get("id") == "scan")


def inside_double_quotes(script: str, offset: int) -> bool:
    double_quoted = False
    single_quoted = False
    escaped = False
    for character in script[:offset]:
        if escaped:
            escaped = False
            continue
        if character == "\\" and not single_quoted:
            escaped = True
            continue
        if character == "'" and not double_quoted:
            single_quoted = not single_quoted
        elif character == '"' and not single_quoted:
            double_quoted = not double_quoted
    return double_quoted and not single_quoted


class ActionInputContractTests(unittest.TestCase):
    def test_five_existing_inputs_keep_name_default_and_description(self) -> None:
        inputs = load_yaml(ACTION_FILE)["inputs"]
        for name, (default, description) in EXPECTED_INPUTS.items():
            with self.subTest(name=name):
                self.assertIn(name, inputs)
                self.assertEqual(inputs[name]["default"], default)
                self.assertEqual(inputs[name]["description"], description)

    @unittest.skipUnless(BASH_USABLE, SKIP_BASH)
    def test_action_run_scripts_are_valid_bash(self) -> None:
        action = load_yaml(ACTION_FILE)
        for step in action["runs"]["steps"]:
            script = step.get("run")
            if not script or step.get("shell") != "bash":
                continue
            with self.subTest(step=step.get("name")):
                result = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(BASH_USABLE, SKIP_BASH)
class ExtraArgsExecutionTests(unittest.TestCase):
    def execute_scan(self, extra_args: str, **overrides: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        script = scan_step()["run"]
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            binary_dir = root / "bin"
            binary_dir.mkdir()
            capture_file = root / "argv.bin"
            fake_provemark = binary_dir / "provemark"
            fake_provemark.write_text(
                "#!/usr/bin/env bash\nprintf '%s\\0' \"$@\" > \"$CAPTURE_FILE\"\n",
                encoding="utf-8",
            )
            fake_provemark.chmod(0o755)
            output_file = root / "output" / "result.sarif"
            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": f"{binary_dir}:{environment['PATH']}",
                    "CAPTURE_FILE": str(capture_file),
                    "GITHUB_OUTPUT": str(root / "github-output"),
                    "INPUT_PATH": ".",
                    "INPUT_FAIL_ON": "high",
                    "INPUT_MIN_CONFIDENCE": "0.5",
                    "INPUT_SARIF": str(output_file),
                    "INPUT_EXTRA": extra_args,
                }
            )
            for name, value in overrides.items():
                environment[name] = value
            result = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", script],
                text=True,
                capture_output=True,
                env=environment,
                timeout=5,
                check=False,
            )
            argv: list[str] = []
            if capture_file.exists():
                argv = [part.decode("utf-8") for part in capture_file.read_bytes().split(b"\0")[:-1]]
            return result, argv

    def test_reserved_and_unknown_arguments_exit_two(self) -> None:
        unsafe_args = list(RESERVED_EXTRA_ARGS) + [
            "--ai-prompt /tmp/evil.md",
            "--staged",
            "positional-path",
            "--only -secrets",
            "--only secrets,unknown",
            "--only secrets,,pii",
            "--only secrets,",
            "--skip",
            "--skip=",
        ]
        for extra_args in unsafe_args:
            with self.subTest(extra_args=extra_args):
                result, argv = self.execute_scan(extra_args)
                self.assertEqual(
                    result.returncode,
                    2,
                    f"未拒绝 {extra_args!r}; argv={argv!r}; stderr={result.stderr}",
                )
                self.assertEqual(argv, [])

    def test_allowed_flags_and_scanner_lists_are_preserved_as_argv(self) -> None:
        allowed_args = (
            "--offline",
            "--no-history",
            "--quiet",
            "--verbose",
            "--only secrets,pii",
            "--skip ai",
            f"--only={ALLOWED_SCANNERS}",
            "--skip=repo,secrets",
            "--offline --no-history --quiet --verbose --only secrets,pii --skip ai",
        )
        for extra_args in allowed_args:
            with self.subTest(extra_args=extra_args):
                result, argv = self.execute_scan(extra_args)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = extra_args.split()
                self.assertEqual(argv[2 : 2 + len(expected)], expected)
                self.assertEqual(
                    argv[2 + len(expected) :],
                    [
                        "--fail-on",
                        "high",
                        "--min-confidence",
                        "0.5",
                        "--format",
                        "sarif",
                        "-o",
                        argv[-1],
                    ],
                )
                self.assertNotIn("", argv)

    def test_safe_inputs_remain_independent_quoted_argv(self) -> None:
        path = "repo with spaces/*"
        sarif_file = "SARIF dir with spaces/result *.sarif"
        result, argv = self.execute_scan(
            "",
            INPUT_PATH=path,
            INPUT_FAIL_ON="none;--config=/tmp/evil.toml",
            INPUT_MIN_CONFIDENCE="0 --config /tmp/evil.toml",
            INPUT_SARIF=sarif_file,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(argv[:4], ["scan", path, "--fail-on", "none;--config=/tmp/evil.toml"])
        self.assertIn("0 --config /tmp/evil.toml", argv)
        self.assertIn(sarif_file, argv)


class WorkflowHardeningTests(unittest.TestCase):
    def test_run_scripts_use_env_and_quote_github_shell_variables(self) -> None:
        files = [ACTION_FILE, *sorted(WORKFLOW_DIR.glob("*.yml"))]
        variable_pattern = re.compile(r"\$(?:\{)?(?:INPUT|ACTION|GITHUB|RUNNER)_[A-Z0-9_]+")
        for path in files:
            data = load_yaml(path)
            jobs = data.get("jobs", {})
            steps = [step for job in jobs.values() for step in job.get("steps", [])]
            if path == ACTION_FILE:
                steps = data["runs"]["steps"]
            for step in steps:
                script = step.get("run")
                if not script:
                    continue
                with self.subTest(path=path.name, step=step.get("name")):
                    self.assertNotIn("${{", script)
                    for match in variable_pattern.finditer(script):
                        directly_opens_quote = match.start() > 0 and script[match.start() - 1] == '"'
                        self.assertTrue(
                            inside_double_quotes(script, match.start()) or directly_opens_quote,
                            f"{match.group(0)} 未在双引号内: {script}",
                        )

    def test_every_scan_in_pr_triggered_workflows_is_offline(self) -> None:
        for name in ("provemark.yml", "pr-guard.yml"):
            path = WORKFLOW_DIR / name
            data = load_yaml(path)
            for job_name, job in data["jobs"].items():
                for step in job.get("steps", []):
                    script = step.get("run", "")
                    if "provemark scan" not in script:
                        continue
                    with self.subTest(workflow=name, job=job_name, step=step.get("name")):
                        self.assertIn("--offline", script)

    def test_no_pull_request_target_and_all_actions_are_sha_pinned(self) -> None:
        files = [ACTION_FILE, *sorted(WORKFLOW_DIR.glob("*.yml"))]
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertNotIn("pull_request_target", text)
                for match in re.finditer(r"^\s*uses:\s*['\"]?([^'\"\s#]+)", text, re.MULTILINE):
                    reference = match.group(1)
                    self.assertRegex(reference, r"@[0-9a-f]{40}$", reference)


if __name__ == "__main__":
    unittest.main()
