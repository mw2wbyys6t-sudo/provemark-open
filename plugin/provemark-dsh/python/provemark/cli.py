from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

from . import __version__, ai_usage, fossa_deps, history, notices, vendored
from . import diff as diff_report
from .config import DEFAULT_CONFIG_TEMPLATE, ConfigError, find_config_file, load_config
from .engine import gate_failed, run_scan
from .fixers import FIX_TARGETS, apply_action, install_hook, plan, uninstall_hook
from .report import FORMATS, ai_fix_prompt, dump, format_for_output, render
from .report import dashboard as dashboard_report
from .report.console import use_color
from .rules.catalog import catalog

SCANNERS = ("repo", "secrets", "pii", "security", "ai", "dependency", "license", "supply", "fossa")
SEVERITY_CHOICES = ("none", "low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="provemark",
        description="源印：本地扫描仓库的原创性与风险——许可证冲突、依赖漏洞、凭据泄漏、敏感数据、AI 代码风险与供应链问题。",
    )
    parser.add_argument("--version", action="version", version=f"provemark {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="扫描仓库")
    scan.add_argument("path", nargs="?", default=".", help="仓库路径（默认当前目录）")
    scan.add_argument("-f", "--format", default="auto", choices=(*FORMATS, "auto"), help="输出格式")
    scan.add_argument("-o", "--output", help="写入文件；不给则打印到终端")
    scan.add_argument("--fail-on", choices=SEVERITY_CHOICES, help="出现该级别及以上问题时返回退出码 1")
    scan.add_argument(
        "--min-confidence",
        type=float,
        default=None,
        dest="min_confidence",
        metavar="0-1",
        help="低于该置信度的问题不参与门禁（默认为策略文件里的值）",
    )
    scan.add_argument("--offline", action="store_true", help="不访问网络（跳过漏洞与依赖许可证查询）")
    scan.add_argument(
        "--allow-partial",
        action="store_true",
        help="扫描器失败时仍按已检出问题判定门禁（默认失败即阻断，不完整结果不等于干净）",
    )
    scan.add_argument("--staged", action="store_true", help="只扫描 Git 暂存区（用于 pre-commit）")
    scan.add_argument("--only", help="只运行指定扫描器，逗号分隔")
    scan.add_argument("--skip", help="跳过指定扫描器，逗号分隔")
    scan.add_argument("-v", "--verbose", action="store_true", help="终端输出显示全部问题")
    scan.add_argument("--quiet", action="store_true", help="只输出一行摘要")
    scan.add_argument("--no-color", action="store_true", help="关闭颜色")
    scan.add_argument("--config", help="指定策略文件")
    scan.add_argument(
        "--trust-repo-config",
        action="store_true",
        help="信任仓库内自动发现的配置（默认只允许收紧项；显式 --config 始终受信任）",
    )
    scan.add_argument("--ai-prompt", metavar="FILE", help="生成可交给 AI 代理的修复指令文件")
    scan.add_argument("--test-command", default="", help="写入修复指令的验证命令，如 pytest -q")
    scan.add_argument(
        "--sbom",
        metavar="FILE",
        help="读取 FOSSA / CycloneDX / SPDX 的 JSON SBOM，与本地许可证结论交叉核对",
    )
    scan.add_argument(
        "--no-history",
        action="store_true",
        help="不把本次结果写入进度历史（默认写入，供 progress / dashboard 使用）",
    )
    scan.add_argument(
        "--history-source",
        default="cli",
        metavar="NAME",
        help="写入历史时记录的来源标记（默认 cli；插件传 dsh）",
    )
    scan.add_argument(
        "--history-file",
        metavar="FILE",
        help="覆盖历史库路径（默认取 $PROVEMARK_HISTORY_FILE 或缓存目录）",
    )

    progress = sub.add_parser("progress", help="查看单个项目或全部项目的进度")
    progress.add_argument("path", nargs="?", default=".", help="项目路径（默认当前目录）")
    progress.add_argument("--all", action="store_true", help="列出本机所有项目的进度")
    progress.add_argument("--days", type=int, default=0, help="只看最近 N 天（默认全部）")
    progress.add_argument("--json", action="store_true", dest="as_json", help="输出 JSON（给工具/脚本消费）")
    progress.add_argument("--history-file", metavar="FILE", help="覆盖历史库路径")

    board = sub.add_parser("dashboard", help="生成单文件 HTML 进度仪表盘")
    board.add_argument("path", nargs="?", default=".", help="项目路径（默认当前目录）")
    board.add_argument("--all", action="store_true", help="汇总本机所有项目")
    board.add_argument("-o", "--output", help="输出文件（默认 <项目>/provemark-progress.html）")
    board.add_argument("--days", type=int, default=0, help="只看最近 N 天（默认全部）")
    board.add_argument("--print", dest="print_only", action="store_true", help="输出到 stdout，不写文件")
    board.add_argument("--history-file", metavar="FILE", help="覆盖历史库路径")

    diff = sub.add_parser("diff", help="对比两份 JSON 报告（用于 PR 评论）")
    diff.add_argument("base", help="基线报告（如 base.json）")
    diff.add_argument("head", help="本次报告（如 head.json）")
    diff.add_argument(
        "-f",
        "--format",
        default="markdown",
        choices=("markdown", "text", "json"),
        help="输出格式（默认 markdown，可直接贴进 PR 评论）",
    )
    diff.add_argument("-o", "--output", help="写入文件；不给则打印到终端")
    diff.add_argument("--label-base", default="", help="基线侧显示名（默认 base）")
    diff.add_argument("--label-head", default="", help="本次侧显示名（默认 head）")
    diff.add_argument("--max-items", type=int, default=8, metavar="N", help="每类最多列出 N 条（默认 8）")
    diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="新增了高危/致命问题时返回退出码 1",
    )

    init = sub.add_parser("init", help="初始化策略文件与 CI（只创建缺失文件）")
    init.add_argument("path", nargs="?", default=".")
    init.add_argument("--license", default="", help="项目许可证 SPDX 标识（默认 Apache-2.0）")
    init.add_argument("--author", default="", help="版权所有者（默认取 git user.name）")
    init.add_argument("--no-ci", action="store_true", help="不生成 GitHub Actions 工作流")
    init.add_argument("--apply", action="store_true", help="实际写入（默认只预览）")

    fix = sub.add_parser("fix", help="修复不需要判断的问题（默认只预览）")
    fix.add_argument("path", nargs="?", default=".")
    fix.add_argument("--apply", action="store_true", help="实际写入文件")
    fix.add_argument("--force", action="store_true", help="允许覆盖已存在文件")
    fix.add_argument("--license", default="", help="生成 LICENSE 时使用的 SPDX 标识")
    fix.add_argument("--author", default="", help="版权所有者")
    fix.add_argument("--only", help="只处理指定项，逗号分隔（license/gitignore/security/config/ci）")

    ignore = sub.add_parser("ignore", help="登记豁免（必须写原因与到期时间）")
    ignore.add_argument("fingerprint", nargs="?", default="", help="问题指纹（报告里可复制）")
    ignore.add_argument("--rule", default="", help="按规则 ID 豁免，如 SCP-007")
    ignore.add_argument("--path", default="", help="按路径 glob 豁免，如 tools/**")
    ignore.add_argument("--reason", required=True, help="为什么要接受这个风险")
    ignore.add_argument("--expires", default="", help="到期日期 YYYY-MM-DD（默认 90 天后）")
    ignore.add_argument("--config", default="", help="写入哪个策略文件")
    ignore.add_argument("--root", default=".", help="仓库路径（默认当前目录）")

    explain = sub.add_parser("explain", help="解释一条规则的判定逻辑")
    explain.add_argument("rule_id")

    rules = sub.add_parser("rules", help="列出全部规则")
    rules.add_argument("--category", help="按维度过滤")

    hook = sub.add_parser("hook", help="安装 / 移除 pre-commit 钩子")
    hook.add_argument("action", choices=("install", "uninstall"))
    hook.add_argument("path", nargs="?", default=".")
    hook.add_argument("--force", action="store_true")

    deps_export = sub.add_parser(
        "fossa-deps",
        help="生成 fossa-deps.yml，补齐 FOSSA 自己扫不到的依赖",
    )
    deps_export.add_argument("path", nargs="?", default=".", help="仓库路径（默认当前目录）")
    deps_export.add_argument(
        "-o",
        "--output",
        help="输出路径（默认 <repo>/fossa-deps.yml；已有手写文件时自动改名）",
    )
    deps_export.add_argument(
        "--mode",
        choices=("missing", "all"),
        default="missing",
        help="missing：只补 FOSSA 扫不到的部分（vendored 目录）；all：导出全部 FOSSA 支持的依赖",
    )
    deps_export.add_argument("--limit", type=int, default=fossa_deps.DEFAULT_LIMIT, help="all 模式最多导出条数")
    deps_export.add_argument("--force", action="store_true", help="允许覆盖已存在的手写文件")
    deps_export.add_argument("--print", dest="print_only", action="store_true", help="只打印内容，不写文件")

    notices = sub.add_parser(
        "notices",
        help="生成 THIRD_PARTY_NOTICES.md（第三方组件归因）",
    )
    notices.add_argument("path", nargs="?", default=".", help="仓库路径（默认当前目录）")
    notices.add_argument(
        "-o",
        "--output",
        help="输出路径（默认 <repo>/THIRD_PARTY_NOTICES.md；已有手写文件时自动改名）",
    )
    notices.add_argument("--force", action="store_true", help="允许覆盖已存在的手写文件")
    notices.add_argument("--offline", action="store_true", help="不访问网络，只用缓存里的许可证")
    notices.add_argument("--print", dest="print_only", action="store_true", help="只打印内容，不写文件")

    ai_usage_cmd = sub.add_parser(
        "ai-usage",
        help="生成 AI_USAGE.md（AI 使用声明）",
    )
    ai_usage_cmd.add_argument("path", nargs="?", default=".", help="仓库路径（默认当前目录）")
    ai_usage_cmd.add_argument("-o", "--output", help="输出路径（默认 <repo>/AI_USAGE.md）")
    ai_usage_cmd.add_argument("--force", action="store_true", help="允许覆盖已存在的手写文件")
    ai_usage_cmd.add_argument("--print", dest="print_only", action="store_true", help="只打印内容，不写文件")

    vendored_cmd = sub.add_parser(
        "vendored",
        help="生成 VENDORED.md（vendored 代码来源记录）",
    )
    vendored_cmd.add_argument("path", nargs="?", default=".", help="仓库路径（默认当前目录）")
    vendored_cmd.add_argument("-o", "--output", help="输出路径（默认 <repo>/VENDORED.md）")
    vendored_cmd.add_argument("--force", action="store_true", help="允许覆盖已存在的手写文件")
    vendored_cmd.add_argument("--print", dest="print_only", action="store_true", help="只打印内容，不写文件")

    return parser


def _split(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def _warn_legacy_config(config) -> None:
    path = getattr(config, "config_path", None)
    if path is not None and "reposentinel" in path.name:
        print(
            f"提示：检测到旧配置文件 {path.name}，建议改名为 .provemark.toml"
            "（旧名仍可读，但不会再被写入）",
            file=sys.stderr,
        )


def _load(path: Path, config_path: str | None, trust_repo_config: bool = False):
    cli_config = bool(config_path)
    selected_path = config_path or os.environ.get("PROVEMARK_CONFIG")
    explicit = Path(selected_path).expanduser() if selected_path else None
    config = load_config(path, explicit, trust_repo_config=trust_repo_config)
    if selected_path and not cli_config:
        config.config_source = "environment"
    _warn_legacy_config(config)
    return config


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"路径不存在：{root}", file=sys.stderr)
        return 2
    root = root.resolve()
    unsafe = _reject_unsafe_root(root)
    if unsafe is not None:
        return unsafe
    try:
        config = _load(
            root,
            args.config,
            trust_repo_config=getattr(args, "trust_repo_config", False),
        )
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2

    only = _split(args.only)
    skip = _split(args.skip)
    for name in (only or []) + (skip or []):
        if name not in SCANNERS:
            print(f"未知扫描器：{name}（可选：{', '.join(SCANNERS)}）", file=sys.stderr)
            return 2

    if args.sbom:
        sbom_path = Path(args.sbom).expanduser()
        if not sbom_path.is_file():
            print(f"SBOM 文件不存在：{sbom_path}", file=sys.stderr)
            print("提示：用 `fossa report attribution --format cyclonedx-json -o sbom.json` 导出后重试。", file=sys.stderr)
            return 2
        args.sbom = str(sbom_path)

    fail_on = args.fail_on or config.fail_on
    min_confidence = config.min_confidence
    if args.min_confidence is not None:
        if not 0 <= args.min_confidence <= 1:
            print("--min-confidence 必须在 0 到 1 之间", file=sys.stderr)
            return 2
        min_confidence = args.min_confidence
    try:
        result = run_scan(
            root,
            config,
            offline=args.offline,
            staged_only=args.staged,
            only=only,
            skip=skip,
            sbom=args.sbom,
        )
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"扫描失败：{exc}", file=sys.stderr)
        return 2

    # Progress tracking is best-effort: a read-only cache directory or a full disk
    # must never turn a successful scan into a failed command.
    # A scope-limited scan (--only / --skip / --staged) is not the project's state,
    # so it never becomes a progress point — otherwise the timeline would mix
    # "pii only" scores with full scans.
    partial = bool(only) or bool(skip) or bool(args.staged)
    if not getattr(args, "no_history", False) and not partial:
        _record_history(
            result,
            source=getattr(args, "history_source", "cli") or "cli",
            mode="offline" if args.offline else "online",
            path=getattr(args, "history_file", None),
        )

    fmt = format_for_output(args.output or "", args.format)
    try:
        if args.output:
            if fmt == "table":
                from .report import console

                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(console.render(result, verbose=args.verbose, color=False))
            else:
                dump(result, fmt, args.output)
            if not args.quiet:
                print(_summary_line(result), file=sys.stderr)
                print(f"报告已写入 {args.output}", file=sys.stderr)
        elif not args.quiet:
            if fmt == "table":
                from .report import console

                color = False if args.no_color else None
                sys.stdout.write(console.render(result, verbose=args.verbose, color=color))
            else:
                content = render(result, fmt, verbose=args.verbose)
                sys.stdout.write(content if content.endswith("\n") else content + "\n")

        if args.ai_prompt:
            content = ai_fix_prompt(result, test_command=args.test_command)
            Path(args.ai_prompt).write_text(content, encoding="utf-8")
            if not args.quiet:
                print(f"AI 修复指令已写入 {args.ai_prompt}", file=sys.stderr)
    except OSError as exc:
        target = args.output or args.ai_prompt
        print(f"写入失败：{exc}", file=sys.stderr)
        print(f"请确认目标路径可写、父目录存在：{target}", file=sys.stderr)
        return 2

    if args.allow_partial:
        failed = gate_failed(result, fail_on, min_confidence, allow_partial=True)
    else:
        failed = gate_failed(result, fail_on, min_confidence)
    return 1 if failed else 0


def _record_history(result, *, source: str, mode: str, path: str | None) -> None:
    target = Path(path).expanduser() if path else None
    try:
        record = history.record_from_scan(result, source=source, mode=mode)
        appended = history.append_record(record, path=target)
    except (OSError, ValueError, TypeError) as exc:
        print(f"提示：本次进度未写入历史（{exc}）；扫描结果不受影响。", file=sys.stderr)
        return
    if appended is None and not os.environ.get("PROVEMARK_QUIET_HISTORY"):
        print("提示：本次结果与上次完全相同，已并入已有历史记录点。", file=sys.stderr)


def _summary_line(result) -> str:
    score = result.score
    counts = result.counts_by_severity()
    score_text = f"{score.total}/100 ({score.grade})" if score else "-"
    return (
        f"Provemark: {score_text} · 致命 {counts['critical']} · 高危 {counts['high']} "
        f"· 中危 {counts['medium']} · 低危 {counts['low']}"
    )


def _reject_unsafe_root(root: Path) -> int | None:
    """拒绝文件系统根与用户主目录。

    扫描 `C:\\` 或 `~` 会遍历无界目录树：既不是用户想做的事，也会让命令跑上
    几分钟甚至超时。插件侧的 resolveRoot 已经拒绝同样的根，CLI 要保持一致。
    """
    try:
        home = Path.home().resolve()
    except (RuntimeError, OSError):
        home = None
    if root.parent == root:
        print(f"拒绝扫描：{root} 是文件系统根；请指定具体项目目录。", file=sys.stderr)
        return 2
    if home is not None and root == home:
        print(f"拒绝扫描：{root} 是用户主目录；请指定具体项目目录。", file=sys.stderr)
        return 2
    return None


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    unsafe = _reject_unsafe_root(root)
    if unsafe is not None:
        return unsafe
    try:
        config = load_config(root)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    _warn_legacy_config(config)

    actions = plan(
        root,
        config,
        result=None,
        license_id=args.license,
        holder=args.author,
        include_ci=not args.no_ci,
    )
    if not actions:
        print("仓库结构已经完整，没有需要创建的文件。")
        return 0
    print("将要执行：")
    for action in actions:
        print(f"  + {action.summary()}")
    if not args.apply:
        print("\n这是预览。确认后加 --apply 实际写入。")
        return 0
    print("")
    for action in actions:
        print("  " + apply_action(root, action, force=False))
    print("\n下一步：provemark scan")
    return 0


def cmd_fix(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    unsafe = _reject_unsafe_root(root)
    if unsafe is not None:
        return unsafe
    try:
        config = load_config(root)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    _warn_legacy_config(config)
    only = _split(args.only)
    for name in only or []:
        if name not in FIX_TARGETS:
            print(
                f"未知修复项：{name}（可选：{', '.join(FIX_TARGETS)}）",
                file=sys.stderr,
            )
            return 2
    actions = plan(
        root,
        config,
        result=None,  # type: ignore[arg-type]
        license_id=args.license,
        holder=args.author,
        include_ci=False,
        only=only,
    )
    if not actions:
        print("没有可自动修复的项。代码层面的问题请用 `provemark scan --ai-prompt fix.md` 交给 AI 代理。")
        return 0
    print("可自动修复：")
    for action in actions:
        print(f"  · {action.summary()}")
    if not args.apply:
        print("\n这是预览（不会改动任何文件）。确认后执行：provemark fix --apply")
        return 0
    print("")
    for action in actions:
        print("  " + apply_action(root, action, force=args.force))
    return 0


def cmd_ignore(args: argparse.Namespace) -> int:
    if not (args.fingerprint or args.rule or args.path):
        print("至少提供指纹、--rule 或 --path 之一", file=sys.stderr)
        return 2
    expires = args.expires or (dt.date.today() + dt.timedelta(days=90)).isoformat()
    try:
        expires_date = dt.date.fromisoformat(expires)
    except ValueError:
        print("--expires 需要 YYYY-MM-DD 格式", file=sys.stderr)
        return 2
    if expires_date <= dt.date.today():
        print("--expires 必须晚于今天", file=sys.stderr)
        return 2

    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        print(f"仓库路径不存在：{root}", file=sys.stderr)
        return 2
    target = Path(args.config).expanduser() if args.config else find_config_file(root)
    if target is None:
        target = root / ".provemark.toml"
        target.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
        print(f"已创建策略文件 {target}")

    from .config import IgnoreRule

    rule = IgnoreRule(
        fingerprint=args.fingerprint,
        rule=args.rule,
        path=args.path,
        reason=args.reason,
        expires=expires,
        created=dt.date.today().isoformat(),
    )
    with target.open("a", encoding="utf-8") as handle:
        handle.write("\n" + rule.to_toml())
    print(f"已登记豁免，到期日 {expires}：{args.reason}")
    print("提示：豁免到期后问题会自动重新计分。")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    rule_id = args.rule_id.upper()
    entry = catalog().get(rule_id)
    if entry is None:
        print(f"没有找到规则 {rule_id}。可用 `provemark rules` 查看全部规则。", file=sys.stderr)
        return 2
    print(f"{rule_id}  {entry.get('title', '')}")
    print(f"维度：{entry.get('category', '')}    默认级别：{entry.get('severity', '')}")
    if entry.get("cwe"):
        print(f"标准：{entry.get('cwe')} / {entry.get('owasp', '')}")
    print(f"为什么是问题：{entry.get('message', '')}")
    print(f"怎么修：{entry.get('remediation', '')}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    entries = catalog()
    category = args.category
    rows = []
    for rule_id, entry in sorted(entries.items()):
        if category and entry.get("category") != category:
            continue
        rows.append(f"  {rule_id:<8} {entry.get('severity', ''):<9} {entry.get('title', '')}")
    if not rows:
        print("没有匹配的规则")
        return 0
    print(f"共 {len(rows)} 条规则：")
    print("\n".join(rows))
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    message = install_hook(root, force=args.force) if args.action == "install" else uninstall_hook(root)
    print(message)
    return 0 if "无法" not in message else 2


def _print_skipped(skipped: dict[str, int]) -> None:
    for reason, count in sorted(skipped.items(), key=lambda item: (-item[1], item[0])):
        print(f"  跳过 {count} 条：{reason}")


def cmd_fossa_deps(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"目录不存在：{root}", file=sys.stderr)
        return 2
    try:
        config = _load(root, None)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2

    declared = fossa_deps.load_declared(root)
    planned = fossa_deps.plan(
        root,
        config,
        mode=args.mode,
        limit=max(1, args.limit),
        declared=declared,
    )
    if planned.empty:
        print("不需要生成：没有 FOSSA 扫不到的依赖需要补充。")
        _print_skipped(planned.skipped)
        return 0

    if args.print_only:
        sys.stdout.write(fossa_deps.render(planned))
        return 0

    target = Path(args.output).expanduser() if args.output else root / "fossa-deps.yml"
    drops_referenced = False
    if target.is_file():
        try:
            previous = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            previous = ""
        drops_referenced = (
            fossa_deps.MARKER in previous
            and "referenced-dependencies:" in previous
            and not planned.referenced
        )
    written, redirected = fossa_deps.write(planned, target, force=args.force)
    print(f"已生成 {written}（mode={planned.mode}）")
    if planned.referenced:
        note = f"，其中 {planned.unpinned} 条未固定版本" if planned.unpinned else ""
        print(f"  引用依赖 {len(planned.referenced)} 条{note}")
    if planned.vendored:
        names = "、".join(name for name, _ in planned.vendored[:5])
        suffix = "…" if len(planned.vendored) > 5 else ""
        print(f"  vendored 目录 {len(planned.vendored)} 个：{names}{suffix}")
    _print_skipped(planned.skipped)
    if drops_referenced:
        print("\n注意：上次生成的 referenced-dependencies 已被移除（当前是 missing 模式）。")
        print("      需要保留全量声明请重跑：provemark fossa-deps --mode all")
    if redirected:
        print(f"\n仓库里已有手写的 {target.name}，本次写到 {written.name}，没有改动你的文件。")
        print(f"让 FOSSA 读它：fossa analyze --fossa-deps-file {written.name}")
    else:
        print("\n下一步：fossa analyze（会自动读取根目录的 fossa-deps.yml）")
    return 0


def cmd_notices(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"目录不存在：{root}", file=sys.stderr)
        return 2
    try:
        config = _load(root, None)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2

    context = notices.build_context(root, config, offline=args.offline)
    entries, unknown = notices.collect(context)
    if not entries:
        print("没有找到第三方依赖，无需生成归因文件。")
        return 0
    for note in context.notes:
        print(f"  注意：{note}")

    if args.print_only:
        sys.stdout.write(notices.render(entries, unknown))
        return 0

    target = Path(args.output).expanduser() if args.output else root / notices.DEFAULT_NAME
    written, redirected = notices.write(entries, unknown, target, force=args.force)
    print(f"已生成 {written}")
    print(f"  覆盖 {len(entries)} 个组件，其中 {unknown} 个许可证未知")
    if redirected:
        print(f"\n仓库里已有手写的 {target.name}，本次写到 {written.name}，没有改动你的文件。")
    if unknown:
        print("  许可证未知的组件需要人工补齐后再对外分发。")
    return 0


def cmd_ai_usage(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"目录不存在：{root}", file=sys.stderr)
        return 2
    artifacts = ai_usage.detect_artifacts(root)
    if args.print_only:
        sys.stdout.write(ai_usage.render(artifacts))
        return 0
    target = Path(args.output).expanduser() if args.output else root / ai_usage.DEFAULT_NAME
    written, redirected = ai_usage.write(target, artifacts, force=args.force)
    print(f"已生成 {written}")
    if artifacts:
        print(f"  检测到 AI 工具痕迹：{'、'.join(artifacts)}")
    else:
        print("  未检测到 AI 工具痕迹；如果确实用过，请手动补充工具与范围")
    if redirected:
        print(f"\n仓库里已有手写的 {target.name}，本次写到 {written.name}，没有改动你的文件。")
    print("  下一步：把「待填写」替换成实际情况，这份声明才能用于尽调。")
    return 0


def cmd_vendored(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"目录不存在：{root}", file=sys.stderr)
        return 2
    try:
        config = _load(root, None)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    entries, truncated = vendored.detect(root, config)
    if not entries:
        print("没有检测到 vendored 目录（vendor/、third_party/ 等且含 LICENSE）。")
        return 0
    if args.print_only:
        sys.stdout.write(vendored.render(entries, truncated))
        return 0
    target = Path(args.output).expanduser() if args.output else root / vendored.DEFAULT_NAME
    written, redirected = vendored.write(target, entries, truncated, force=args.force)
    print(f"已生成 {written}")
    print(f"  共 {len(entries)} 个 vendored 目录")
    if redirected:
        print(f"\n仓库里已有手写的 {target.name}，本次写到 {written.name}，没有改动你的文件。")
    print("  下一步：补齐上游地址与版本/Commit，否则无法证明来源。")
    return 0


def _history_path(args: argparse.Namespace) -> Path | None:
    raw = getattr(args, "history_file", None)
    return Path(raw).expanduser() if raw else None


def cmd_progress(args: argparse.Namespace) -> int:
    records = history.load_history(_history_path(args))
    if not records:
        print("历史库还是空的：先扫描一次任意项目，之后就能在这里看进度。")
        return 0

    if args.all:
        report = history.build_report(records, days=args.days, path=_history_path(args))
        if args.as_json:
            sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
            return 0
        _print_overview(report)
        return 0

    root = Path(args.path).expanduser().resolve()
    events = history.project_events(records, str(root))
    if not events:
        print(f"{root} 还没有扫描记录。跑一次 `provemark scan {root}` 后即可跟踪进度。")
        return 0
    if args.days:
        events = history.filter_recent(events, args.days)
    progress = history.project_progress(events)
    if args.as_json:
        sys.stdout.write(json.dumps(progress, ensure_ascii=False, indent=2) + "\n")
        return 0
    _print_project(progress)
    return 0


def _print_overview(report: dict) -> None:
    totals = report.get("totals", {})
    projects = report.get("projects", [])
    print(f"Provemark 进度 · 本机 {totals.get('projects', 0)} 个项目 · {totals.get('scans', 0)} 次扫描")
    print(f"  未修复 {totals.get('open', 0)} 条 · 近 7 天修复 {totals.get('fixed_recent', 0)} / 新增 {totals.get('new_recent', 0)}")
    print()
    header = f"{'项目':<44}{'分数':>6}{'等级':>5}{'未修复':>7}{'7天修/新':>11}  最近扫描"
    print(header)
    print("-" * len(header))
    for project in projects:
        current = project.get("current", {}) or {}
        root = str(project.get("root", ""))
        shown = root if len(root) <= 42 else "…" + root[-41:]
        recent = project.get("last_ts", "")
        print(
            f"{shown:<44}{str(current.get('score', '—')):>6}{str(current.get('grade', '—')):>5}"
            f"{project.get('open_count', 0):>7}"
            f"{str(len(project.get('fixed_recent', []) or [])) + '/' + str(len(project.get('new_recent', []) or [])):>11}"
            f"  {str(recent).replace('T', ' ').replace('Z', '')}"
        )


def _print_project(progress: dict) -> None:
    current = progress.get("current", {}) or {}
    counts = current.get("counts", {}) or {}
    delta = progress.get("delta_score")
    delta_text = "首次记录" if delta is None else (f"较首次 {delta:+d}" if delta else "与首次持平")
    print(f"Provemark 进度 · {progress.get('root', '')}")
    print(
        f"  当前 {current.get('score', '—')}/100 {current.get('grade', '—')}（{delta_text}）"
        f" · {progress.get('scans', 0)} 次扫描 · 最近 {str(progress.get('last_ts', '')).replace('T', ' ').replace('Z', '')}"
    )
    print(
        f"  未修复 {progress.get('open_count', 0)}：致命 {counts.get('critical', 0)} · 高危 {counts.get('high', 0)}"
        f" · 中危 {counts.get('medium', 0)} · 低危 {counts.get('low', 0)} · 提示 {counts.get('info', 0)}"
    )
    print(
        f"  累计修掉 {progress.get('fixed_count', 0)} · 复发 {progress.get('reopened_count', 0)}"
        f" · 近 7 天：修复 {len(progress.get('fixed_recent', []) or [])} / 新增 {len(progress.get('new_recent', []) or [])}"
    )
    entries = progress.get("open", []) or []
    if entries:
        print()
        print(f"  未修复问题（{len(entries)}）")
        for entry in entries[:12]:
            location = entry.get("path") or "（仓库级）"
            print(
                f"    [{str(entry.get('severity', '')):<8}] {entry.get('rule', ''):<8} {location}"
                f"   首次 {str(entry.get('first_ts', '')).replace('T', ' ').replace('Z', '')}"
            )
        if len(entries) > 12:
            print(f"    …还有 {len(entries) - 12} 条")


def cmd_dashboard(args: argparse.Namespace) -> int:
    records = history.load_history(_history_path(args))
    if not records:
        print("历史库还是空的：先扫描一次任意项目，再来生成仪表盘。")
        return 0
    if args.all:
        report = history.build_report(records, days=args.days, path=_history_path(args))
        title = "Provemark 进度 · 全部项目"
        default_target = Path.cwd() / "provemark-progress.html"
    else:
        root = Path(args.path).expanduser().resolve()
        report = history.build_report(records, days=args.days, roots=[str(root)], path=_history_path(args))
        title = f"Provemark 进度 · {root.name}"
        default_target = root / "provemark-progress.html"
        if not report.get("projects"):
            print(f"{root} 还没有扫描记录。跑一次 `provemark scan {root}` 后即可生成仪表盘。")
            return 0

    document = dashboard_report.render_dashboard(report, title=title)
    if args.print_only:
        sys.stdout.buffer.write(document.encode("utf-8"))
        return 0
    target = Path(args.output).expanduser() if args.output else default_target
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(document, encoding="utf-8")
    except OSError as exc:
        print(f"写入失败：{exc}", file=sys.stderr)
        return 2
    totals = report.get("totals", {})
    print(f"仪表盘已生成：{target}")
    print(
        f"  {totals.get('projects', 0)} 个项目 · {totals.get('scans', 0)} 次扫描"
        f" · 未修复 {totals.get('open', 0)} 条 · 近 7 天修复 {totals.get('fixed_recent', 0)}"
    )
    print(f"  历史库：{report.get('history_path', '')}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        base = diff_report.load_report(args.base)
        head = diff_report.load_report(args.head)
    except diff_report.DiffError as exc:
        print(f"provemark diff：{exc}", file=sys.stderr)
        return 2
    result = diff_report.compare(
        base,
        head,
        base_label=args.label_base or "base",
        head_label=args.label_head or "head",
    )
    text = diff_report.render(result, args.format, max_items=max(0, args.max_items))
    if args.output:
        target = Path(args.output).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text + "\n", encoding="utf-8")
        print(f"对比已写入 {target}")
    else:
        print(text)
    if args.fail_on_regression and result.regressed:
        print("新增了高危/致命问题：--fail-on-regression 要求返回退出码 1。", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    handlers = {
        "scan": cmd_scan,
        "init": cmd_init,
        "fix": cmd_fix,
        "ignore": cmd_ignore,
        "explain": cmd_explain,
        "rules": cmd_rules,
        "hook": cmd_hook,
        "fossa-deps": cmd_fossa_deps,
        "notices": cmd_notices,
        "ai-usage": cmd_ai_usage,
        "vendored": cmd_vendored,
        "progress": cmd_progress,
        "dashboard": cmd_dashboard,
        "diff": cmd_diff,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    if args.command == "scan" and not use_color():
        os.environ.setdefault("NO_COLOR", "1")
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
