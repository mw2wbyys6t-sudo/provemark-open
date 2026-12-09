from __future__ import annotations

import html
import re

from ..models import CATEGORIES, SEVERITIES, SEVERITY_LABEL, ScanResult


def cell(text: object) -> str:
    normalized = " ".join(str(text).split())
    escaped = html.escape(normalized, quote=False)
    return re.sub(r"([\\`*_\[\]()#!|>~])", r"\\\1", escaped)


def code(text: object) -> str:
    normalized = " ".join(str(text).split()).replace("`", "'")
    return "`" + normalized + "`"


def render(result: ScanResult) -> str:
    lines: list[str] = []
    score = result.score
    lines.append("# Provemark 扫描报告：`.`")
    lines.append("")
    if result.scanner_failures:
        failed = "、".join(
            f"`{item.get('scanner', '?')}`（{item.get('error_type', 'Error')}）"
            for item in result.scanner_failures
        )
        lines.append("> **完整性警告：以下扫描器未完成：** " + failed)
        lines.append(">")
        lines.append("> 默认门禁按失败处理；只有显式 `--allow-partial` 才按已检出问题继续判定。")
        lines.append("")
    lines.append(f"- 扫描时间：{result.scanned_at}")
    lines.append(f"- 工具版本：v{result.tool_version}")
    if score:
        reliability = "" if score.reliable else "（数据不完整，仅供参考）"
        lines.append(f"- 总分：**{score.total} / 100**（等级 {score.grade}）{reliability}")
    lines.append(
        f"- 规模：{result.stats.files_scanned} 个文件 · {result.stats.packages_total} 个依赖"
        f" · 耗时 {result.stats.duration_s:.1f}s"
    )
    lines.append("")

    counts = result.counts_by_severity()
    lines.append("| 致命 | 高危 | 中危 | 低危 | 提示 |")
    lines.append("| --- | --- | --- | --- | --- |")
    lines.append(
        "| "
        + " | ".join(str(counts.get(severity, 0)) for severity in SEVERITIES)
        + " |"
    )
    lines.append("")

    lines.append("## 维度分布")
    lines.append("")
    lines.append("| 维度 | 问题数 | 得分 |")
    lines.append("| --- | --- | --- |")
    for category, label in CATEGORIES.items():
        count = sum(1 for finding in result.findings if finding.category == category)
        if not count:
            continue
        value = score.by_category.get(category, 100.0) if score else 100.0
        lines.append(f"| {label} | {count} | {value:.0f} |")
    lines.append("")

    lines.append("## 问题清单")
    lines.append("")
    ordered = result.sorted_findings()
    if not ordered:
        lines.append("没有发现问题。")
        lines.append("")
    for severity in SEVERITIES:
        group = [finding for finding in ordered if finding.severity == severity]
        if not group:
            continue
        lines.append(f"### {SEVERITY_LABEL[severity]}（{len(group)}）")
        lines.append("")
        for finding in group:
            location = finding.path + (f":{finding.line}" if finding.line else "")
            lines.append(f"#### {code(finding.rule_id)} {cell(finding.title)}")
            lines.append("")
            if location:
                lines.append(f"- 位置：{code(location)}")
            lines.append(f"- 说明：{cell(finding.message)}")
            if finding.evidence:
                lines.append(f"- 证据：{code(finding.evidence)}")
            if finding.remediation:
                lines.append(f"- 修法：{cell(finding.remediation)}")
            if finding.reference:
                lines.append(f"- 参考：{cell(finding.reference)}")
            lines.append(f"- 指纹：{code(finding.fingerprint)}")
            lines.append("")

    if result.suppressed:
        lines.append(f"## 已豁免（{len(result.suppressed)}）")
        lines.append("")
        for finding in result.suppressed:
            lines.append(f"- {code(finding.rule_id)} {cell(finding.title)} — {code(finding.path)}")
        lines.append("")

    notes = result.stats.notes
    if notes:
        lines.append("## 数据说明")
        lines.append("")
        for note in notes:
            lines.append(f"- {cell(note)}")
        lines.append("")

    lines.append("## 复现")
    lines.append("")
    lines.append("```bash")
    lines.append("provemark scan . --format markdown -o report.md")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)
