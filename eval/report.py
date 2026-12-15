"""评测报告生成器：把 results/latest.json 变成一份可读的 Markdown 报告。

报告里不只有成功数字，专门留了一节"失败归因"——
修复不动的漏洞，才是下一步优化策略的依据，也是这个岗位第 5 条职责要的东西。
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import config, knowledge  # noqa: E402


def load_latest() -> dict:
    latest = config.RESULTS_DIR / "latest.json"
    if not latest.exists():
        raise FileNotFoundError("还没有评测结果，请先运行 python -m eval.runner")
    return json.loads(latest.read_text(encoding="utf-8"))


def _pct(value) -> str:
    return "—" if value is None else f"{value:.1%}"


def _category_table(summary: dict) -> str:
    rows = ["| 漏洞类别 | 样本数 | 修复成功 | 修复率 |", "| --- | ---: | ---: | ---: |"]
    for cat, data in summary.get("by_category", {}).items():
        rate = data["fixed"] / data["total"] if data["total"] else 0
        rows.append(f"| {cat} | {data['total']} | {data['fixed']} | {rate:.0%} |")
    return "\n".join(rows)


def _detail_block(result: dict) -> str:
    finding = result["finding"]
    lines = [
        f"### {result['sample_id']} — {result.get('sample_category', '')}",
        "",
        f"- 扫描规则：`{finding['rule_id']}`",
        f"- 漏洞类型：{finding['cwe']}",
        f"- 严重级别：{finding['severity']}",
        f"- 结论：**{'修复成功' if result['fixed'] else '修复失败'}**（关闭方式：{result['closed_by']}）",
        f"- 轮次：{result['rounds']}，耗时：{result['duration_s']}s",
        "",
    ]

    for attempt in result["attempts"]:
        lines.append(f"**第 {attempt['round']} 轮**")
        if attempt.get("reasoning"):
            lines.append(f"- 根因与思路：{attempt['reasoning']}")
        if attempt.get("error"):
            lines.append(f"- 失败原因：{attempt['error']}")
        else:
            lines.append("- 验证结果：复扫无告警、单元测试通过")
        if attempt.get("diff"):
            lines.append("")
            lines.append("```diff")
            lines.append(attempt["diff"].rstrip())
            lines.append("```")
        lines.append("")
    return "\n".join(lines)


def build_markdown(payload: dict) -> str:
    summary = payload["summary"]
    cov = knowledge.coverage()
    failed = [r for r in payload["results"] if not r["fixed"]]

    parts = [
        "# 漏洞修复 Agent 评测报告",
        "",
        f"- 运行时间：{payload['run_at']}",
        f"- 使用模型：{payload['model']}",
        f"- 样本总数：{summary['total']}",
        f"- 知识库覆盖：{cov['entries']} 条 / {len(cov['cwes'])} 种 CWE",
        "",
        "## 一、核心指标",
        "",
        "| 指标 | 数值 | 说明 |",
        "| --- | ---: | --- |",
        f"| 修复率 | {summary['fixed']}/{summary['total']} ({_pct(summary['fix_rate'])}) | 复扫无告警且单测未被破坏 |",
        f"| 复扫通过率 | {summary['rescan_clean']}/{summary['total']} ({_pct(summary['rescan_rate'])}) | 静态扫描器不再报同一漏洞 |",
        f"| 单测通过率 | {summary['tests_passed']}/{summary['tests_tested']} ({_pct(summary['tests_pass_rate'])}) | 修复后原有功能未被改坏 |",
        f"| 平均修复轮次 | {summary['avg_rounds']} | 越低说明提示词越稳 |",
        f"| 平均耗时 | {summary['avg_duration_s']}s | 含模型调用与验证 |",
        "",
        "## 二、分类表现",
        "",
        _category_table(summary),
        "",
        "## 三、失败归因",
        "",
    ]

    if not failed:
        parts.append("本轮全部修复成功，无失败样本。")
    else:
        parts.append("| 样本 | 漏洞类型 | 失败原因 |")
        parts.append("| --- | --- | --- |")
        for r in failed:
            errors = [a["error"] for a in r["attempts"] if a.get("error")]
            reason = errors[-1] if errors else "未知"
            parts.append(f"| {r['sample_id']} | {r['finding']['cwe']} | {reason} |")
        parts.append("")
        parts.append(
            "> 失败样本不是废数据。把失败原因按类型聚合，就能反推下一步该补知识库、"
            "该换检索策略，还是该直接判给人工。"
        )

    parts += ["", "## 四、逐样本明细", ""]
    parts.extend(_detail_block(r) for r in payload["results"])
    return "\n".join(parts)


def main() -> int:
    config.ensure_dirs()
    try:
        payload = load_latest()
    except FileNotFoundError as exc:
        print(exc)
        return 1

    markdown = build_markdown(payload)
    out_file = config.REPORTS_DIR / f"report_{payload['run_at']}.md"
    out_file.write_text(markdown, encoding="utf-8")
    logger_file = config.REPORTS_DIR / "latest.md"
    logger_file.write_text(markdown, encoding="utf-8")
    print(f"报告已生成：{out_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
