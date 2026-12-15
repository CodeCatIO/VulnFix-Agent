"""评测驱动：批量跑样本，采集"修复率、复扫通过率、单测通过率"等指标。

用法：
    python -m eval.runner                 # 跑全部样本
    python -m eval.runner --sample sql_injection
    python -m eval.runner --limit 1 --keep-fix
"""

import argparse
import json
import sys
import time
from pathlib import Path

import yaml
from rich.console import Console
from rich.table import Table

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import agent, config, scanner  # noqa: E402
from src.models import RepairResult  # noqa: E402

console = Console()


def load_meta(sample_dir: Path) -> dict:
    meta_file = sample_dir / "meta.yaml"
    if not meta_file.exists():
        return {}
    try:
        with open(meta_file, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except yaml.YAMLError:
        return {}


def pick_finding(findings, expected_rule: str):
    """从多条告警里挑本次要修的那条：优先匹配样本声明的规则号。"""
    if not findings:
        return None
    for f in findings:
        if f.rule_id == expected_rule:
            return f
    return findings[0]


def run_one(sample_dir: Path, keep_fix: bool, max_rounds: int | None) -> RepairResult | None:
    """跑单个样本，返回结果；扫描不出漏洞时返回 None。"""
    meta = load_meta(sample_dir)
    target = sample_dir / "vulnerable.py"
    if not target.exists():
        console.print(f"[yellow]跳过 {sample_dir.name}：缺少 vulnerable.py[/yellow]")
        return None

    try:
        # 用 LOW 阈值扫描，否则 B105/B311 这类低危漏洞会被直接过滤掉，
        # 样本看起来"扫不出漏洞"其实是被阈值挡了
        findings = scanner.scan_file(target, min_severity="LOW")
    except scanner.ScannerError as exc:
        console.print(f"[red]跳过 {sample_dir.name}：扫描失败 {exc}[/red]")
        return None

    finding = pick_finding(findings, meta.get("expected_rule", ""))
    if finding is None:
        console.print(f"[yellow]跳过 {sample_dir.name}：扫描器未报出漏洞[/yellow]")
        return None

    console.print(
        f"\n[bold cyan]▶ {sample_dir.name}[/bold cyan] "
        f"{finding.rule_id} / {finding.cwe} 第 {finding.line} 行"
    )

    result = agent.repair(sample_dir, finding, max_rounds=max_rounds, keep_fix=keep_fix)
    result.sample_category = meta.get("category", sample_dir.name)

    mark = "[green]修复成功[/green]" if result.fixed else "[red]修复失败[/red]"
    console.print(
        f"  {mark} | 轮次 {result.rounds} | 耗时 {result.duration_s:.1f}s "
        f"| 关闭方式 {result.closed_by}"
    )
    for attempt in result.attempts:
        detail = attempt.error or "通过"
        console.print(f"    第{attempt.round}轮: {detail[:120]}")
    return result


def summarize(results: list[RepairResult]) -> dict:
    """把结果列表压成一组指标，报告和看板都读这一份。"""
    total = len(results)
    fixed = sum(1 for r in results if r.fixed)
    rescan_clean = sum(1 for r in results if r.rescan_clean)

    tested = [r for r in results if r.tests_passed is not None]
    tests_passed = sum(1 for r in tested if r.tests_passed)

    rounds = [r.rounds for r in results]
    durations = [r.duration_s for r in results]

    by_category: dict[str, dict] = {}
    for r in results:
        cat = r.sample_category or r.sample_id
        bucket = by_category.setdefault(cat, {"total": 0, "fixed": 0})
        bucket["total"] += 1
        bucket["fixed"] += int(r.fixed)

    return {
        "total": total,
        "fixed": fixed,
        "fix_rate": round(fixed / total, 4) if total else 0.0,
        "rescan_clean": rescan_clean,
        "rescan_rate": round(rescan_clean / total, 4) if total else 0.0,
        "tests_tested": len(tested),
        "tests_passed": tests_passed,
        "tests_pass_rate": round(tests_passed / len(tested), 4) if tested else None,
        "avg_rounds": round(sum(rounds) / len(rounds), 2) if rounds else 0.0,
        "avg_duration_s": round(sum(durations) / len(durations), 2) if durations else 0.0,
        "by_category": by_category,
    }


def print_summary(summary: dict) -> None:
    table = Table(title="评测汇总")
    table.add_column("指标")
    table.add_column("数值", justify="right")
    table.add_row("样本总数", str(summary["total"]))
    table.add_row("修复成功", f'{summary["fixed"]} ({summary["fix_rate"]:.1%})')
    table.add_row("复扫通过", f'{summary["rescan_clean"]} ({summary["rescan_rate"]:.1%})')
    pass_rate = summary["tests_pass_rate"]
    table.add_row(
        "单测通过",
        f'{summary["tests_passed"]}/{summary["tests_tested"]}'
        + (f' ({pass_rate:.1%})' if pass_rate is not None else " (无测试样本)"),
    )
    table.add_row("平均轮次", str(summary["avg_rounds"]))
    table.add_row("平均耗时", f'{summary["avg_duration_s"]}s')
    console.print(table)


def main() -> int:
    parser = argparse.ArgumentParser(description="VulnFix Agent 批量评测")
    parser.add_argument("--sample", help="只跑指定样本目录名")
    parser.add_argument("--limit", type=int, help="最多跑几个样本")
    parser.add_argument("--rounds", type=int, default=None, help="单样本最大修复轮次")
    parser.add_argument("--keep-fix", action="store_true", help="保留修复后的文件（默认还原）")
    args = parser.parse_args()

    config.ensure_dirs()

    sample_dirs = sorted(
        p for p in config.SAMPLES_DIR.iterdir() if p.is_dir()
    ) if config.SAMPLES_DIR.exists() else []
    if args.sample:
        sample_dirs = [p for p in sample_dirs if p.name == args.sample]
    if args.limit:
        sample_dirs = sample_dirs[: args.limit]

    if not sample_dirs:
        console.print("[red]没有找到任何样本，请检查 data/samples 目录[/red]")
        return 1

    console.print(f"[bold]共 {len(sample_dirs)} 个样本，模型 {config.DEEPSEEK_MODEL}[/bold]")

    started = time.time()
    results: list[RepairResult] = []
    for sample_dir in sample_dirs:
        result = run_one(sample_dir, args.keep_fix, args.rounds)
        if result:
            results.append(result)

    summary = summarize(results)
    print_summary(summary)

    run_at = time.strftime("%Y%m%d_%H%M%S")
    payload = {
        "run_at": run_at,
        "model": config.DEEPSEEK_MODEL,
        "duration_s": round(time.time() - started, 2),
        "summary": summary,
        "results": [r.to_dict() for r in results],
    }
    out_file = config.RESULTS_DIR / f"run_{run_at}.json"
    out_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    latest = config.RESULTS_DIR / "latest.json"
    latest.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    console.print(f"\n[green]结果已保存：{out_file}[/green]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
