"""数据看板：把评测结果渲染成一个自包含的 HTML 文件。

不引入 streamlit / echarts 这些依赖，纯 HTML+CSS 生成，
双击就能打开，也方便直接丢进 CI 的产物里。
"""

import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402

CSS = """
* { box-sizing: border-box; }
body {
  margin: 0; background: #f6f7f9; color: #2b3138;
  font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif;
  font-size: 14px; line-height: 1.6;
}
.wrap { max-width: 1080px; margin: 0 auto; padding: 40px 24px 64px; }
h1 { font-size: 22px; font-weight: 600; margin: 0 0 6px; letter-spacing: .2px; }
.sub { color: #7a838f; font-size: 13px; margin-bottom: 28px; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 28px; }
.card {
  background: #fff; border: 1px solid #e8eaee; border-radius: 10px;
  padding: 18px 20px;
}
.card .label { color: #7a838f; font-size: 12px; margin-bottom: 8px; }
.card .value { font-size: 26px; font-weight: 600; letter-spacing: -.5px; }
.card .hint { color: #9aa2ad; font-size: 12px; margin-top: 4px; }
.good { color: #3f8a6e; }
.bad { color: #b76060; }
.neutral { color: #3b6ea5; }
section { background: #fff; border: 1px solid #e8eaee; border-radius: 10px; padding: 22px 24px; margin-bottom: 20px; }
h2 { font-size: 15px; font-weight: 600; margin: 0 0 16px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; color: #7a838f; font-weight: 500; padding: 8px 10px; border-bottom: 1px solid #eaecef; }
td { padding: 9px 10px; border-bottom: 1px solid #f1f3f5; vertical-align: top; }
tr:last-child td { border-bottom: none; }
.bar { height: 6px; background: #eef0f3; border-radius: 3px; overflow: hidden; width: 120px; }
.bar > span { display: block; height: 100%; border-radius: 3px; }
.tag { display: inline-block; padding: 1px 9px; border-radius: 20px; font-size: 12px; }
.tag.ok { background: #eaf5f0; color: #33735c; }
.tag.no { background: #f9eded; color: #a25151; }
details { margin-top: 10px; }
summary { cursor: pointer; color: #6b7480; font-size: 13px; }
pre {
  background: #f8f9fb; border: 1px solid #eceef1; border-radius: 8px;
  padding: 12px; overflow-x: auto; font-size: 12px; line-height: 1.5;
  color: #3d444d; white-space: pre-wrap; word-break: break-all;
}
.empty { color: #9aa2ad; font-size: 13px; }
"""


def _pct(value) -> str:
    return "—" if value is None else f"{value:.0%}"


def _tone(value: float) -> str:
    if value >= 0.8:
        return "good"
    if value >= 0.4:
        return "neutral"
    return "bad"


def _cards(summary: dict) -> str:
    pass_rate = summary["tests_pass_rate"]
    items = [
        ("修复率", _pct(summary["fix_rate"]), f'{summary["fixed"]} / {summary["total"]} 个样本', _tone(summary["fix_rate"])),
        ("复扫通过率", _pct(summary["rescan_rate"]), "扫描器不再报同一漏洞", _tone(summary["rescan_rate"])),
        ("单测通过率", _pct(pass_rate), f'参与测试 {summary["tests_tested"]} 个', _tone(pass_rate or 0)),
        ("平均轮次", str(summary["avg_rounds"]), f'平均耗时 {summary["avg_duration_s"]}s', "neutral"),
    ]
    blocks = []
    for label, value, hint, tone in items:
        blocks.append(
            f'<div class="card"><div class="label">{label}</div>'
            f'<div class="value {tone}">{value}</div>'
            f'<div class="hint">{html.escape(hint)}</div></div>'
        )
    return '<div class="cards">' + "".join(blocks) + "</div>"


def _category_rows(summary: dict) -> str:
    rows = []
    for cat, data in summary.get("by_category", {}).items():
        rate = data["fixed"] / data["total"] if data["total"] else 0
        color = "#3f8a6e" if rate >= 0.8 else "#3b6ea5" if rate >= 0.4 else "#b76060"
        rows.append(
            "<tr>"
            f"<td>{html.escape(cat)}</td>"
            f"<td>{data['total']}</td>"
            f"<td>{data['fixed']}</td>"
            f'<td><div class="bar"><span style="width:{rate * 100:.0f}%;background:{color}"></span></div></td>'
            f"<td>{rate:.0%}</td>"
            "</tr>"
        )
    if not rows:
        return '<tr><td colspan="5" class="empty">暂无数据</td></tr>'
    return "".join(rows)


def _sample_rows(results: list[dict]) -> str:
    rows = []
    for r in results:
        ok = r["fixed"]
        tag = '<span class="tag ok">修复成功</span>' if ok else '<span class="tag no">修复失败</span>'
        finding = r["finding"]
        detail_lines = []
        for attempt in r["attempts"]:
            head = f"第 {attempt['round']} 轮"
            if attempt.get("reasoning"):
                detail_lines.append(f"{head} · 思路：{attempt['reasoning']}")
            if attempt.get("error"):
                detail_lines.append(f"{head} · 失败：{attempt['error']}")
            if attempt.get("diff"):
                detail_lines.append(attempt["diff"].rstrip())
        detail = html.escape("\n".join(detail_lines)) or "无过程记录"

        rows.append(
            "<tr>"
            f"<td>{html.escape(r['sample_id'])}</td>"
            f"<td>{html.escape(r.get('sample_category', ''))}</td>"
            f"<td><code>{finding['rule_id']}</code><br><span class=\"empty\">{finding['cwe']}</span></td>"
            f"<td>{tag}</td>"
            f"<td>{r['rounds']}</td>"
            f"<td>{r['duration_s']}s</td>"
            f"<td><details><summary>查看过程</summary><pre>{detail}</pre></details></td>"
            "</tr>"
        )
    return "".join(rows)


def render(payload: dict) -> str:
    summary = payload["summary"]
    results = payload["results"]
    failed = [r for r in results if not r["fixed"]]

    if failed:
        fail_html = "<table><tr><th>样本</th><th>漏洞类型</th><th>最后的失败原因</th></tr>"
        for r in failed:
            errors = [a["error"] for a in r["attempts"] if a.get("error")]
            reason = html.escape(errors[-1] if errors else "未知")[:200]
            fail_html += (
                f"<tr><td>{html.escape(r['sample_id'])}</td>"
                f"<td>{r['finding']['cwe']}</td><td>{reason}</td></tr>"
            )
        fail_html += "</table>"
    else:
        fail_html = '<div class="empty">本轮没有失败样本。</div>'

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>VulnFix Agent 数据看板</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <h1>VulnFix Agent 评测看板</h1>
  <div class="sub">运行于 {html.escape(payload['run_at'])} · 模型 {html.escape(payload['model'])} · 共 {summary['total']} 个样本</div>
  {_cards(summary)}
  <section>
    <h2>分类表现</h2>
    <table>
      <tr><th>漏洞类别</th><th>样本数</th><th>修复成功</th><th>完成度</th><th>修复率</th></tr>
      {_category_rows(summary)}
    </table>
  </section>
  <section>
    <h2>逐样本明细</h2>
    <table>
      <tr><th>样本</th><th>类别</th><th>告警</th><th>结论</th><th>轮次</th><th>耗时</th><th>过程</th></tr>
      {_sample_rows(results)}
    </table>
  </section>
  <section>
    <h2>失败归因</h2>
    {fail_html}
  </section>
</div>
</body>
</html>
"""


def main() -> int:
    config.ensure_dirs()
    latest = config.RESULTS_DIR / "latest.json"
    if not latest.exists():
        print("还没有评测结果，请先运行 python -m eval.runner")
        return 1

    payload = json.loads(latest.read_text(encoding="utf-8"))
    out_file = config.REPORTS_DIR / "dashboard.html"
    out_file.write_text(render(payload), encoding="utf-8")
    print(f"看板已生成：{out_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
