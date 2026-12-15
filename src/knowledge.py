"""漏洞修复知识库：加载本地 YAML 条目，按 CWE / 规则号 / 关键词检索。

知识库是整个 Agent 的"外挂大脑"。模型自己知道大部分漏洞怎么修，
但把正确修法和错误修法一起塞进上下文，能显著降低它"改崩功能"的概率。
"""

from pathlib import Path

import yaml

from . import config
from .models import Finding


def load_entries() -> list[dict]:
    """从 data/knowledge 下加载全部条目，一个 CWE 一个文件。"""
    entries: list[dict] = []
    for path in sorted(config.KNOWLEDGE_DIR.glob("*.y*ml")):
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and data.get("cwe"):
                data["_source"] = path.name
                entries.append(data)
        except (yaml.YAMLError, OSError):
            # 单条知识损坏不应该让整个流程崩掉
            continue
    return entries


def _score(entry: dict, finding: Finding) -> int:
    """给条目和告警的相关性打分，越像分越高。"""
    score = 0
    if entry.get("cwe") == finding.cwe:
        score += 100
    if finding.rule_id in (entry.get("related_rules") or []):
        score += 50

    # 关键词兜底：漏洞名或规则名出现在描述里
    text = f"{finding.message} {finding.rule_id}".lower()
    for kw in entry.get("keywords") or []:
        if str(kw).lower() in text:
            score += 10
    return score


def retrieve(finding: Finding, top_k: int = 2) -> list[dict]:
    """检索与当前告警最相关的知识条目。

    精确命中 CWE 的排最前；没有精确命中时，退化为关键词匹配。
    """
    entries = load_entries()
    scored = [(e, _score(e, finding)) for e in entries]
    scored = [(e, s) for e, s in scored if s > 0]
    scored.sort(key=lambda pair: pair[1], reverse=True)

    if not scored:
        return []
    return [e for e, _ in scored[:top_k]]


def format_for_prompt(entries: list[dict]) -> str:
    """把知识条目拼成给模型看的文本块。"""
    if not entries:
        return "（知识库中没有匹配条目，请依据通用安全编码规范处理）"

    blocks = []
    for e in entries:
        lines = [
            f"### {e.get('cwe')} {e.get('name', '')}",
            f"成因：{e.get('root_cause', '').strip()}",
        ]
        points = e.get("fix_points") or []
        if points:
            lines.append("修复要点：")
            lines.extend(f"- {p}" for p in points)
        if e.get("bad_example"):
            lines.append("错误写法：\n```python\n" + str(e["bad_example"]).strip() + "\n```")
        if e.get("good_example"):
            lines.append("正确写法：\n```python\n" + str(e["good_example"]).strip() + "\n```")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def coverage() -> dict:
    """统计知识库覆盖了多少种 CWE，用于报告里的"知识库覆盖度"。"""
    entries = load_entries()
    return {
        "entries": len(entries),
        "cwes": sorted({e["cwe"] for e in entries}),
    }
