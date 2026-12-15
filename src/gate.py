"""CI 守门：按风险分级模板扫描代码目录，决定这次构建放不放行。

用法：
    python -m src.gate --path data/samples
    python -m src.gate --path . --json      # 输出机器可读结果，供 CI 评论使用

退出码：0 放行，1 存在阻断级漏洞。
"""

import argparse
import json
import sys
from pathlib import Path

import yaml

from . import config, scanner
from .models import Finding

SKIP_DIRS = {".venv", "__pycache__", ".git", "node_modules", "_scratch"}


def load_policy() -> dict:
    policy_file = config.DATA_DIR / "policy.yaml"
    if not policy_file.exists():
        return {"default_action": "report", "levels": {}, "overrides": {}}
    with open(policy_file, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def decide(finding: Finding, policy: dict) -> tuple[str, str]:
    """返回该告警应该执行的动作和原因说明。"""
    overrides = policy.get("overrides") or {}
    if finding.rule_id in overrides:
        item = overrides[finding.rule_id]
        return item.get("action", "report"), item.get("description", "")

    levels = policy.get("levels") or {}
    if finding.severity in levels:
        item = levels[finding.severity]
        return item.get("action", "report"), item.get("description", "")

    return policy.get("default_action", "report"), ""


def iter_python_files(root: Path):
    for path in root.rglob("*.py"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def scan_dir(root: Path, min_severity: str = "LOW") -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_python_files(root):
        try:
            findings.extend(scanner.scan_file(path, min_severity=min_severity))
        except scanner.ScannerError:
            continue
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="按分级模板扫描并决定是否阻断")
    parser.add_argument("--path", default=".", help="要扫描的目录")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"路径不存在: {root}", file=sys.stderr)
        return 2

    policy = load_policy()
    findings = scan_dir(root)

    records = []
    blocked = []
    for f in findings:
        action, reason = decide(f, policy)
        records.append({
            "rule_id": f.rule_id,
            "cwe": f.cwe,
            "severity": f.severity,
            "file": f.file,
            "line": f.line,
            "message": f.message,
            "action": action,
            "reason": reason,
        })
        if action == "block":
            blocked.append(f)

    if args.json:
        print(json.dumps({
            "path": str(root),
            "total": len(records),
            "blocked": len(blocked),
            "findings": records,
        }, ensure_ascii=False, indent=2))
    else:
        counts = {}
        for r in records:
            counts[r["action"]] = counts.get(r["action"], 0) + 1
        print(f"扫描目录: {root}")
        print(f"告警总数: {len(records)}  分级: {counts}")
        for r in records:
            if r["action"] == "ignore":
                continue
            flag = "阻断" if r["action"] == "block" else "报告"
            print(f"  [{flag}] {r['file']}:{r['line']} {r['rule_id']} {r['cwe']} {r['message'][:60]}")
        if blocked:
            print(f"\n存在 {len(blocked)} 个阻断级漏洞，构建失败。")
            return 1
        print("\n没有阻断级漏洞，构建放行。")
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
