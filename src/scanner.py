"""扫描器接入层：调用 bandit 扫描 Python 代码，把结果统一成 Finding。

只做一件事——把扫描器的原始输出翻译成项目内部的数据结构。
以后要换成 semgrep 或公司自研扫描器，只需要在 scan_file 里替换实现。
"""

import json
import subprocess
import sys
from pathlib import Path

from .models import Finding

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


class ScannerError(RuntimeError):
    """扫描器执行失败。"""


def _clean_snippet(code: str) -> str:
    """bandit 返回的 code 自带 "12 " 这样的行号前缀，这里洗掉。"""
    lines = []
    for line in code.splitlines():
        head, sep, rest = line.partition(" ")
        if sep and head.isdigit():
            lines.append(rest)
        else:
            lines.append(line)
    return "\n".join(lines)


def scan_file(file_path: Path, min_severity: str = "MEDIUM") -> list[Finding]:
    """扫描单个文件，返回严重级别不低于 min_severity 的告警。

    bandit 的退出码：0 表示没发现问题，1 表示发现问题，2 及以上才是真出错。
    所以这里不能简单用 returncode != 0 判断失败。
    """
    file_path = Path(file_path)
    if not file_path.exists():
        raise ScannerError(f"待扫描文件不存在: {file_path}")

    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(file_path)]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(f"扫描超时: {file_path}") from exc

    if proc.returncode not in (0, 1):
        raise ScannerError(f"bandit 执行失败({proc.returncode}): {proc.stderr[:500]}")

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"bandit 输出不是合法 JSON: {proc.stdout[:300]}") from exc

    findings: list[Finding] = []
    for item in payload.get("results", []):
        severity = item.get("issue_severity", "LOW").upper()
        if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER.get(min_severity, 0):
            continue
        cwe_id = (item.get("issue_cwe") or {}).get("id")
        findings.append(
            Finding(
                rule_id=item.get("test_id", "UNKNOWN"),
                cwe=f"CWE-{cwe_id}" if cwe_id else "CWE-UNKNOWN",
                severity=severity,
                file=str(file_path),
                line=int(item.get("line_number", 0)),
                message=item.get("issue_text", ""),
                snippet=_clean_snippet(item.get("code", "")),
            )
        )
    return findings


def is_clean_after_fix(file_path: Path, target_cwe: str, target_rule: str,
                       original_severity: str = "MEDIUM") -> bool:
    """复扫判定：目标漏洞是否消失。

    判定为"没修掉"需要满足其一：
    1. 原始规则号还在报——同一个检查项根本没解决；
    2. 出现同 CWE 且严重级别不低于原始的告警——换了种写法，风险依旧。

    注意不能只看 CWE：把 os.system 改成 subprocess 列表调用是正确修复，
    但 B603/B607 这些低危提示同属 CWE-78，只看 CWE 会把正确修复误判成失败。
    """
    findings = scan_file(Path(file_path), min_severity="LOW")
    floor = SEVERITY_ORDER.get(original_severity, 2)
    for f in findings:
        if f.rule_id == target_rule:
            return False
        if f.cwe == target_cwe and SEVERITY_ORDER.get(f.severity, 0) >= floor:
            return False
    return True
