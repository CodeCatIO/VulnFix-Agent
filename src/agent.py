"""五步修复 Agent：解析 → 定位 → 检索 → 修复 → 验证。

这是整个项目的核心。设计上有三个刻意的取舍：

1. 让模型输出完整文件而不是 diff。diff 格式极易出错，解析失败一次就浪费一轮，
   完整文件换来的是稳定性，diff 由程序自己算出来存档。
2. 验证不通过就把失败原因回灌给模型重试，最多 N 轮。
3. 无论成功失败，样本文件最后都恢复原样，保证评测可重复。
"""

import ast
import difflib
import py_compile
import re
import subprocess
import sys
import time
from pathlib import Path

from . import config, knowledge, llm, scanner
from .models import Finding, RepairAttempt, RepairResult

SYSTEM_PROMPT = """你是一名资深 Python 安全工程师，负责自动修复静态扫描器发现的漏洞。

必须遵守：
1. 只修复目标漏洞，不重构、不格式化、不修改无关代码。
2. 保持函数名、参数、返回值类型、异常行为完全不变。
3. 禁止删除或注释掉任何功能代码，禁止用 try/except 把问题藏起来。
4. 修复方式要能通过静态扫描器的复扫，同时不破坏原有功能。
5. 如果风险已经被白名单校验、类型检查等方式消除，只是扫描器识别不出，
   可以在对应行末尾加 `# nosec 规则号` 并说明理由；
   但严禁为了消除告警去改写本来安全的逻辑。
6. 只输出一个 JSON 对象，不要输出任何额外说明。"""


def locate_function(source: str, line: int) -> str:
    """定位漏洞所在的函数源码。

    这是"定位"这一步的实际动作：解析 AST，找出包含目标行的最小函数体。
    找不到就返回空串，模型会基于整个文件判断。
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return ""

    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            if start <= line <= end:
                # 取范围最小的那个，避免嵌套时选到外层大函数
                if best is None or (end - start) < (best.end_lineno - best.lineno):
                    best = node

    if best is None:
        return ""
    try:
        return ast.get_source_segment(source, best) or ""
    except Exception:
        return ""


def _clean_code_block(text: str) -> str:
    """去掉模型可能加的 ```python 包裹。"""
    text = text.strip()
    match = re.match(r"^```[a-zA-Z0-9_+\-]*\s*\n(.*?)\n```$", text, re.S)
    if match:
        return match.group(1)
    # 兜底：把落单的围栏符号删掉
    return re.sub(r"^```[a-zA-Z0-9_+\-]*\s*$", "", text, flags=re.M).strip()


def _make_diff(old: str, new: str, name: str) -> str:
    diff = difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile=f"a/{name}",
        tofile=f"b/{name}",
    )
    return "".join(diff)


def _check_syntax(path: Path) -> tuple[bool, str]:
    """语法检查，语法都过不了后面全是白费。"""
    try:
        py_compile.compile(str(path), doraise=True)
        return True, ""
    except py_compile.PyCompileError as exc:
        return False, str(exc)[:800]


def _run_tests(sample_dir: Path | None, timeout: int) -> tuple[bool | None, str]:
    """跑样本自带的单元测试。没有测试就返回 None（跳过，不算失败）。"""
    if not sample_dir:
        return None, ""
    sample_dir = Path(sample_dir)
    test_files = sorted(sample_dir.glob("test_*.py"))
    if not test_files:
        return None, ""

    cmd = [sys.executable, "-m", "unittest", *[t.stem for t in test_files], "-v"]
    try:
        proc = subprocess.run(
            cmd, cwd=str(sample_dir), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "单元测试执行超时"

    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode == 0, output[-2000:]


def _build_messages(finding: Finding, source: str, func_src: str,
                    kb_text: str, feedback: str) -> list[dict]:
    """组装提示词。顺序是：漏洞信息 → 知识库 → 目标函数 → 完整文件 → 历史反馈。"""
    user_parts = [
        "## 漏洞信息",
        f"- 扫描规则：{finding.rule_id}",
        f"- 漏洞类型：{finding.cwe}",
        f"- 严重级别：{finding.severity}",
        f"- 位置：第 {finding.line} 行",
        f"- 扫描器描述：{finding.message}",
        f"- 命中代码片段：\n```python\n{finding.snippet}\n```",
        "",
        "## 知识库参考（正确修法与错误修法）",
        kb_text,
    ]

    if func_src:
        user_parts += ["", "## 漏洞所在函数", "```python", func_src, "```"]

    user_parts += [
        "",
        "## 完整文件内容",
        "```python",
        source,
        "```",
    ]

    if feedback:
        user_parts += ["", "## 上一轮修复失败的原因", feedback,
                       "请针对上述失败原因重新修复，不要重复同样的错误。"]

    user_parts += [
        "",
        "## 输出格式",
        "只输出一个 JSON 对象，字段如下：",
        '{',
        '  "root_cause": "一句话说明根因",',
        '  "fix_plan": "一两句话说明修复思路",',
        '  "fixed_content": "修复后的完整文件内容，注意 JSON 字符串里的换行要写成 \\n"',
        '}',
    ]

    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "\n".join(user_parts)},
    ]


def repair(sample_dir: Path | None, finding: Finding,
           max_rounds: int | None = None, keep_fix: bool = False) -> RepairResult:
    """对一个漏洞执行完整五步流程，返回结果对象。"""
    max_rounds = max_rounds or config.MAX_REPAIR_ROUNDS
    target = Path(finding.file)
    original = target.read_text(encoding="utf-8")

    result = RepairResult(
        sample_id=Path(sample_dir).name if sample_dir else target.stem,
        finding=finding,
    )
    started = time.time()
    feedback = ""
    current = original

    try:
        for rnd in range(1, max_rounds + 1):
            round_started = time.time()
            attempt = RepairAttempt(round=rnd)

            # ---- 步骤 2：定位 ----
            func_src = locate_function(current, finding.line)

            # ---- 步骤 3：检索 ----
            entries = knowledge.retrieve(finding)
            kb_text = knowledge.format_for_prompt(entries)

            # ---- 步骤 4：修复 ----
            try:
                raw = llm.chat(
                    _build_messages(finding, current, func_src, kb_text, feedback),
                    max_tokens=8192,
                )
                data = llm.extract_json(raw)
            except llm.LLMError as exc:
                attempt.error = f"模型调用失败：{exc}"
                attempt.duration_s = time.time() - round_started
                result.attempts.append(attempt)
                break

            attempt.reasoning = " | ".join(
                str(data.get(k, "")).strip() for k in ("root_cause", "fix_plan")
                if data.get(k)
            )
            new_code = _clean_code_block(str(data.get("fixed_content", "")))

            if not new_code.strip():
                attempt.error = "模型未返回可用的 fixed_content"
                attempt.duration_s = time.time() - round_started
                result.attempts.append(attempt)
                feedback = "你上一轮没有返回 fixed_content 字段，请严格按 JSON 格式输出完整文件。"
                continue

            attempt.diff = _make_diff(original, new_code, target.name)
            target.write_text(new_code, encoding="utf-8")
            attempt.applied = True

            # ---- 步骤 5：验证 ----
            syntax_ok, syntax_err = _check_syntax(target)
            attempt.syntax_ok = syntax_ok

            if not syntax_ok:
                attempt.error = f"语法检查未通过：{syntax_err}"
                feedback = (
                    f"你的修复版本存在语法错误，无法编译：\n{syntax_err}\n"
                    "请重新输出正确的完整文件。"
                )
                attempt.duration_s = time.time() - round_started
                result.attempts.append(attempt)
                current = new_code
                continue

            clean = scanner.is_clean_after_fix(
                target, finding.cwe, finding.rule_id, finding.severity
            )
            attempt.rescan_clean = clean

            tests_passed, test_out = _run_tests(sample_dir, config.VERIFY_TIMEOUT)
            attempt.tests_passed = tests_passed

            if clean and tests_passed is not False:
                attempt.model_self_check = True
                result.fixed = True
                result.closed_by = "复扫+单测" if tests_passed else "复扫"
                attempt.duration_s = time.time() - round_started
                result.attempts.append(attempt)
                break

            problems = []
            if not clean:
                problems.append(f"复扫仍然报告 {finding.cwe}（{finding.rule_id}），说明漏洞没修掉。")
            if tests_passed is False:
                problems.append(f"单元测试未通过，可能是修复破坏了原有功能：\n{test_out}")
            attempt.error = "；".join(p.split("\n")[0] for p in problems)
            feedback = "\n".join(problems)

            attempt.duration_s = time.time() - round_started
            result.attempts.append(attempt)
            current = new_code
    finally:
        # 无论成败都还原样本，保证下次评测面对的是同样的初始代码
        if not keep_fix:
            target.write_text(original, encoding="utf-8")

    result.duration_s = time.time() - started
    return result
