"""离线自检：不调用 LLM，验证扫描、检索、解析、定位四块基础能力。

跑法： python -m unittest tests.test_offline -v
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import config, knowledge, llm, scanner  # noqa: E402
from src.agent import _clean_code_block, locate_function  # noqa: E402
from src.models import Finding  # noqa: E402


class ScannerTest(unittest.TestCase):
    def test_detects_sql_injection(self):
        target = config.SAMPLES_DIR / "sql_injection" / "vulnerable.py"
        findings = scanner.scan_file(target)
        self.assertIn("B608", {f.rule_id for f in findings})

    def test_detects_command_injection(self):
        target = config.SAMPLES_DIR / "command_injection" / "vulnerable.py"
        findings = scanner.scan_file(target)
        self.assertIn("B605", {f.rule_id for f in findings})

    def test_detects_pickle(self):
        target = config.SAMPLES_DIR / "pickle_deserialization" / "vulnerable.py"
        findings = scanner.scan_file(target)
        self.assertIn("B301", {f.rule_id for f in findings})


class KnowledgeTest(unittest.TestCase):
    def test_retrieve_hits_same_cwe(self):
        finding = Finding(rule_id="B608", cwe="CWE-89", severity="MEDIUM",
                          file="x.py", line=1, message="Possible SQL injection vector")
        entries = knowledge.retrieve(finding)
        self.assertTrue(entries, "知识库应有命中")
        self.assertEqual(entries[0]["cwe"], "CWE-89")

    def test_retrieve_no_match_returns_empty(self):
        finding = Finding(rule_id="X999", cwe="CWE-999", severity="LOW",
                          file="x.py", line=1, message="unknown issue")
        self.assertEqual(knowledge.retrieve(finding), [])

    def test_coverage_at_least_six(self):
        self.assertGreaterEqual(knowledge.coverage()["entries"], 6)


class JsonParseTest(unittest.TestCase):
    def test_plain_json(self):
        self.assertEqual(llm.extract_json('{"a": 1}'), {"a": 1})

    def test_fenced_json(self):
        text = '说明文字\n```json\n{"a": 2}\n```\n结束'
        self.assertEqual(llm.extract_json(text), {"a": 2})

    def test_messy_json_with_brace_in_string(self):
        text = 'blah {"a": {"b": "}"}} tail'
        self.assertEqual(llm.extract_json(text), {"a": {"b": "}"}})

    def test_raises_on_no_json(self):
        with self.assertRaises(llm.LLMError):
            llm.extract_json("这里完全没有 JSON")


class LocateTest(unittest.TestCase):
    def test_finds_innermost_function(self):
        source = "def foo():\n    x = 1\n    return x\n\ndef bar():\n    return 2\n"
        segment = locate_function(source, 2)
        self.assertIn("def foo", segment)
        self.assertNotIn("def bar", segment)

    def test_returns_empty_on_syntax_error(self):
        self.assertEqual(locate_function("def broken(:", 1), "")


class CleanCodeTest(unittest.TestCase):
    def test_strips_python_fence(self):
        self.assertEqual(_clean_code_block("```python\nx = 1\n```"), "x = 1")

    def test_keeps_plain_code(self):
        self.assertEqual(_clean_code_block("x = 1"), "x = 1")


class SampleSelfTest(unittest.TestCase):
    """样本自检必须真的能抓到漏洞，否则整个验证环节就是摆设。"""

    def test_original_sample_fails_security_test(self):
        sample_dir = config.SAMPLES_DIR / "sql_injection"
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "test_fix"],
            cwd=str(sample_dir), capture_output=True, text=True,
            encoding="utf-8", errors="replace",
        )
        self.assertNotEqual(proc.returncode, 0, "原始样本竟然通过了安全测试，测试无效")
        self.assertIn("test_injection_is_blocked", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
