"""数据结构：把扫描告警、修复尝试、评测结论都固化成对象。

统一数据结构的好处是——评测、报告、看板三个模块读的是同一份结果，
不会出现"报告里的数字和看板里的数字对不上"这种低级问题。
"""

from dataclasses import asdict, dataclass, field
from typing import Optional


@dataclass
class Finding:
    """一条扫描告警，是整条流水线的起点。"""

    rule_id: str          # 扫描器规则号，如 B608
    cwe: str              # 漏洞类型，如 CWE-89
    severity: str         # HIGH / MEDIUM / LOW
    file: str             # 相对路径
    line: int             # 行号
    message: str          # 扫描器原始描述
    snippet: str = ""     # 命中的代码片段

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RepairAttempt:
    """一轮修复尝试的全过程记录，失败原因也要留下来。"""

    round: int
    reasoning: str = ""          # 模型给出的根因分析和修复思路
    diff: str = ""               # 相对原始代码的 unified diff
    applied: bool = False        # 是否成功写回文件
    syntax_ok: bool = False      # 语法检查是否通过
    rescan_clean: bool = False   # 复扫是否不再报这条漏洞
    tests_passed: Optional[bool] = None  # 单测结果，None 表示该样本没有测试
    model_self_check: bool = False       # 模型自评是否修好
    error: str = ""              # 失败原因
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RepairResult:
    """单个样本的最终结果，评测指标全部由它汇总得出。"""

    sample_id: str
    finding: Finding
    attempts: list[RepairAttempt] = field(default_factory=list)
    fixed: bool = False
    closed_by: str = "none"     # rescan / tests / none
    duration_s: float = 0.0
    sample_category: str = ""   # 漏洞类别（SQL注入 / 命令注入 ...）

    @property
    def rounds(self) -> int:
        return len(self.attempts)

    @property
    def rescan_clean(self) -> bool:
        return any(a.rescan_clean for a in self.attempts)

    @property
    def tests_passed(self) -> Optional[bool]:
        # 只要有一轮跑过测试，就取那一轮的结果
        for a in reversed(self.attempts):
            if a.tests_passed is not None:
                return a.tests_passed
        return None

    def to_dict(self) -> dict:
        return {
            "sample_id": self.sample_id,
            "sample_category": self.sample_category,
            "finding": self.finding.to_dict(),
            "fixed": self.fixed,
            "closed_by": self.closed_by,
            "rounds": self.rounds,
            "rescan_clean": self.rescan_clean,
            "tests_passed": self.tests_passed,
            "duration_s": round(self.duration_s, 2),
            "attempts": [a.to_dict() for a in self.attempts],
        }
