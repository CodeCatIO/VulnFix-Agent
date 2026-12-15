"""全局配置：统一从环境变量 / .env 文件读取，避免密钥写死在代码里。"""

import os
from pathlib import Path

from dotenv import load_dotenv

# 项目根目录（src 的上一级）
ROOT = Path(__file__).resolve().parent.parent

# 加载 .env，不存在也不报错，方便在 CI 里直接用环境变量
load_dotenv(ROOT / ".env")

# ---- LLM 配置 ----
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "")
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")

# ---- 目录配置 ----
DATA_DIR = ROOT / "data"
SAMPLES_DIR = DATA_DIR / "samples"
KNOWLEDGE_DIR = DATA_DIR / "knowledge"
REPORTS_DIR = ROOT / "reports"
RESULTS_DIR = ROOT / "results"

# ---- Agent 行为配置 ----
# 单次修复最多尝试几轮（失败会把报错回灌给模型重试）
MAX_REPAIR_ROUNDS = int(os.getenv("MAX_REPAIR_ROUNDS", "3"))
# 单次 LLM 调用超时（秒）
LLM_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "180"))
# 单条样本验证阶段的总超时（秒）
VERIFY_TIMEOUT = int(os.getenv("VERIFY_TIMEOUT", "60"))


def ensure_dirs() -> None:
    """确保运行期需要的目录存在。"""
    for d in (SAMPLES_DIR, KNOWLEDGE_DIR, REPORTS_DIR, RESULTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
