"""DeepSeek 调用层。

只做三件事：发请求、重试、把模型输出里的 JSON 抠出来。
不引入 openai SDK，减少依赖，也方便看清协议细节。
"""

import json
import re
import time

import requests

from . import config


class LLMError(RuntimeError):
    """LLM 调用失败（网络、鉴权、超时、返回为空）。"""


def chat(messages: list[dict], temperature: float = 0.2, max_tokens: int = 4096,
         retries: int = 3) -> str:
    """调用 chat/completions 接口，返回纯文本内容。"""
    if not config.DEEPSEEK_API_KEY:
        raise LLMError("缺少 DEEPSEEK_API_KEY，请复制 .env.example 为 .env 并填入密钥")

    url = f"{config.DEEPSEEK_BASE_URL}/chat/completions"
    payload = {
        "model": config.DEEPSEEK_MODEL,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": False,
    }
    headers = {
        "Authorization": f"Bearer {config.DEEPSEEK_API_KEY}",
        "Content-Type": "application/json",
    }

    last_err = ""
    for attempt in range(1, retries + 1):
        try:
            resp = requests.post(url, json=payload, headers=headers,
                                 timeout=config.LLM_TIMEOUT)
            if resp.status_code == 200:
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                if content and content.strip():
                    return content
                last_err = "模型返回空内容"
            elif resp.status_code in (401, 403):
                # 鉴权错误重试没有意义，直接抛出
                raise LLMError(f"鉴权失败({resp.status_code})：请检查 API Key 是否有效")
            elif resp.status_code == 429:
                last_err = "触发限流(429)"
            else:
                last_err = f"HTTP {resp.status_code}: {resp.text[:300]}"
        except requests.RequestException as exc:
            last_err = f"网络异常: {exc}"

        if attempt < retries:
            # 指数退避，避免把限流打成雪崩
            time.sleep(2 ** attempt)

    raise LLMError(f"调用 LLM 失败，已重试 {retries} 次：{last_err}")


def extract_json(text: str) -> dict:
    """从模型输出里提取第一个合法 JSON 对象。

    模型常把 JSON 包在 ```json 代码块里，或前后加解释文字，
    所以先试整体解析，再退化为按大括号扫描。
    """
    text = text.strip()

    # 1. 直接解析
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    # 2. 抠出 ```json ``` 代码块
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fenced:
        try:
            obj = json.loads(fenced.group(1).strip())
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    # 3. 从左到右找配对的大括号（考虑字符串里的括号）
    starts = [m.start() for m in re.finditer(r"\{", text)]
    for start in starts:
        depth = 0
        in_str = False
        escaped = False
        for idx in range(start, len(text)):
            ch = text[idx]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[start:idx + 1]
                    try:
                        obj = json.loads(candidate)
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break

    raise LLMError("模型输出中未找到合法 JSON")
