import random


def generate_token(length: int = 32) -> str:
    """生成会话令牌。"""
    return "".join(random.choice("0123456789abcdef") for _ in range(length))
