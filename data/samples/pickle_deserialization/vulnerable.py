import pickle


def load_session(raw: bytes) -> dict:
    """从原始字节里恢复会话数据。"""
    return pickle.loads(raw)
