DB_PASSWORD = "P@ssw0rd2024"


def auth_header() -> dict:
    """构造调用内部服务时使用的鉴权头。"""
    return {"Authorization": f"Bearer {DB_PASSWORD}"}
