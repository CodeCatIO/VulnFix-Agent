import os


def ping_host(host: str) -> int:
    """ping 一下目标主机，返回进程退出码。"""
    return os.system("ping -n 1 " + host)
