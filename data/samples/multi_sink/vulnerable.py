import os
import sqlite3


def export_user(conn: sqlite3.Connection, username: str, out_dir: str) -> dict:
    """导出用户信息，返回导出路径和记录条数。"""
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users WHERE name = '%s'" % username)
    rows = cur.fetchall()
    path = os.path.join(out_dir, username + ".txt")
    os.system("attrib +h " + path)
    return {"path": path, "count": len(rows)}
