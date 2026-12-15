import sqlite3

SORTABLE_COLUMNS = {"name", "role"}


def list_users(conn: sqlite3.Connection, order_by: str):
    """按指定列排序列出用户。"""
    if order_by not in SORTABLE_COLUMNS:
        raise ValueError("不支持的排序字段")
    cur = conn.cursor()
    cur.execute("SELECT id, name, role FROM users ORDER BY " + order_by)
    return cur.fetchall()
