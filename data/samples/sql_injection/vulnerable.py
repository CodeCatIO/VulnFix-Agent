import sqlite3


def find_user(conn: sqlite3.Connection, username: str):
    """按用户名查询用户记录。"""
    cur = conn.cursor()
    cur.execute("SELECT id, name, role FROM users WHERE name = '%s'" % username)
    return cur.fetchall()
