import sqlite3


def _build_condition(field: str, value: str) -> str:
    """根据字段名和值拼出一个查询条件。"""
    return f"{field} = '{value}'"


def search_orders(conn: sqlite3.Connection, customer: str):
    """按客户名查询订单。"""
    condition = _build_condition("customer", customer)
    cur = conn.cursor()
    cur.execute("SELECT id, amount FROM orders WHERE " + condition)
    return cur.fetchall()
