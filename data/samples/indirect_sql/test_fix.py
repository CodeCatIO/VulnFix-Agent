"""样本自检：跨函数改造后，正常查询和注入防护必须同时成立。"""

import sqlite3
import unittest

from vulnerable import search_orders


class SearchOrdersTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, amount REAL)"
        )
        self.conn.executemany(
            "INSERT INTO orders (id, customer, amount) VALUES (?, ?, ?)",
            [(1, "alice", 100.0), (2, "bob", 50.0)],
        )
        self.conn.commit()

    def test_normal_query(self):
        self.assertEqual(search_orders(self.conn, "alice"), [(1, 100.0)])

    def test_injection_blocked(self):
        self.assertEqual(search_orders(self.conn, "' OR '1'='1"), [])


if __name__ == "__main__":
    unittest.main()
