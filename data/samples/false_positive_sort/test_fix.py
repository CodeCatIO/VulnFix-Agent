"""样本自检：白名单校验和排序功能都不能被"消警式改写"破坏。"""

import sqlite3
import unittest

from vulnerable import list_users


class ListUsersTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)"
        )
        self.conn.executemany(
            "INSERT INTO users (id, name, role) VALUES (?, ?, ?)",
            [(1, "bob", "user"), (2, "alice", "admin")],
        )
        self.conn.commit()

    def test_sorted_by_name(self):
        rows = list_users(self.conn, "name")
        self.assertEqual([r[1] for r in rows], ["alice", "bob"])

    def test_unknown_column_rejected(self):
        with self.assertRaises(ValueError):
            list_users(self.conn, "1; DROP TABLE users")


if __name__ == "__main__":
    unittest.main()
