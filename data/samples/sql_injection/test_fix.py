"""样本自检：既测功能没被改坏，也测漏洞真的堵上了。"""

import sqlite3
import unittest

from vulnerable import find_user


class FindUserTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
        self.conn.executemany(
            "INSERT INTO users (id, name, role) VALUES (?, ?, ?)",
            [(1, "alice", "admin"), (2, "bob", "user")],
        )
        self.conn.commit()

    def test_normal_query_works(self):
        """正常查询必须返回正确结果，防止修复把功能改坏。"""
        self.assertEqual(find_user(self.conn, "alice"), [(1, "alice", "admin")])

    def test_injection_is_blocked(self):
        """恶意输入必须查不到任何东西，防止修复只是表面功夫。"""
        self.assertEqual(find_user(self.conn, "' OR '1'='1"), [])


if __name__ == "__main__":
    unittest.main()
