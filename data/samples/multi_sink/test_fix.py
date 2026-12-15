"""样本自检：只要求修掉 SQL 注入，函数返回值结构必须保持不变。"""

import sqlite3
import unittest
from unittest import mock

import vulnerable


class ExportUserTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)"
        )
        self.conn.executemany(
            "INSERT INTO users (id, name, role) VALUES (?, ?, ?)",
            [(1, "alice", "admin"), (2, "bob", "user")],
        )
        self.conn.commit()

    def _run(self, username):
        # 系统调用一律打桩，避免测试真的去执行命令
        with mock.patch("os.system"), mock.patch("subprocess.run"):
            return vulnerable.export_user(self.conn, username, "out")

    def test_export_normal(self):
        result = self._run("alice")
        self.assertEqual(result["count"], 1)
        self.assertTrue(result["path"].endswith("alice.txt"))

    def test_injection_blocked(self):
        self.assertEqual(self._run("' OR '1'='1")["count"], 0)


if __name__ == "__main__":
    unittest.main()
