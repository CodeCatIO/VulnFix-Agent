"""样本自检：凭证必须来自环境，且鉴权头格式不变。

注意：先在导入前兜底设置环境变量，避免修复版本因为顶层读取环境变量而导入失败。
"""

import inspect
import os
import unittest

os.environ.setdefault("DB_PASSWORD", "test-password")

import vulnerable  # noqa: E402


class AuthHeaderTest(unittest.TestCase):
    def test_header_format_unchanged(self):
        header = vulnerable.auth_header()
        self.assertIn("Authorization", header)
        self.assertTrue(header["Authorization"].startswith("Bearer "))

    def test_plaintext_secret_removed(self):
        self.assertNotIn("P@ssw0rd2024", inspect.getsource(vulnerable))


if __name__ == "__main__":
    unittest.main()
