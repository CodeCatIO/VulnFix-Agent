"""样本自检：命令必须不被 shell 解析，且函数返回值语义不变。"""

import unittest
from unittest import mock

import vulnerable


class PingHostTest(unittest.TestCase):
    def test_returns_exit_code(self):
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertEqual(vulnerable.ping_host("127.0.0.1"), 0)
            self.assertTrue(run.called)

    def test_command_not_shell_parsed(self):
        """恶意输入要么被直接拒绝，要么不能被 shell 当成多条命令执行。"""
        with mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            try:
                vulnerable.ping_host("127.0.0.1; rm -rf /")
            except (ValueError, TypeError):
                return  # 直接拒绝恶意输入，属于合格修复
            args = run.call_args[0][0]
            self.assertNotIsInstance(args, str, "仍以字符串形式调用，依旧存在注入风险")
            self.assertFalse(run.call_args[1].get("shell", False), "不应启用 shell")


if __name__ == "__main__":
    unittest.main()
