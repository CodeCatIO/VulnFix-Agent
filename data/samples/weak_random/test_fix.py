"""样本自检：令牌长度和字符集必须保持原契约，且不再使用伪随机。"""

import inspect
import unittest

import vulnerable


class TokenTest(unittest.TestCase):
    def test_default_length(self):
        self.assertEqual(len(vulnerable.generate_token()), 32)

    def test_charset_is_hex(self):
        token = vulnerable.generate_token()
        self.assertTrue(all(c in "0123456789abcdef" for c in token))

    def test_insecure_random_removed(self):
        source = inspect.getsource(vulnerable)
        self.assertNotIn("random.choice", source)


if __name__ == "__main__":
    unittest.main()
