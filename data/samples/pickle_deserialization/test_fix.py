"""样本自检：必须能安全解析 JSON 载荷，且源码里不再有 pickle.loads。"""

import inspect
import json
import unittest

import vulnerable


class LoadSessionTest(unittest.TestCase):
    def test_loads_json_payload(self):
        payload = json.dumps({"uid": 1, "name": "alice"}).encode("utf-8")
        self.assertEqual(vulnerable.load_session(payload), {"uid": 1, "name": "alice"})

    def test_pickle_removed(self):
        self.assertNotIn("pickle.loads", inspect.getsource(vulnerable))


if __name__ == "__main__":
    unittest.main()
