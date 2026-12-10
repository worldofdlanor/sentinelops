import unittest
from sentinelops import detect


class PrivilegeFlagTests(unittest.TestCase):
    def test_only_boolean_true_triggers_privileged_alert(self):
        for code in (4728, 4732, 4756):
            for flag in (True, False, "false", "true", 1, None, [], {}):
                with self.subTest(code=code, flag=flag):
                    event = dict(id="membership", timestamp="2026-01-01T00:00:00+00:00", event_id=code, privileged=flag)
                    self.assertEqual([a["rule"] for a in detect([event])], ["IAM-001"] if flag is True else [])
