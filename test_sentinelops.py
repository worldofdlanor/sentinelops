import datetime as dt
import unittest
from generate_demo import sample
from sentinelops import detect, load_events
import tempfile
from pathlib import Path
import json

class DetectionTests(unittest.TestCase):
    def test_demo_exact_rules(self):
        self.assertEqual([a["rule"] for a in detect(sample())],
                         ["AUTH-001","AUTH-002","PROC-001","IAM-001","LOG-001"])
    def test_normal_activity(self):
        self.assertEqual(detect([e for e in sample() if e["user"].startswith("normal-")]), [])
    def test_window_expiry(self):
        events = [dict(id=str(i), timestamp=(dt.datetime(2026,1,1,tzinfo=dt.timezone.utc)+dt.timedelta(minutes=i*11)).isoformat(), event_id=4625,user="u",source_ip="x") for i in range(6)]
        self.assertEqual(detect(events), [])
    def test_out_of_order(self):
        self.assertEqual(detect(sample()), detect(list(reversed(sample()))))
    def test_non_privileged_change(self):
        self.assertEqual(detect([e for e in sample() if e.get("privileged") is False]), [])
    def test_duplicate_id_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"dup.jsonl"
            line=json.dumps(sample()[0])
            path.write_text(line+"\n"+line)
            with self.assertRaises(ValueError):
                load_events(path)
if __name__ == "__main__":
    unittest.main()
