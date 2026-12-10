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
    def test_incomplete_identity_not_correlated(self):
        events = [dict(id=str(i), timestamp="2026-01-01T00:00:00+00:00",
                       event_id=4625, user="u") for i in range(5)]
        events.append(dict(id="success", timestamp="2026-01-01T00:01:00+00:00",
                           event_id=4624, user="u"))
        self.assertEqual(detect(events), [])

    def test_windows_account_case_insensitive(self):
        events = [dict(id=str(i), timestamp="2026-01-01T00:00:00+00:00",
                       event_id=4625, user="Alice" if i % 2 else "ALICE",
                       source_ip="192.0.2.1") for i in range(5)]
        events.append(dict(id="success", timestamp="2026-01-01T00:01:00+00:00",
                           event_id=4624, user="alice", source_ip="192.0.2.1"))
        self.assertEqual([a["rule"] for a in detect(events)], ["AUTH-001", "AUTH-002"])

    def test_process_missing_command(self):
        for command in (None, 42, ""):
            with self.subTest(command=command):
                self.assertEqual(detect([dict(id="p", timestamp="2026-01-01T00:00:00+00:00",
                                             event_id=4688, command_line=command)]), [])

    def test_process_executable_matching(self):
        for command, expected in (
            ('"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -ENC DEMO', True),
            ('powershell.exe -EncodedCommand DEMO', True),
            ('echo powershell.exe -enc DEMO', False),
            ('notpowershell.exe -enc DEMO', False),
            ('powershell.exe -Command echo -enc', False),
            ('pwsh.exe -File example.ps1 -enc', False),
        ):
            with self.subTest(command=command):
                alerts = detect([dict(id="p", timestamp="2026-01-01T00:00:00+00:00",
                                      event_id=4688, command_line=command)])
                self.assertEqual(bool(alerts), expected)

    def test_privilege_flag_requires_literal_true(self):
        for code in (4728, 4732, 4756):
            for flag in (True, False, "true", "false", 1, 0, None, [], {}):
                with self.subTest(code=code, flag=flag):
                    event = dict(id="group", timestamp="2026-01-01T00:00:00+00:00",
                                 event_id=code, privileged=flag)
                    self.assertEqual([a["rule"] for a in detect([event])],
                                     ["IAM-001"] if flag is True else [])

    def test_cli_rejects_malformed_event_fields(self):
        base = dict(id="group", timestamp="2026-01-01T00:00:00+00:00",
                    event_id=4728, privileged=True)
        invalid = {
            "id": ("", " ", None, 1, []),
            "event_id": ("4728", 4728.0, True, None),
            "timestamp": (None, 42, "not-a-date", "2026-01-01T00:00:00"),
            "privileged": ("false", "true", 1, 0, None),
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.jsonl"
            for field, values in invalid.items():
                for value in values:
                    with self.subTest(field=field, value=value):
                        path.write_text(json.dumps(dict(base, **{field: value})) + "\n")
                        with self.assertRaises(ValueError):
                            load_events(path)
            path.write_text(json.dumps(base) + "\n")
            self.assertEqual(load_events(path), [base])

    def test_duplicate_id_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"dup.jsonl"
            line=json.dumps(sample()[0])
            path.write_text(line+"\n"+line)
            with self.assertRaises(ValueError):
                load_events(path)
if __name__ == "__main__":
    unittest.main()

