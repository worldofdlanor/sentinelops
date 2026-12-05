import datetime as dt
import unittest
import threading

from workbench import Desk


class EvidenceTests(unittest.TestCase):
    def lookup(self, events, trigger):
        d = Desk.__new__(Desk)
        d.lock = threading.RLock()
        d.events = events
        d.alerts = [dict(key="k", event_id=trigger)]
        return d.evidence("k")

    def event(self, ident, minute, user="Alice", ip="192.0.2.1"):
        stamp = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(minutes=minute)
        return dict(id=ident, timestamp=stamp.isoformat(), user=user, source_ip=ip)

    def test_normalization_and_sorting(self):
        events = [self.event("trigger", 5, "alice"), self.event("later", 6, " ALICE "),
                  self.event("earlier", 1, "ALICE", " 192.0.2.1 "),
                  self.event("unrelated", 2, "Bob"), self.event("outside", 16)]
        self.assertEqual([e["id"] for e in self.lookup(events, "trigger")["related"]],
                         ["earlier", "trigger", "later"])

    def test_missing_identity(self):
        events = [self.event("trigger", 5, ip=""), self.event("unrelated", 6, ip="")]
        self.assertEqual(self.lookup(events, "trigger")["related"], [events[0]])

    def test_window_and_count_cap(self):
        events = [self.event("trigger", 10)] + [self.event(str(i), 0) for i in range(110)]
        events.append(self.event("outside", 21))
        result = self.lookup(events, "trigger")
        self.assertEqual(result["count"], 111)
        self.assertEqual(len(result["related"]), 100)

    def test_unknown_alert(self):
        d = Desk.__new__(Desk)
        d.lock = threading.RLock()
        d.alerts = []
        with self.assertRaises(KeyError):
            d.evidence("unknown")


if __name__ == "__main__":
    unittest.main()
