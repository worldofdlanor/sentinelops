"""SentinelOps: offline, synthetic SOC detection lab."""
import argparse
import collections
import datetime as dt
import json
import re
from pathlib import PureWindowsPath
from pathlib import Path

RULES = {
    "AUTH-001": ("Repeated authentication failures", "T1110", "medium"),
    "AUTH-002": ("Success after repeated failures", "T1110", "high"),
    "PROC-001": ("Encoded PowerShell execution", "T1059.001", "high"),
    "IAM-001": ("Privileged group membership change", "T1098", "high"),
    "LOG-001": ("Audit log cleared", "T1070.001", "high"),
}

def encoded_powershell(command):
    # Match the executable, not incidental mentions in another program's arguments.
    tokens = re.findall(r'"[^"]*"|[^\s"]+', command)
    if not tokens:
        return False
    executable = PureWindowsPath(tokens[0].strip('"')).name.casefold()
    if executable not in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        return False
    for token in tokens[1:]:
        flag = token.strip('"').casefold()
        if flag in {"-command", "-c", "-file", "-f", "--"}:
            return False
        if flag in {"-enc", "-encodedcommand", "-e"}:
            return True
    return False


def detect(events):
    failures = collections.defaultdict(collections.deque)
    alerts = []
    seen = set()
    def emit(rule, event):
        key = (rule, event["id"])
        if key not in seen:
            seen.add(key)
            name, technique, severity = RULES[rule]
            alerts.append({"rule": rule, "title": name, "technique": technique,
                           "severity": severity, "event_id": event["id"],
                           "timestamp": event["timestamp"], "user": event.get("user", ""),
                           "host": event.get("host", ""), "source_ip": event.get("source_ip", "")})
    for e in sorted(events, key=lambda x: dt.datetime.fromisoformat(x["timestamp"])):
        now = dt.datetime.fromisoformat(e["timestamp"])
        code = e.get("event_id")
        if code in (4624, 4625):
            user = e.get("user")
            ip = e.get("source_ip")
            # Incomplete identities cannot safely be correlated.
            if not isinstance(user, str) or not user.strip() or not isinstance(ip, str) or not ip.strip():
                continue
            key = (user.strip().casefold(), ip.strip().casefold())
            q = failures[key]
            while q and now - q[0] > dt.timedelta(minutes=10):
                q.popleft()
        if code == 4625:
            q.append(now)
            if len(q) == 5:
                emit("AUTH-001", e)
        elif code == 4624:
            if len(q) >= 5:
                emit("AUTH-002", e)
            q.clear()
        elif code == 4688:
            cmd = e.get("command_line")
            if isinstance(cmd, str) and encoded_powershell(cmd):
                emit("PROC-001", e)
        elif code in (4728, 4732, 4756) and e.get("privileged") is True:
            emit("IAM-001", e)
        elif code == 1102:
            emit("LOG-001", e)
    return alerts

def load_events(path):
    events = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = set()
    for e in events:
        if not isinstance(e, dict) or not {"id","timestamp","event_id"} <= e.keys():
            raise ValueError("Each event requires id, timestamp and event_id")
        if not isinstance(e["id"], str) or not e["id"].strip():
            raise ValueError("Event id must be a non-empty string")
        if type(e["event_id"]) is not int:
            raise ValueError("Event event_id must be an integer")
        if "privileged" in e and type(e["privileged"]) is not bool:
            raise ValueError("Event privileged flag must be a boolean")
        if not isinstance(e["timestamp"], str):
            raise ValueError("Event timestamp must be an ISO 8601 string")
        stamp = dt.datetime.fromisoformat(e["timestamp"])
        if stamp.tzinfo is None or e["id"] in ids:
            raise ValueError("Events require timezone-aware timestamps and unique IDs")
        ids.add(e["id"])
    return events

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input")
    p.add_argument("--output", default="report.json")
    args = p.parse_args()
    events = load_events(args.input)
    alerts = detect(events)
    report = {"dataset": "synthetic lab", "events": len(events), "alerts": alerts,
              "by_severity": dict(collections.Counter(a["severity"] for a in alerts)),
              "by_rule": dict(collections.Counter(a["rule"] for a in alerts))}
    Path(args.output).write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print(f'Analyzed {len(events)} events; generated {len(alerts)} alerts.')
if __name__ == "__main__":
    main()

