"""Generate deterministic fictional Windows-like telemetry, not actual host logs."""
import datetime as dt
import json
from pathlib import Path

def sample():
    start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    data = []
    def add(minute, event_id, user="demo-user", source_ip="192.0.2.10", **extra):
        data.append(dict(id=f"evt-{len(data)+1:03}", timestamp=(start+dt.timedelta(minutes=minute)).isoformat(),
                         event_id=event_id, user=user, host="lab-windows", source_ip=source_ip, **extra))
    for i in range(5): add(i, 4625)
    add(5, 4624)
    add(7, 4688, command_line="powershell.exe -EncodedCommand DEMO_PLACEHOLDER")
    add(9, 4728, privileged=True)
    add(10, 1102)
    for i in range(12, 42): add(i, 4624, user=f"normal-{i}", source_ip="198.51.100.2")
    add(43, 4688, command_line="powershell.exe Get-Date")
    add(44, 4728, privileged=False)
    return data

if __name__ == "__main__":
    out=Path("data/demo.jsonl")
    out.parent.mkdir(exist_ok=True)
    out.write_text("".join(json.dumps(e)+"\n" for e in sample()), encoding="utf-8")
    print(f"Generated {len(sample())} synthetic events")
