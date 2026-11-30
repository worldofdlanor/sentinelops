# SentinelOps | SOC detection lab

SentinelOps is a small SOC lab for investigating Windows authentication and audit events. It uses Python to turn JSONL telemetry into structured alerts and maps each rule to a MITRE ATT&CK technique. The lab runs locally using synthetic data.

## Quick start

Requires Python 3.10+; no third-party dependencies.

```sh
python generate_demo.py
python sentinelops.py data/demo.jsonl --output report.json
python -m unittest -v
```

## Architecture

```mermaid
flowchart LR
  A[Synthetic JSONL events] --> B[Validation and time ordering]
  B --> C[Rule engine and rolling auth window]
  C --> D[Structured alerts]
  D --> E[JSON incident report]
```

## Detection coverage

| Rule | Scenario | ATT&CK |
|---|---|---|
| AUTH-001 | Five failures from the same user/IP within ten minutes | T1110 |
| AUTH-002 | Successful logon following those failures | T1110 |
| PROC-001 | Encoded PowerShell command flag | T1059.001 |
| IAM-001 | Privileged group membership change | T1098 |
| LOG-001 | Audit log clearing | T1070.001 |

## Design decisions

- Group authentication failures by user and source IP so unrelated activity does not inflate the detection count.
- Use a rolling ten-minute window instead of counting every failure in the file.
- Sort events by timestamp before evaluating rules to handle out-of-order input.
- Keep rule IDs stable so an analyst can trace findings back to the detection logic.

## Investigation workflow

Review the rule and event identifiers, validate the user and host context, compare with known approved changes, document evidence, and escalate according to organizational procedures. A detection is not proof of compromise.

### Example: repeated authentication failures

The demo generates five failed logons for the same account and source IP, followed by a successful logon. AUTH-001 records the repeated failures; AUTH-002 flags the subsequent success for review. The two alerts should be correlated rather than treated as proof of two separate compromises.

### Validation

| Check | Result |
|---|---|
| Synthetic input events | 41 |
| Alerts generated | 5 |
| Severity breakdown | 4 high, 1 medium |
| Automated unit tests | 6 passed |

The tests cover normal activity, time windows, event ordering, privileged group filtering and duplicate event IDs. See `report.json` for the actual demo output.

## Microsoft Sentinel adaptation

The `queries/` directory contains example KQL for adaptation to Microsoft Sentinel SecurityEvent data. These examples have **not** been executed in a live Azure workspace. The Python implementation is independently runnable.

## Limitations and roadmap

This is a local educational prototype, not a production SIEM. It has no live connectors, persistence, deduplication across executions, or enterprise-scale performance validation. Real telemetry requires schema normalization, tuning and authorization. Future work: additional detections, separate incident cases, dashboard and validated Sentinel deployment.

Development note: AI-assisted implementation. Results are reproducible using the commands above.
