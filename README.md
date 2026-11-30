# SentinelOps | SOC detection lab

A Python security monitoring portfolio lab that turns **synthetic Windows-style events** into explainable, MITRE ATT&CK-mapped alerts. No employer data, credentials, live infrastructure, or real attacks are involved.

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

## Investigation workflow

Review the rule and event identifiers, validate the user and host context, compare with known approved changes, document evidence, and escalate according to organizational procedures. A detection is not proof of compromise.

The sample has 41 fictional events and five expected alerts, four high and one medium. The tests cover normal activity, time windows, event ordering, privileged group filtering and duplicate event IDs.

## Microsoft Sentinel adaptation

The `queries/` directory contains example KQL for adaptation to Microsoft Sentinel SecurityEvent data. These examples have **not** been executed in a live Azure workspace. The Python implementation is independently runnable.

## Limitations and roadmap

This is a local educational prototype, not a production SIEM. It has no live connectors, persistence, deduplication across executions, or enterprise-scale performance validation. Real telemetry requires schema normalization, tuning and authorization. Future work: additional detections, separate incident cases, dashboard and validated Sentinel deployment.

AI-assisted portfolio development; review the source, run the tests, and explain the rule logic before representing this work in an interview.
