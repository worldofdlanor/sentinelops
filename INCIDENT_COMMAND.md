# Incident Command Center

AI-assisted SentinelOps extension for explainable incident-level triage. The standalone static dashboard runs entirely in the browser, accepts the JSON report produced by the existing Python detector, and exports a structured analysis. Use synthetic or explicitly authorized alerts only.

## Run

From repository root, run `python -m http.server 8000 --directory docs` and open http://127.0.0.1:8000/incident-command.html. To reproduce the checks with Node.js 18+: `node test_incident_engine.mjs`. The default fixture reproduces the five alert rules from the synthetic Windows lab. Import a report from `python sentinelops.py data/demo.jsonl --output report.json` for end-to-end use.

## Correlation contract

- Each AUTH-002 with a nonempty account, host and IP is an anchor. Same-account, same-host, same-IP AUTH-001 alerts are assigned to the first subsequent anchor within ten minutes.
- Process, privilege and audit signals are assigned to the latest preceding anchor for the same normalized user and host within thirty minutes. Tied anchors are left unassigned.
- Unlinked signals remain in the output. A distinct-stage weighted sum ranges from 0 to 100; critical begins at 80, high at 50. Repeated evidence does not add weight.
- Input is bounded to 10,000 alerts and the browser importer to 2 MB. Duplicate rule/event pairs, unsupported rules and malformed timestamps are rejected.
- The score is a heuristic, not a probability or a confirmation of compromise. Host/user correlation cannot establish session attribution, and the algorithm has not been validated against real enterprise telemetry or load-tested. Exports are JSON, not signed forensic artifacts.

## Verification

17 deterministic assertions cover the full scenario, ordering, normalization, host/IP separation, missing identity, windows, duplicate signals, malformed input, clean/no-anchor cases and ambiguous anchor assignment. The same test function is exported by the browser engine and run by the Node test entry point.

