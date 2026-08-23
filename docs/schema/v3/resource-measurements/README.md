# Quantum Vault v3 resource measurement fixtures

Status: prototype measurement scaffolding; no format or release limit is accepted

`plan.json` defines deterministic, non-secret workloads for comparing payload traversal, tracked allocation, experimental padding overhead, and cooperative cancellation in Node and browser runtimes. The fixture sizes are benchmark points, not supported-size claims. Padding buckets are deliberately marked `wireEligible: false` and cannot be copied into a format registry without the owning decision gate.

The ordinary consistency gate runs `npm run v3:resource-plan`. Runtime measurements are opt-in because results depend on the exact machine and runtime:

- `npm run --silent v3:resource-measure:node`
- `npm run --silent v3:resource-measure:browser -- --browser=chromium`

Both commands emit a JSON report to stdout. Pass `--out=/path/report.json` to preserve a report. Reports include the plan identity, runtime facts, raw repetitions, memory-observation availability, and cleanup/cancellation assertions; they do not declare pass/fail performance thresholds or authorize V3 bytes.
