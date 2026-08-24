# Quantum Vault v3 resource measurement fixtures

Status: proposed-disabled limit contract plus prototype measurement scaffolding; no format or provider is enabled

`limits.json` is the exact ADR 008 candidate application-bound profile. It fixes parser, AES-GCM, KMAC256, SHA3-512, streaming, cancellation, memory-staging, and release-evidence ceilings without accepting G0 or enabling conforming bytes. Every declared length is checked with non-narrowing arithmetic before allocation, input consumption, or provider work. Qualification may select a lower deployment limit but cannot raise or silently reinterpret a profile value.

`plan.json` defines deterministic, non-secret workloads for comparing payload traversal, tracked allocation, experimental padding overhead, and cooperative cancellation in Node and browser runtimes. The fixture sizes remain benchmark points rather than supported-size claims. Padding buckets are deliberately marked `wireEligible: false` and cannot be copied into a format registry without the owning decision gate.

The ordinary consistency gate runs `npm run v3:resource-plan`. Runtime measurements are opt-in because results depend on the exact machine and runtime:

- `npm run --silent v3:resource-measure:node`
- `npm run --silent v3:resource-measure:browser -- --browser=chromium`

Both commands emit a JSON report to stdout. Pass `--out=/path/report.json` to preserve a report. Reports include the plan identity, runtime facts, raw repetitions, memory-observation availability, and cleanup/cancellation assertions; they do not declare pass/fail performance thresholds or authorize V3 bytes.
