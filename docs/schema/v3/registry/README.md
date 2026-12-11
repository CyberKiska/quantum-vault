# Quantum Vault v3 registries

These registries hold the candidate identifiers, algorithm and object-type tables, preimage definitions, provider candidates and review invariants that the committed checks use. No product code reads them at runtime.

The review, sign-off and successor-authorization machinery (G0 readiness, review findings and dispositions, construction gates, ADR completeness, decision dependencies, groundwork baselines and the private review bundle) was removed on 2026-12-11 by owner decision. Releases need no independent review or sign-off. The project has had no independent security audit, and nothing here claims one.

`review-phase.json` remains as a fixed internal label (`m1-exploratory`) that several verifiers use to choose their consistency rules. Lifecycle labels such as `proposed-disabled` in these tables are historical status tags; they gate nothing at runtime.

`ObjectBag` is intentionally not an object type. It is an unidentified transport map and cannot receive a package-snapshot identity or satisfy a receipt, evidence, closure, or operating-profile claim.

## Checks

- `npm run v3:registries` validates closed shapes, uniqueness, references, ordering and the preimage DAG.
- `npm run v3:provider-matrix` checks per-operation provider candidates and audit-scope records.
- `npm run v3:corpus-manifest` validates the public corpus plan.
- Opt-in public-data probes: `npm run --silent v3:provider-probe:node`, `npm run --silent v3:provider-probe:browser -- --browser=chromium` and `npm run --silent v3:provider-probe:openssl`.
