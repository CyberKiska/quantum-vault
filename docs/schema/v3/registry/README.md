# Quantum Vault v3 candidate registries

Status: proposed groundwork; no entry authorizes conforming v3 creation

These registries preserve the candidate identifiers, review invariants, decision dependencies, and ownership boundaries needed by committed checks. `proposed-disabled` and `reserved-disabled` entries are parse/review metadata only. A creator must additionally require the owning ADR and every acceptance dependency to be accepted; registry presence never changes an ADR status.

`ObjectBag` is intentionally not an object type. It is an unidentified transport map and cannot receive a package-snapshot identity or satisfy a receipt, evidence, closure, or operating-profile claim.

Run `npm run v3:registries` to validate closed shapes, uniqueness, references, ordering, and the currently specified preimage DAG.

Provider groundwork is separately checked by `npm run v3:provider-matrix`. It records per-operation candidates, executable probe requirements, and exact audit-scope blockers. Every candidate remains unsupported for release; in particular, the bundled-browser hard audit predicate cannot be replaced by KATs, self-review, or risk acceptance.

Opt-in public-data groundwork probes can be run with `npm run --silent v3:provider-probe:node`, `npm run --silent v3:provider-probe:browser -- --browser=chromium`, or `npm run --silent v3:provider-probe:openssl`. Their ephemeral report is deliberately not the M0-frozen `LocalCapabilityReport`; public KAT/API/version success never changes the disabled registry state. The OpenSSL lane checks SHA3-512 plus exact 8-/32-byte KMAC256 fixed output, the SP 800-185 sample, and non-prefix behavior, but remains unqualified while the exact runtime and full operation corpus are unselected.

`npm run v3:construction-gates` checks the non-shipping AES-KW, signature, erasure, recipient-key, and later control-closure prototype gates. Partial public experiment evidence never promotes a construction or enables bytes.

`npm run v3:review-dispositions` checks the candidate review ledger, all proposed ADR dispositions, open findings, and blocked gate sign-offs. Assigned humans and independent acceptance are deliberately not inferred; a finding-to-invariant registry mismatch remains an explicit blocker.

`npm run v3:adr-completeness` checks the public R3-GW-01 mechanical snapshot for every ADR from 000 through 015. Maintainers with the private decision packet can run `npm run v3:adr-completeness:internal` to detect header/section drift. A mechanically present section never establishes semantic completeness or acceptance.

The ordinary dependency and corpus checks use only committed inputs and are safe for CI. Maintainers with the uncommitted design packet can additionally run `npm run v3:dependencies:internal` and `npm run v3:corpus-manifest:internal` to detect drift from those private source documents.
