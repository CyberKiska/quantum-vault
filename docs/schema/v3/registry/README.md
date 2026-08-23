# Quantum Vault v3 candidate registries

Status: proposed groundwork; no entry authorizes conforming v3 creation

These registries preserve the candidate identifiers, review invariants, decision dependencies, and ownership boundaries needed by committed checks. `proposed-disabled` and `reserved-disabled` entries are parse/review metadata only. A creator must additionally require the owning ADR and every acceptance dependency to be accepted; registry presence never changes an ADR status.

`ObjectBag` is intentionally not an object type. It is an unidentified transport map and cannot receive a package-snapshot identity or satisfy a receipt, evidence, closure, or operating-profile claim.

Run `npm run v3:registries` to validate closed shapes, uniqueness, references, ordering, and the currently specified preimage DAG.

The ordinary dependency and corpus checks use only committed inputs and are safe for CI. Maintainers with the uncommitted design packet can additionally run `npm run v3:dependencies:internal` and `npm run v3:corpus-manifest:internal` to detect drift from those private source documents.
