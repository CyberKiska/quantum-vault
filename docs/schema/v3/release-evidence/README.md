# Quantum Vault v3 release-evidence candidates

Status: proposed-disabled review shapes; not release qualification or archive wire metadata

These closed schemas keep release/build evidence separate from normal V3 archive, capsule, KDF, AAD, and sealed-delivery semantics. They are candidate M0 inputs owned by ADR 015; no schema or registry entry authorizes a release claim while the owning ADR, exact bounds, SBOM choice, offline archive, audit dispositions, and two isolated rebuilds remain open.

`registry.json` freezes the review-candidate profile names, ordering rules, result lanes, and bounded development caps. `offline-input-inventory.json` records the current lockfile closure honestly as unpreserved. `reproducibility-plan.json` defines two isolated network-denied rebuilds but remains planned with no result.

Run `npm run v3:release-evidence` to verify schema closure, registry/schema agreement, lockfile inventory, non-wire separation, and the planned two-build contract.
