# Personal transparent inventory: an auditable variant

## Context

A transparent capsule proves its own membership: its Merkle proof places its leaf under the cohort root that the independently retained pin anchors. A holder looking at a set of files can therefore confirm each member one at a time. The holder cannot list which coordinates the cohort has, which are missing or whether a set suffices without enough members to reconstruct. An audit variant should answer those questions keylessly, from one authenticated capsule and the pin, without reconstructing any secret.

## Decision

1. A new pinned archive-state profile, `QV-PERSONAL-TRANSPARENT-INVENTORY-v1`, takes the rules of `QV-PERSONAL-TRANSPARENT-THRESHOLD-v1`: transparent disclosure floor, personal backup operation, QVCT carriers only, one threshold-recovery slot, equal share and fragment thresholds, personal holders and share epoch zero. Its geometry is 2 <= t < n <= 16.
2. Its capsules carry the descriptor profile `QV-INNER-CAPSULE-INVENTORY-v1`, which adds exactly one member, `cohortLeafHashesHex`: the n Merkle leaf hashes of the cohort, in capsule-index order, each 128 lowercase hexadecimal characters. Each entry is the leaf hash that a capsule's own Merkle proof starts from.
3. A reader rebuilds the tree from that list with the existing tree and root-wrapping rules and requires the result to equal `cohort.rootDescriptor`, including `leafCount`. It also requires the entry at `capsuleIndex` to equal the capsule's own recomputed leaf hash. Either failure is `fixity-failed` (QVIC stage-9 subcheck 20.4). The member is not covered by the leaf's own proof; the root rebuild is what authenticates it, through the cohort reference the pin names.
4. The pairing is exclusive. The inventory descriptor profile appears only under the inventory state, and the inventory state admits no other descriptor profile; a mismatch is `context-mismatch` (subcheck 14.3). Carrier, slot, threshold equality and geometry are `policy-ineligible` (subcheck 12.3).
5. Recovery is unchanged. Inventory archives refuse duplicate coordinates and require every selected capsule to authenticate, as the other strict personal profiles do. Resharing an inventory archive is not admitted in this release: the reshared descriptor profile still requires the personal threshold state.

## Why the descriptor, not the cohort

The custody cohort is a closed object of at most 16 KiB that the pin references. Its preimage, and the four required roots of the recovery closure, are review-bound. Placing the list in each descriptor leaves the cohort, the closure, the Merkle tree profile and every existing vector unchanged. The cost is n hashes per capsule, at most 16 * 128 characters.

## Disclosure

Only transparent carriers may carry the list. Every capsule of such a cohort already names the same cohort reference, so the list adds no linkage between siblings that a reader of any one capsule lacks. It does let any holder of one capsule recognize every sibling by its leaf hash. A sealed carrier must not carry it, because a sealed carrier's clear bytes are meant not to identify its cohort.

## Non-claims

The list shows which coordinates exist. It does not show that a missing capsule still exists, is intact or is held by anyone, and it establishes no custody, quorum or anonymity property. An audit report is a statement about the files examined, relative to the pin supplied.
