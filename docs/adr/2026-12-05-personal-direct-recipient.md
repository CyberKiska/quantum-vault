# Defer the direct-recipient profile without receipts

Status: deferred, disabled.

The current direct ML-KEM slot commits a recipient key reference and an
acceptance-signing key reference. The KEK preimage includes both, and the
closure reader follows both references. Omitting a reference or substituting
null would change bytes and key derivation inside an existing suite.

A receipt-free successor needs a distinct slot suite and KEK context, a closed
slot grammar with no signing key, and an unambiguous closure traversal for its
single recipient reference. Keep the receipt-bearing suite available on its
existing identifiers. Specify the treatment of a caller that requires a
receipt before generating bytes. Both readers need independent positive
vectors for opening a receipt-free slot and negatives for downgrade,
cross-suite substitution and missing or injected key references. The current
product opens threshold capsules under all three custody modes. Those drills
do not validate direct-slot recovery.

No successor suite, receipt-free writer or direct-recovery eligibility is
declared in this candidate. The next change is the cross-reader contract and
its deterministic KEK and closure test vectors.

## Ordinary-envelope reading and creation

Retain the original ordinary-envelope reader grammar for existing files. The matching threshold route is unique, while other registered slots may also wrap the same DEK. Each such slot is another opening path. An ordinary envelope therefore carries no general threshold-only confidentiality claim. Both product creators continue to emit only the threshold slot. Named personal threshold, inventory and multi-entry profiles check the sole-slot condition at the carrier join before reconstruction; both independent readers refuse the extra-slot vector. A new ordinary threshold-only promise requires a distinct exact profile and positive and negative vectors. This decision grants no eligibility to direct creation or receipt-free wrapping under the old ID.
