# Transactional authentication drill for sealed-to-Deep migration

The disabled drill admits one bounded private entry from an independently
anchored predecessor. Before opening any capsule it checks a local salvage
authorization for the exact predecessor pin, ordered retained capsule hashes
and target custody plan. All predecessor bytes and historical evidence remain
in their original custody. The migration reads its own bounded snapshots.
The authenticated entry, including its private name and media type, stays in
memory during preparation. Fresh Deep construction creates new key material,
nonce domain, archive, route, envelope, shares and fragments.

For each minimum quorum, a configured JS reader and an independently built Rust
reader must restore the same complete entry. They must also refuse a short
quorum and the predecessor pin. The drill compares complete content digests,
rechecks exact candidate capsule hashes after verification and requires a
separately supplied SHA3-512 pin over the entire canonical continuity record.
The verifier and pin authority are trusted local callers. The archive cannot
select them. The caller models the latter authority in the synthetic drill.

The returned receipt records candidate authentication and preserves unresolved
historical authorship. The drill has no handoff, production activation, source
retirement or signature-authority operation. All candidate capsules and
migration plaintext owned by the drill are wiped on success, cancellation and
failure. The cold test handles only public synthetic vectors on private local
storage. Real custody, retention policy, independent hardware and a qualified
authorized-signature chain are separate delivery requirements.
