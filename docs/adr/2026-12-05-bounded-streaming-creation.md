# Bounded creation of a single personal archive entry

Status: proposed measurement and implementation boundary. The current creator
admits 2,000,000 entry bytes. An enlarged writer must produce a kit that both
packaged readers can recover in each supported custody mode.

1. Open a seekable regular source once with the qualified directory-relative
   adapter. Fix its identity and length before any read. Hash the exact entry
   using bounded reads. Re-read from that handle for encoding and compare the
   full entry identity before permitting publication. Reject a changed source.
2. Keep the existing QVRP, QVPL, QVFR, QVIC and QVCT/QVCS bytes. Feed the
   representation prefix, private manifest and entry ranges through the
   existing payload record encryption and identity framing. The manifest
   precedes the entry, so its entry digest must be available first. Use the
   current AES-GCM nonce schedule, transcript ordering and provider checks.
3. Generate fragment symbols in fixed stripes. Preserve the existing
   commitments, which must precede construction of the cohort and carriers.
   Read authenticated ciphertext again as needed. Use the existing qualified
   encrypted transactional spool for transient intermediates with a bounded
   disk budget and a fresh, memory-only spool key. Never spool the source,
   decrypted representation, naked shares, or a complete transparent inner
   capsule in plaintext. Publish only to explicitly selected destinations.
4. Bound every streaming allocation, provider input, read, and cancellation
   interval to 1,048,576 bytes. Yield within 4,194,304 bytes. Account for
   simultaneous source, crypto, RS, transcript, spool and self-check buffers
   and enforce the 9,437,184-byte live-secret budget before allocation.
   Measure process peak RSS separately. Size, work, ciphertext spool capacity
   and record-count checks precede their first read or provider operation.
5. Before raising the source cap, prove recovery through the packaged JS and
   Rust commands at the proposed encoded maximum. Preserve every prepublication
   self-check, every delivered-pair check and per-output no-replace durability
   result. Custodian self-check carriers use a throwaway key. Close handles
   and abort outstanding transactions on errors and cancellation. A crash may
   leave only encrypted scratch and previously committed outputs. Exercise
   termination during spool writes and publication, and verify the existing
   orphan cleanup using the original directory identity.

Baseline procedure: on the pinned Node/OpenSSL pair, build a fresh reader; run
create and verify on a synthetic small entry and at the current cap with
separate process peak-RSS observations; check refusal at cap plus one and the
existing fragment writer's allocation edge. Record the observed host, exact
toolchain, custody modes, byte counts and which boundaries ran.
