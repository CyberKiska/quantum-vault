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
   Read authenticated ciphertext again as needed. Use the existing encrypted
   transactional spool record format with a qualified storage adapter, a bounded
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

## Baseline result

Measurements on 2026-12-05 used the reader built from measurement commit
`896e9d2a73c2d3c0b0f2429f4e56ba789847155a`. The reachable public baseline
`45236e8847c0f4c882ac64227950c7bccf972dc7` has identical reader sources,
launcher, build scripts, package locks, offline guide and runtime pin. The
following observations describe that baseline reader. Toolchain and host: Node
26.14.0/OpenSSL 3.5.9, macOS arm64 26B131 and local APFS. Each operation ran
in a fresh process through the packaged launcher. The parent collected peak
RSS from Darwin `wait4`. Each cell is one observation in MiB, including the
runtime and native allocations. The synthetic entries used the longest
permitted private metadata and independent random protected-key passwords on
descriptor 3.

| Custody | Entry bytes | Create | Verify | Restore |
| --- | ---: | ---: | ---: | ---: |
| Transparent | 65,536 | 238.0 | 77.8 | 77.5 |
| Transparent | 2,000,000 | 384.8 | 153.9 | 147.8 |
| Owner key | 65,536 | 247.8 | 80.3 | 80.3 |
| Owner key | 2,000,000 | 372.0 | 162.8 | 172.8 |
| Distinct custodians | 65,536 | 386.8 | 80.2 | 80.4 |
| Distinct custodians | 2,000,000 | 378.7 | 162.6 | 161.2 |

All six kits verified from the first pair and restored identical SHA3-512
entry digests. Distinct custody reported delivered with confirmation pending.
All three modes refused a 2,000,001-byte entry before publishing a kit file.
The largest sealed capsule at the cap was 1,050,268 bytes. No transaction
namespace remained after these runs. The three existing core lane-size cases
also passed, including rejection of a 2,088,961-byte payload frame by the
fragment set writer.

For an 8,388,608-byte encoded representation, the genuine M2 maximum fixture
contained one 8,388,062-byte entry and three 16,779,268-byte sealed capsules.
The fresh JS command refused all three during input admission in both verify
and restore, with no output. The Rust executable built from `1c8b702`
restored the entry with the expected SHA3-512 digest using the same three
capsules, protected opening key and independently selected pin.

The original candidate retained the 2,000,000-byte creation limit. Its
packaged JS reader materialized each capsule and kept up to 2 MiB of encrypted
rollback storage in memory.

## Packaged recovery follow-up

The JS reader now restores this corpus through held descriptors, 64 KiB
input block commitments, and descriptor-relative, unlinked encrypted scratch.
On the pinned arm64 machine, fresh network-isolated processes restored each
sealed pair and a transparent pair. The test measures child peak RSS against
a 256 MiB regression ceiling. Scratch remains encrypted until released by
the kernel. The separate publication stage can contain the final entry after
a process crash and before explicit orphan cleanup. The platform test covers
both phases, real process signals and retry after cleanup.

The creator still requires segmented fragment and carrier emission, source
revalidation, live-secret accounting and cancellation and crash drills for
all three custody modes before a larger creation limit can be considered.
