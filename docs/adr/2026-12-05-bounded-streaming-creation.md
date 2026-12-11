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
The packaged reader also covers the snapshot path. A 3-of-4 fixture puts a
2,097,153-byte QVPL across three selected QVCT capsules, each at most 1,050,268
bytes. Recovery must select the encrypted file spool from their combined size.
The ordinary packaged test on the supported runtime also checks the 8,388,608-byte
encoded QVRP maximum and refuses one byte more before output publication.
On the pinned arm64 machine, fresh network-isolated processes restored each
sealed pair and a transparent pair. The test measures child peak RSS against
a 256 MiB regression ceiling. Scratch remains encrypted until released by
the kernel. The separate publication stage can contain the final entry after
a process crash and before explicit orphan cleanup. The platform test covers
both phases, real process signals and retry after cleanup.

The creator still requires segmented fragment and carrier emission, source
revalidation, live-secret accounting and cancellation and crash drills for
all three custody modes before a larger creation limit can be considered.

## Held input and the 1 GiB target

The product creator must open the normalized absolute source path through the
same no-follow, regular-file-only adapter as recovery. Keep the descriptor
open through the creator's self-check. Record its device, inode, size and
nanosecond change/modification times at admission. Both the initial capture and
the final reread must compare the held file and its current pathname to this
identity, including the identity of the directory. Reject a changed binding,
length, timestamp, read error, premature EOF, mismatching SHA3-512 or
cancellation before creating the first output. This defines a checked point
in time. Subsequent edits to a live source remain possible.

Use the same fixed-size reusable read buffer for every pass. The current kit
encoder still takes its bounded, private in-memory snapshot. The size probe
at admission must precede allocation. The revalidation pass takes no second
entry-sized allocation. Hashes, entry paths, and entry length stay private.
A measurement driver may scan a 1 GiB deterministic synthetic file through
this interface without handing it to the in-memory encoder.

The 16 GiB QVRP wire grammar and the 4,096-entry manifest permit a larger
archive, but the existing implementation profile stops at 8 MiB of encoded
QVRP in both languages. The writer needs incremental QVRP/QVPL emission,
bounded RS fragment generation and a streamed carrier with authenticated
scratch and verified readback. The readers need a distinct, explicitly
selected resource profile covering candidate admission, RS work, encrypted
rollback storage, and output staging. Carrier limits and work admission apply
before reading payload or deriving a key. Test the creator and both readers in
all three custody modes before exposing a larger product capacity.

The current JS and Rust publication adapters admit a single output file. A
multi-entry creator depends on a complete multi-entry sink in both readers.
First validate every manifest name and collision before staging an entry. The
existing portable ASCII grammar excludes non-ASCII normalization collisions,
dot segments, absolute and device names; check every case-folded segment and
ancestor, including directory aliases. Publish a private directory containing
only regular files through a descriptor-relative atomic no-replace operation.
Retain no timestamps, ownership, ACLs or xattrs from the source. A one-file
publication loop cannot commit the directory as a unit. Include real failures
and cancellation before and after the directory commit and test orphan cleanup.

### Source measurement

On the pinned Node 26.14.0/OpenSSL 3.5.9 on arm64 APFS build 26B131, a
baseline producer wrote and synced a 1,073,741,824-byte synthetic file in
3.548 s. It read and hashed it twice in 2.162 s and 2.084 s. Its combined peak
RSS including generation was 216,875,008 bytes, and the file occupied
1,073,741,824 allocated bytes. Each 1 MiB block is SHAKE256 of the ASCII
string `QV-V31-SOURCE-BENCH-v1`, a zero byte and the big-endian 32-bit block
index, beginning at zero. The complete SHA3-512 is
`a15a4290e628c008b631ac9ae1f2737ccb1539debb08ab2caf338e84336c0f60d49c6a3f3686ced30b130f54f9ec13801659e90bf934382f7d41dc37906e1767`.

The retained implementation uses 64 KiB source reads and yields between reads.
Run `node scripts/benchmark-v31-creator-source.mjs /absolute/path/to/v3-posix.node`
with the pinned toolchain and a freshly built reader. In one run, the separate
scanner process took 2.418 s and 2.263 s, with peak RSS of 73,678,848 bytes,
including the runtime. The generated input occupied 1,076,887,552 bytes on
disk. It was deleted after the measurement. Neither pass emitted a capsule;
this measures the creator's source stage only. The product entry limit remains
2,000,000 bytes.

The payload writer must validate its provider, header and memory limit before
copying the DEK. Every subsequent allocation, including the private input
snapshot, belongs inside the same cleanup boundary as key derivation.

### Incremental payload encryption boundary

Both the bounded product encoder and a development-only producer can emit
the existing QVPL prefix, canonical header and encrypted records, in order.
Use the same KMAC derivation, AES-GCM operation, AAD, nonce schedule, size
checks and 16-byte tag as the buffered writer. Consume one owned copy of at
most 1 MiB of plaintext at a time and wipe it on every exit. Keep the wire
profile unchanged. A stream source supplies its exact length and a previously
retained SHA3-512 identity; verify the identity while encoding and reject a
changed source. A staging sink may receive tentative ciphertext before the
last source check. It must never publish those bytes. Return the framed
payload commitment only after complete input and successful writes. Read back
staged bytes against that commitment before building the cohort. Abort the
transaction on a sink, source or provider failure. A new archive attempt must
generate a fresh DEK and payload domain. The developer probe may measure this
primitive on synthetic source bytes; it does not create or release an archive.

The optional `--with-payload` benchmark checks each input chunk against the
public generator before using a fixed test-only key and domain. On the same
tuple it emitted a 1,073,767,146-byte QVPL frame in 8.406 s, including the file
sync. The parser reread the complete frame in 6.155 s and independently
calculated the pinned framed payload reference
`c3ea7b5db61a6f52a394cbf2362a2ac0a046ce8eaf603abe212f6fcc3e756b87362586a52bc4e76a24fcc1c16da58ead125cdc142d63446df2403c4bee84ba01`.
The producer/readback process peaked at 171,720,704 RSS bytes. Its unlinked
0600 ciphertext file used 1,089,474,560 allocated bytes and the public input
used 1,083,179,008 bytes. This is a primitive measurement with a public vector.
No QVRP, carrier, closure, recipient, reconstruction or archive release took
place. Full product recovery continues to use its existing representation cap.

### Striped QVFR creation boundary

The developer writer accepts a completely parsed QVPL and its independently
selected payload reference. Bound this probe to six outputs, 1 GiB + 1 MiB
of QVPL, 2 GiB total QVFR storage and 4 Gi conservative RS work units before
opening any store. Use the existing systematic matrix and polynomial
multiplication, 4,096-byte symbols and zero virtual tail. Process one output
fragment per pass over the same held QVPL. Recompute the entire input digest
on every pass, including bytes that do not contribute to a systematic column.
Only public generator coefficients may short-circuit arithmetic. Verify every
staged fragment against the bytes just emitted and retain a bounded 64 KiB
block-hash index for subsequent reads inside the transaction. Any mismatch,
short read/write, cancellation or failed cleanup fails the set. Keep every
store private and tentative; the product carrier assembly remains separate.

On this tuple the `--with-fragments` probe encoded and read back all three
536,887,332-byte QVFRs for the same 1,073,767,146-byte QVPL in 43.359 s.
Peak RSS of the process that performed QVPL creation and striped verification
was 178,716,672 bytes. The three unlinked scratch files occupied 540,020,736,
540,676,096 and 537,268,224 bytes on APFS. The benchmark pins each full
fragment commitment; small 2-of-3 and 3-of-5 sets also matched the existing
writer byte-for-byte. Every store is removed on exit. The optional
`--with-fragment-recovery` extends the probe by reconstructing the ciphertext
through the existing JS decoder for all three pairs and comparing the full
SHA3-512. Its higher work budget applies only to the developer measurement.

The remaining route from these primitives to a 1 GiB product starts with a
streamed private representation and carrier encoder. QVIC and QVCT/QVCS must
consume the verified fragment ranges without materializing a full inner
capsule, then check each actual delivery. At 2-of-3 the fragment is already
larger than the 512 MiB QVCS padding bucket. It needs the 1 GiB bucket plus
1,668 clear header bytes and 24 bytes per encrypted record. Today's packaged
readers admit at most 17 MiB per carrier; the JS input batch allows 64 MiB.
Rust source recovery additionally limits QVPL to 17 MiB and its CLI spools
share a 512 MiB memory budget. Both readers enforce the 8 MiB encoded QVRP
and 64 Mi-unit RS budgets. A successor profile must admit all coexisting
inputs and disk spools, authenticate rereads, enforce total work before
secret handling and publish the full output transactionally. Measure every
custody mode through both packaged readers before enabling creation.

### Stage 11 admission in the packaged reader

The ordinary reader admits at most 17 MiB of reconstructed QVPL and 8 MiB of
encoded QVRP. Once stage 10 supplies authenticated fragment headers, check
their declared QVPL lengths before requesting stage 11 secret work, constructing
an RS matrix or opening a reconstruction spool. The spool must receive the same
ceiling. Check the encrypted representation's authenticated length as soon as the
reconstructed payload header is available, before share reconstruction. A sealed
carrier hides the fragment header until the carrier has been authenticated.

### Explicit large recovery resource envelope

The single-entry restore and verify commands may select `"resourceProfile": "large"`
in their local configuration. This option changes resource admission
only. It carries no wire value, grants no new disclosure permission and does
not enable creation. Use descriptor-backed snapshots and encrypted file spools
for every selected input. Refuse an unknown profile or a multi-entry directory
request in this lane.

Before reading a passphrase or invoking a secret operation, admit one through
sixteen held carrier lengths (at least two for restore), each at most
1,073,768,068 bytes. Bound their sum by sixteen times that cap. The sum of the
supplied lengths bounds the reconstructed QVPL since each selected fragment
includes its zero-padded share of the frame. Limit both QVPL and QVRP to the
smaller of that sum and 1,100,000,000 bytes. An independent 1,000,000,000-byte
ceiling applies to the output entry.

Reserve a work budget from this public length bound and the submitted count.
Include the final partial stripe, the matrix cost and every extra fragment.
Enforce the exact authenticated charge again before performing RS work. The
9 MiB live-secret ceiling still applies. The JS large RS reader halves its
input range until both phases fit. During a fragment read, reserve the
decoded stripe, the QVPL output and spool assembly records, one range per
basis fragment, at most one extra fragment range and a range-sized snapshot
at the byte-source handoff. Reserve two full QVFR records for the AES-GCM
provider's plaintext and the spool's validated copy, even for a short read.
During QVPL staging the basis ranges and stripe remain live across the yield.
Reserve six output records for the yielded record, the spool input snapshot,
the assembly record, the two encryption input copies and the WebCrypto input
copy. Use the larger of the read and output bounds. The ordinary profile
keeps its existing full-record preflight. Source-backed tests cover all
extra rows in an 8-of-16 full set and enforce the actual 128 KiB read limit
on every fragment of a 12-of-13 full set with full-sized spool records.

Preflight the local scratch volume before reading secrets. Account for encrypted
fragment, QVPL and QVRP stores, 24-byte record overheads, and the temporary
final entry for restore. Read free space via Darwin `fstatfs` on the held
directory descriptor. The virtual `/dev/fd` pathname reports devfs capacity.
Keep the per-file and aggregate write limits and fail closed if another process
uses the space after admission.

A packaged, network-denied Darwin 27.2 arm64/APFS drill on 2026-12-10 recovered
a 37,748,736-byte encoded QVRP from audit QVCT files of 18,890,096 and
18,889,968 bytes. The ordinary reader refused the inputs, and the explicit
large reader recovered the expected SHA3-512 with a peak child RSS of
189,497,344 bytes. This sample covers a 2-of-3 transparent inventory with a
single entry. The 1,000,000,000-byte ceiling requires its own cold drills.

### Single-entry creator representation

Build a single-entry QVRP from the held source in bounded passes. Validate its
private metadata and 1,000,000,000-byte cap before reading the file. Compute
the domain-separated entry reference from the captured ranges, then form the
canonical manifest, 24-byte QVRP header and eight-byte entry-length prefix.
Only these small control bytes may be retained. Hash the complete encoded
stream and require the payload encryptor to reproduce that digest while
encrypting it. The representation view expires with its consumer. The creator
must revalidate the original descriptor and pathname before publication.

The `--with-representation` mode of the creator benchmark exercised a
1,000,000,000-byte generated entry on the same Darwin/APFS tuple. The source
occupied 1,007,681,536 bytes on disk. Its SHA3-512 matched an independent
Python hashlib computation over the published SHAKE fixture recipe. The
creator generated a 1,000,000,529-byte QVRP and parsed it back, encrypted it
into a 1,000,024,170-byte QVPL and reread its payload reference. Capture,
representation validation, encryption, sync and source revalidation took
32.589 s in this run. The final frame readback took 5.751 s. The unlinked
ciphertext file occupied 1,006,637,056 bytes and the worker peaked at
192,724,992 bytes RSS. These measurements stop before RS and carrier
assembly and do not qualify a delivered kit.

### Source-backed capsule controls

Assemble QVIC from a checked fragment range and the ordinary descriptor,
share and closure bytes. Expose it only inside a scoped callback after
checking the same joins as the recovery reader. The creator owns the small
control region and wipes it at scope exit. A transparent outer carrier adds
only its 16-byte QVCT header. Writing and verifying deliveries must use
bounded ranges and compare the complete readback before accepting the kit.

The transparent creator can assemble a tentative cohort by combining these
sources with the existing envelope, state, Shamir shares and Merkle tree.
The ordinary and streamed writers must use the same state and descriptor
builders. Tentative storage may hold QVPL and QVFR ciphertext only. Reparse
the complete QVPL reference before using it, and remove every fragment and
payload store after the consumer returns, including cancellation and refusal.

A 2-of-3 transparent inventory cohort was generated from the same
1,000,000,000-byte entry using this core entry point. A private harness wrote
the three capsule views as files and exported the cohort pin. The carriers
contained 500,026,737, 500,026,737 and 500,026,609 bytes. QVPL plus three
QVFR stores peaked at 2,500,069,618 logical bytes and used 2,529,837,056
allocated APFS bytes. The process, including synthetic source generation,
took 88.493 s and reached 240,877,568 bytes RSS. The separately measured
2,500,000-byte 3-of-5 cohort completed in 0.364 s with a 6,679,466-byte
scratch peak. Neither run exercises packaged creator publication.

### Opt-in transparent file delivery on APFS

For a streamed transparent carrier, create an empty 0600 file inside the
private locked namespace and unlink it before writing the share or any other
carrier byte. Check the complete staged digest, sync the descriptor, and use
Darwin `fclonefileat` to install the complete inode contents at a new name.
This operation requires both descriptors to refer to the same volume. Stage
each delivery on its own output volume. Treat `EEXIST` as a refusal and keep
the existing file. Confirm the delivered digest, parent identity, access
mode, and file and directory full sync before confirming delivery. A kill
before the clone can leave the existing empty scratch namespace; a kill
after it can also leave a complete delivered carrier. The JS creator
publishes each independently retained pin through the same unlinked-file
primitive after all capsule checks. An interruption during the JS pin write,
before publication, leaves an empty private namespace.

A separate packaged restore took the first and third carrier from the
full-size inventory cohort. On the qualified Darwin/APFS tuple, with network
and source-tree access denied, the child published exactly 1,000,000,000
bytes with the expected digest, confirmed full sync and complete cleanup.
It took 128.004 s and peaked at 233,259,008 bytes RSS.

On Darwin 27.2/APFS the creator signal drill delivered real SIGKILL and
SIGTERM during the first QVPL write, during the first QVFR write, after the
second of three carrier commits, and during the first pin write. A test-only
child synchronizes the parent signal on descriptor 3. It uses the normal
creator and filesystem adapter, while a fresh packaged `clean-orphan` removes
each empty namespace after SIGKILL. SIGTERM rolled back every incomplete
store. The four final carrier counts were respectively 0, 0, 2 and 3 for
both signals. Both pin directories were empty in all eight cases. This drill
used a 524,288-byte synthetic entry to target the commit boundaries.

### Source-backed sealed carrier

The creator retains the same QVSP prelude, common padding class, ML-KEM
recipient binding and per-record key/AAD contexts as the ordinary writer.
Read the inner capsule in at most 1 MiB ranges, generate the zero padding for
each record on demand, and keep ciphertext in private tentative storage.
Before a carrier can leave the creator, reparse its framing, decrypt the
staged records with the creation keys and compare each plaintext range to
the independently checked QVSP source, including every zero-padding byte.
No raw QVSP or inner capsule may be written to a named stage.

### Independent reader observations on a new transparent inventory kit

On local arm64 macOS APFS, the independently generated 2-of-3 inventory contained a single 1,000,000,000-byte synthetic entry. Fresh offline copies recovered from positions 0 and 2 and matched the independently computed full SHA3-512. Rust took 62.88 s and peaked at 19,595,264 bytes RSS. Packaged JS took 128.004 s and peaked at 233,259,008 bytes RSS. These measurements cover this exact geometry, carrier and platform. Filesystem read caching was not controlled. For a 37,748,189-byte entry the Rust verify and restore observations were 2.29 s / 18,628,608 bytes and 2.38 s / 18,530,304 bytes respectively.

Rust creator interruption tests on the smaller input covered QVPL generation, QVFR construction, after two published capsules and during the first pin. Both SIGKILL and SIGTERM were observed at all four boundaries. During crypto stages the unlinked descriptors left no visible capsules, pins or named stage. At the two-capsule boundary both published capsules survived. Rust writes the public pin bytes into a named mode-0600 `output.stage` inside a private directory. SIGKILL before the first pin link left three capsules and zero published pins and can leave a partial or complete public pin in that stage. The SIGTERM handler could complete the current pin before stopping. Each named SIGKILL remnant was removed by the normal cleanup command.

### Single-entry JS owner-key creator

The large owner-key creator accepts the initial 2-of-3 geometry and the same
explicit padding floors as the ordinary command. The three carriers share the
smallest permitted class that contains every inner capsule. Reserve one
extra encrypted store per carrier and up to 512 MiB padded plaintext per
carrier. Keep the source and all stores scoped through the prepublication
recovery of all three pairs and the full set. Re-export the protected backup
to its retention directory, read it back with the checked public reference,
and reopen the delivered carriers for all four checks. Publish the pins after
those checks. A qualified packaged cold run recovered the first and third
carriers after deleting the original 2,200,001-byte source, backup and
reference. The recovered entry matched byte for byte.

### Single-entry distinct-custodian creator

Admit exactly three distinct public recipients and 2-of-3 recovery. Budget
six sealed ciphertext stores, three for delivery and three for independent
recovery using a temporary key. Each pair and the full set recover the
source using the temporary copies of the same QVICs. Re-read the confirmed
physical releases and compare framing and SHA3-512 for every intended
recipient, then publish the pins. Retain public fingerprints in the
operator’s report. The creator has no custodian opening key and reports
`kitDelivered: true`, `kitComplete: false` and pending confirmation.

Independent cold Rust recovery of newly created 37,748,189-byte JS owner
and distinct-custodian entries opened the first and third of three
67,112,068-byte QVCS carriers with the retained keys. Source digests matched.
Owner recovery took 7.461 s at 22,511,616 bytes maximum RSS.
Distinct-custodian recovery took 4.457 s at 24,674,304 bytes maximum RSS.
Both used a fresh private home with network and repository reads denied.


### Packaged 1 GB transparent inventory and four-carrier creation

The packaged `create --profile QV-PERSONAL-TRANSPARENT-INVENTORY-v1`
created a new 2-of-3 cohort from 1,000,000,000 independently generated bytes
on Darwin/APFS. It ran in a fresh home with the original source tree and
network denied. Each of the three minimal pairs and the full set recovered
the expected source digest before issuance and again from the delivered
files. Both independently published pins were byte-identical. The five
output directories held three carriers and two pins. The creator took
1,331.82 s and reached 534,396,928 bytes maximum RSS. This run used the
reader built at `f821dcf`, before the pin writer began cloning from an unlinked file descriptor.
The earlier 2.50 GB scratch figure describes logical core writer stores.
The host free space delta during the packaged run included concurrent
smaller tests and cannot isolate the creator’s disk peak.

The single-entry creator also admits 2-of-4 and 3-of-4. Every minimal
subset and the full set are checked under the existing prepublication and
delivery rules. Owner and transparent creation check the delivered subsets.
Distinct custody checks throwaway-key copies of the same inner capsules
and compares each actual delivery. The initial transparent custody retains
its fixed 2-of-3 command. The transparent inventory and threshold profiles
accept explicit geometry. Larger counts require separate resource evidence.


### Larger personal quorums and key admission

The opt-in single-entry personal creator accepts the normal 2 ≤ t < n ≤ 16
geometry. The large reader accepts up to 16 externally protected opening
keys after its file-length and disk preflight. The ordinary three-key limit
is unchanged. Public admission bounds one operation to 16 files and 16 keys.
The passphrase pipe accepts exactly the admitted number of 65-byte records.
The recorded 4-of-7 distinct-custodian test recovered a physical set with
four independent backups and checked all 35 minimal subsets before delivery.
The 8-of-16 transparent inventory test covered 16 cyclic windows and the full
set before and after delivery, and a fresh reader recovered the last eight
positions. These geometry tests used 70,031 and 80,193-byte sources.


The creator releases its intermediate QVPL after all QVFRs pass their
commitment checks. Each sealed QVFR store is retired after the recipient
and any throwaway copies have completed encryption and plaintext readback.
Transparent carriers borrow their fragment until delivery. After all
carrier files are published, the creator closes every writer store before
opening the delivered files for their independent checks.


### Paired transparent 2-of-3 delivery at the entry limit

The packaged JS creator took 1,331.82 s to write and verify a 1,000,000,000-byte synthetic entry. Its largest resident set was 534,396,928 bytes. The standalone Rust reader restored that exact delivery from capsules 0 and 2 in 60.65 s, with a peak RSS of 20,758,528 bytes. The native Rust creator took 328.05 s with 31,031,296 bytes RSS. Its peak observed allocation across its own simultaneous scratch and visible outputs was 4,046,471,168 bytes. Packaged JS recovered that separate Rust delivery in 124.961 s with 232,488,960 bytes RSS. Both recoveries matched the independent source SHA3-512. Measurements used local APFS on the recorded macOS ARM64 tuple. A volume-wide change measured during concurrent small jobs is unsuitable as an allocation limit for an individual creator.

At 2,000,001 bytes per entry, JS and Rust checked all minimal quorums and
the full set for 2-of-3, 2-of-4 and 3-of-4. For Rust-produced owner,
distinct and transparent kits the JS reader recovered 48 selections. For
JS-produced owner, distinct and both personal transparent variants
(threshold and inventory), Rust recovered 64 selections. Each run used a new
destination, checked its length and source digest, and cleaned its output.
The JS producer run used the integration with clear public suite preflight;
the Rust consumer included the 16-key large adapter. Separately, a genuine
8-of-16 inventory had a 9,000,001-byte entry and fragments exceeding 1 MiB.
The packaged JS full-set restore took 4.230 s at 217,153,536 bytes peak RSS. Rust recovered the same full set in 1.919 s and the parity-only selection in 0.953 s; both outputs matched the independently recorded SHA3-512.

The qualified JS process-signal suite also interrupted the first QVCS
ciphertext write for both owner and independent custodian keys, the owner
protected-backup write, and distinct delivery immediately after the second
capsule commit. Both SIGTERM and SIGKILL were delivered at each boundary.
No carrier survived either interrupted first seal. The backup-write case
retained three complete carriers, an empty backup directory and no pins.
The distinct two-commit case retained two complete carriers in the specified
custodian directories and no pins. SIGTERM removed its unfinished stores.
The packaged orphan cleaner removed the empty private namespaces left after
SIGKILL. Together with the transparent cases, 16 process interruptions ran.

### Sealed owner measurement and mixed-generation recovery

On the same local APFS platform, the Rust creator at `7964a24` delivered a
2-of-3 sealed owner kit with a 1,000,000,000-byte entry. All three pairs and
the full set passed before and after delivery. Creation took 491.50 seconds,
with 32,833,536 bytes peak RSS and 4,188,041,216 bytes of simultaneously
observed allocated disk space. The standalone Rust reader recovered
coordinates 0 and 2 in 67.97 seconds, reached 23,822,336 bytes RSS and
matched the independent source SHA3-512. An attempted packaged JS restore
opened both carriers and stopped at the operator's disk reserve before
publication. This initial run established the full-size native owner round trip. The
subsequent full matrix below includes completed sealed cross-reader cases.

For portable large recovery, select capsules from the pinned generation.
Given an additional sealed carrier of another generation, the explicit
large Rust reader refuses the invocation during public header preflight.
The packaged JavaScript reader can exclude that position and continue when
the remaining inputs independently authenticate the required quorum.

## Physical 1 GB candidate measurements

Candidate `d916343e2d19` (JavaScript) and `b827c87666d3` (Rust). At 2026-12-10T23:42:50+00:00, 18/18 creator cases, 36/36 file publications and 8/8 pinned inventory audits had passed.

Each credited restoration installed a 1,000,000,000-byte file and independently read it back with the expected source SHA3-512. The transparent cases and the JavaScript sealed creator used one synthetic sequence. The Rust sealed creator used a second, independently generated sequence with its own expected digest.

Each operation cell reports elapsed seconds / maximum RSS in MiB / sampled peak allocated disk in GiB. A dash means its evidence is pending. Completed kits also require both cold readers and both auditors for the inventory profile.

| Creator | Custody or profile | Threshold | Creator (s / MiB / GiB) | JS cold (s / MiB / GiB) | Rust cold (s / MiB / GiB) | Complete |
|---|---|---|---:|---:|---:|---|
| JS | Ordinary transparent | 2/3 | 1266.6 / 495.5 / 3.28 | 125.8 / 204.1 / 2.82 | 62.1 / 21.9 / 1.88 | yes |
| JS | Transparent threshold | 2/3 | 1315.4 / 500.7 / 3.28 | 136.4 / 208.2 / 2.80 | 63.3 / 23.0 / 1.88 | yes |
| JS | Transparent threshold | 4/5 | 2199.2 / 508.8 / 3.05 | 157.2 / 207.0 / 2.80 | 65.2 / 23.1 / 1.92 | yes |
| JS | Transparent inventory | 2/3 | 1412.3 / 451.2 / 3.30 | 134.7 / 206.5 / 2.81 | 64.8 / 22.1 / 1.87 | yes |
| JS | Transparent inventory | 4/5 | 2336.5 / 471.2 / 3.05 | 171.1 / 226.0 / 2.81 | 69.9 / 23.1 / 1.93 | yes |
| JS | Sealed owner key | 2/3 | 1394.3 / 468.6 / 4.81 | 149.5 / 234.3 / 3.75 | 73.6 / 25.2 / 1.88 | yes |
| JS | Sealed owner key | 4/5 | 2356.7 / 445.0 / 4.32 | 192.8 / 230.1 / 3.75 | 91.2 / 25.7 / 1.90 | yes |
| JS | Sealed distinct custodians | 2/3 | 806.9 / 484.1 / 6.35 | 148.3 / 247.9 / 3.75 | 77.6 / 25.8 / 1.88 | yes |
| JS | Sealed distinct custodians | 4/5 | 1281.8 / 514.0 / 5.64 | 198.0 / 241.0 / 3.75 | 80.5 / 24.9 / 1.90 | yes |
| Rust | Ordinary transparent | 2/3 | 481.8 / 29.4 / 3.77 | 132.4 / 221.0 / 2.81 | 63.8 / 23.0 / 1.88 | yes |
| Rust | Transparent threshold | 2/3 | 485.7 / 27.5 / 3.76 | 136.1 / 202.9 / 2.81 | 64.5 / 19.2 / 1.87 | yes |
| Rust | Transparent threshold | 4/5 | 773.5 / 30.2 / 3.34 | 172.0 / 215.3 / 2.80 | 70.1 / 23.0 / 1.92 | yes |
| Rust | Transparent inventory | 2/3 | 518.8 / 30.6 / 3.78 | 140.5 / 210.8 / 2.80 | 74.0 / 24.0 / 1.89 | yes |
| Rust | Transparent inventory | 4/5 | 802.6 / 31.3 / 3.33 | 174.0 / 217.9 / 2.81 | 70.5 / 23.8 / 1.92 | yes |
| Rust | Sealed owner key | 2/3 | 547.2 / 31.1 / 3.89 | 145.8 / 235.9 / 3.74 | 75.4 / 24.2 / 1.89 | yes |
| Rust | Sealed owner key | 4/5 | 836.9 / 30.4 / 3.46 | 206.3 / 246.1 / 3.75 | 88.5 / 28.9 / 1.90 | yes |
| Rust | Sealed distinct custodians | 2/3 | 294.5 / 30.0 / 5.45 | 152.7 / 235.5 / 3.73 | 75.1 / 24.7 / 1.88 | yes |
| Rust | Sealed distinct custodians | 4/5 | 441.2 / 29.7 / 4.79 | 212.6 / 247.3 / 3.74 | 81.3 / 28.3 / 1.89 | yes |

The lowest sampled free space across credited operations was 43.16 GiB on the shared APFS volume. The reserve was 15 GiB.

| Keyless inventory audit | Pinned checks | Elapsed range (s) | Peak RSS (MiB) | Peak sampled allocation (GiB) |
|---|---:|---:|---:|---:|
| JS keyless audit | 4/4 | 20.8–23.9 | 233.8 | 0.00 |
| Rust keyless audit | 4/4 | 6.3–9.2 | 7.0 | 0.00 |

## Regression investigation thresholds

For a repeat on the same host under comparable concurrent load, investigate a peak above the limit for that role. Each limit uses 125% of the maximum observed across the complete series, rounded upward to 16 MiB for RSS and 0.5 GiB for sampled disk allocation. Acceptance decisions and runtime admission use their independent criteria.

| Role | Completed observations | RSS investigation threshold (MiB) | Sampled disk investigation threshold (GiB) |
|---|---:|---:|---:|
| JS creator | 9 | 656 | 8.0 |
| JS cold reader | 18 | 320 | 5.0 |
| JS keyless audit | 4 | 304 | 0.0 |
| Rust creator | 9 | 48 | 7.0 |
| Rust cold reader | 18 | 48 | 2.5 |
| Rust keyless audit | 4 | 16 | 0.0 |

Elapsed time includes concurrent workloads. RSS is process-local. Disk allocation is sampled by inode and APFS clones may share storage. A sampled zero records no observed allocated blocks. Free-space minima reflect all workloads on the volume. Each restore uses a fresh process and destination. OS file cache state is uncontrolled. The measurement host uses the qualified macOS/arm64 APFS configuration. Long-term custody and production qualification remain outside these measurements.

### Rust creator signal coverage on the measured binaries

Each of eight observable creation and delivery boundaries was interrupted once with SIGTERM and once with SIGKILL. In all eight SIGTERM cases the command returned a cancellation and an incomplete kit. The eight SIGKILL processes ended before emitting a result. Two kills left a named output stage, one containing 240 bytes of public pin data and one containing a 198-byte protected owner backup. Both files had mode 0600 within a mode-0700 staging directory. The packaged orphan cleaner removed both. Readback confirmed unchanged sizes and digests for previously committed carriers. SIGTERM could complete the first pin or the protected backup without completing the second pin or the backup key reference. These observations concern process interruption on the measured APFS host.
