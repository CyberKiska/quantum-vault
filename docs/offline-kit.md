# V3 offline kit and recovery

The self-contained `qv` launcher operates on V3 archives. This is release candidate
3.1.0-rc.3. It has had no independent security audit, and its tests use synthetic
data. Default creation
supports one file of at most 2,000,000 bytes, with two shares and two fragments required
out of three capsules (or any threshold t of n capsules, 2 <= t < n <= 16, when requested),
sealed either to one explicitly supplied owner ML-KEM-1024 key,
to one distinct custodian key per capsule, or, as the explicit second choice, not sealed
at all (see [Custody modes](#custody-modes)).

## Choosing a reader

| Archive and operation | JavaScript | Rust |
| --- | --- | --- |
| Create a V3 kit, provision a key, rotate a capsule or reshare | Built `qv` on macOS arm64 (any OS build) with local APFS | `qvault-cli provision-key`, `create`, `rotate`, `reshare` or `check-reshare` with the same configuration, on the same platform |
| Inspect, verify or restore a V3 kit | Built `qv inspect`, `verify` or `restore` | Unix `qvault-cli inspect`, `verify` or `restore` |
| Restore a predecessor QVqcont-7 archive | Historical `qv restore` | Historical `qvault-cli restore` |

Both readers use the independently retained cohort pin. Default kits restore one file. Named multi-entry kits restore the complete authenticated tree into a new directory. Use the separately preserved tools below for predecessor archives.

Ordinary recovery admits at most 17 MiB per capsule and 64 MiB in total.
Each opened regular file within the per-file limit counts once per supplied position,
including repeated paths, hard links and unrecognized headers. Unreadable files and
oversized files contribute no bytes and cannot supply a share. Large recovery uses
its own admission rules.

### Recovering a historical archive

Keep the original shards, lifecycle bundle and detached evidence together.
Work on a disposable copy and choose a new, empty output directory. Retain a
trusted signer key independently when the original policy requires one.
Use the historical [JavaScript CLI and command reference](https://github.com/CyberKiska/quantum-vault/blob/485a51388d0d26ee6cae9cd4785753a12eee9d32/docs/cli.md)
or [Rust CLI and command reference](https://github.com/CyberKiska/qv-rs/blob/05a30136dc59e822b96e0e87ab9f198f4e0fd81e/USAGE.md),
with that revision's toolchain and locked dependencies. Run `restore --dry-run`
first, then restore and compare the recovered file against a separately known
original or digest when available. A historical signature covers the archive
state that was signed. Creating a fresh V3 kit produces a new cohort and pin.

## What recovery depends on

For a named threshold profile, retain at least the threshold recorded for that cohort, its exact independent profile and cohort pin, and a compatible reader. A 3-of-4 kit needs three distinct capsules. Preserve independent backup domains for each coordinate.

For a default 2-of-3 kit, retain at least two intact capsules, an independently held copy of the canonical
`RecoveryIntent` (the cohort pin), and a reader on a supported machine. Creation
exports two pin copies. An owner-key kit also needs the owner's encrypted PKCS#8
key backup, its backup secret and the public key reference written beside it.
Distinct-custodian recovery needs that material for two of the three recipients,
or capsules resealed by them for the recovering recipient. Transparent kits require
only the capsules, pin and reader.

In the default owner-key kit, a single capsule supplies fewer shares and fragments than
recovery requires. The carrier exposes its suite and padded size. Loss of the owner key
blocks every opening. Anyone who obtains its backup, its secret and two capsules can
recover the archive. In
custodian-key mode each custodian is responsible for their own key, secret and reference,
and losing one key costs one capsule.

## Retain before declaring a kit complete

Keep the following independently of the original machine and its catalog:

- At least the cohort threshold of distinct intact capsules from this distribution. Retaining every issued capsule adds redundancy. A 3-of-4 cohort needs three distinct coordinates.
- Two separately held copies of the exported canonical `RecoveryIntent`. Losing
  every copy blocks this anchored route even when enough capsules survive.
- For sealed kits, the encrypted PKCS#8 key backup, the public key reference supplied at
  provisioning, and the independently retained backup secret. Keep these away
  from the capsules, and keep the secret away from the key backup.
- The complete offline reader directory and these instructions, with its identity
  recorded through the owner's independent software-retention process.

Do not send the common pin, key backup, inventory, or reader identity beside each
recipient's sealed capsule. Fresh UUID filenames reveal no private source name.
Readback and acknowledgement establish local observations; they do not prove
separate media, durable custody, recipient delivery, anonymity, or future survival.
For owner-key and transparent creation, the creator reopens the delivered
capsules and checks the complete set with a discard sink. It checks all minimum quorums
when there are at most 35, and deterministic cyclic windows above that limit. Consult `deliveryCheck` for the individual results. In distinct-custodian
mode the creator checks reconstruction with throwaway-key copies, then verifies
the framing and bytes of the delivered capsules. Each custodian must confirm
their own opening key. Until then the result reports a pending custodian confirmation. A later cold restore tests the actual retained media and keys.
Preserve the old kit until the replacement passes readback and cold recovery.
Select the new pin explicitly. Adoption does not revoke an old valid kit.

## Backup secret

The key backup is protected by a generated 256-bit secret, not by a password.
It is exactly 64 lowercase hexadecimal characters: the output of
`/absolute/reader/node -p "require('node:crypto').randomBytes(32).toString('hex')"`
(the reader's own CSPRNG; any equivalent `openssl rand -hex 32` also works). Anything else, including a human-chosen
passphrase of any length, is refused before key work. PBKDF2 is not memory-hard,
so a guessable password would make the backup far weaker than the ML-KEM-1024 and
AES-256 protection of the capsules it opens. The format can be checked; the
randomness cannot, so generate the value and never invent it. QV neither
generates nor stores it. Record it on independent offline media.

A local password manager or supervisor can send one secret plus LF per key through
an anonymous pipe on **fd 3**, then close the pipe. With fd 3 absent, the launcher
prompts on the controlling terminal with echo disabled. Enter one secret per line,
in key order, within 30 seconds. A malformed record, ordinary file, named pipe or
unavailable terminal fails the command. Keep secrets out of arguments, environment,
configuration files and shell history.

## Size limit

Default creation accepts a single entry of up to 2,000,000 bytes in each custody
mode. At 2,000,001 bytes it reports `input-unusable` for `source` before
publishing any kit files.

For a default single-entry kit, the packaged JS reader accepts one to sixteen
capsule paths for verify and two to sixteen for restore. It charges each admitted
file at its initial size, up to 17 MiB each and 64 MiB in total. Repeated paths
and hard links count separately before duplicate detection. Files that fail to
open and files over the individual limit do not enter this budget. The encoded
representation limit is 8 MiB, including the manifest and framing. The
genuine maximum-size test has an 8,388,062-byte entry and 16,779,268-byte
sealed capsules. A pair suffices with the matching backup, secret and pin.

Single-entry `restore` and `verify` accept the optional configuration member
`"resourceProfile": "large"`. It selects descriptor-backed inputs and encrypted
disk scratch. This profile admits up to 1,073,768,068 bytes per
carrier, 1,100,000,000 bytes per encoded QVPL or QVRP and 1,000,000,000 bytes
per output entry. Free space and the stage 11 memory and work budgets also
limit each attempt.

The same resource option selects source-backed creation for a single entry.
The owner, distinct-custodian and named transparent threshold/inventory
profiles accept `2 ≤ threshold < capsule count ≤ 16`. The plain
transparent command retains its default 2-of-3 geometry. The source cap is
1,000,000,000 bytes. The creator reserves space for temporary ciphertext,
complete carriers, pins and recovery scratch before opening the backup.

The creator checks every threshold-size subset when there are at most 35.
Larger sets use a deterministic covering of cyclic windows. It also checks
the full set. Owner mode checks again with the delivered protected backup
and reports its SHA3-512 on success. Distinct custody requires one public
key and one private delivery directory for every recipient. The creator
checks ephemeral-key copies of the same inner capsules and confirms the
framing and complete ciphertext of the delivered files. Each custodian
can confirm opening with their own key. Multi-entry directories keep their
ordinary creation and extraction bounds.

In the default profile, if any admitted file exceeds 1,050,268 bytes, the reader holds the input
descriptors and checks the SHA3-512 of each block it rereads. During
reconstruction it stores authenticated ciphertext in private temporary files.
It unlinks each one before writing ciphertext; the spool key lives in the
process. Restore places scratch beside the destination. Verify uses the
macOS per-user temporary directory. Both require space for encrypted scratch,
bounded to 64 MiB per operation in the default profile, plus space for the final entry on restore.
The existing small-kit path keeps its rollback storage in memory.
For the file-backed path, an ambiguous error from the pinned provider while
decrypting a record stops the current selection. Select an intact pair and
run the command again. In ordinary recovery, a directly malformed inner
header in a transparent spare or an unmatched recipient key can be excluded
individually. A transparent fragment or Merkle digest failure stops the
selection even if you supplied enough other capsules. Retry with an intact
quorum and the same independent pin.

The launcher gives restore and verify a 64 MiB V8 old-generation limit and
2 MiB semi-spaces. The OS also counts native crypto, file I/O and other
allocations in the process peak RSS.

[Measurement and streaming design](adr/2026-12-05-bounded-streaming-creation.md)

## Custody modes

The default kits in this table use a two-of-three threshold. Keep the pin, reader and any opening key, secret and reference separately. Select the custody mode explicitly.

| Mode | Command | Opening keys | If a key is lost or compromised |
| --- | --- | --- | --- |
| Owner key | `create` | one key opens every capsule | Lost: every capsule is lost. Compromised: every capsule becomes readable at once |
| Custodian keys | `create --custody distinct-custodian` | exactly one distinct key per capsule | Lost: one capsule. Compromised: one capsule can be opened, exposing its inner metadata, share and fragment. Default recovery still requires two distinct coordinates |
| Transparent | `create --custody transparent` | no recipient opening key | Each capsule exposes one recovery share. Any two capsule files recover the archive, so protection is custody of the files alone |

Transparent mode is a deliberate disclosure choice, not a fallback: each capsule is a public
QVCT carrier of its inner capsule, so everything except the encrypted payload (the descriptors,
share and fragment) is readable, and the archive commits the transparent audit profile. Fewer
than two valid capsules do not provide enough shares to reconstruct the recovery secret;
confidentiality also depends on the symmetric primitives and custody of other copies. Nobody
needs a recipient key or an additional secret to combine two of them. The creator generates
a random DEK and a separate random recovery secret; the latter is split across the capsules.
This mode uses no public-key algorithm, so a failure of ML-KEM cannot
affect it. Choose it only when the files are held by custodians you trust with exactly that, or
when the aim is an auditable archive rather than a private one.

In custodian mode each custodian runs `provision-key` on their own machine and keeps the
protected key, its secret and its reference. They hand the creator only the **public**
key, `<keyBackupOutput>.public-key.der`, a standard SubjectPublicKeyInfo of the
ML-KEM-1024 key (RFC 9935, 1,590 bytes; `openssl pkey -pubout -outform DER` writes the
same bytes). The creator holds no custodian opening key or backup secret, though it temporarily handles
the archive's DEK and recovery secret during creation. A repeated key is refused
before anything is written, because it would let one custodian open two capsules.

Two custodians recover together by supplying both keys and both secrets in one
invocation (see `restore`). One custodian cannot recover, with or without the pin and
the other capsules. Each custodian can confirm that their key opens their capsule with
`verify`, on that one capsule: the capsule reports `opened`, and `recoverable` is
`false` because one capsule is below the threshold. A key that fails to open its capsule
is `locked-or-corrupt`; a wrong key and damage are deliberately not distinguished.

Keep the successful `keyBackupSha3_512` value on independently retained media. Before using that encrypted backup, compare `openssl dgst -sha3-512 BACKUP` with the retained value. Each fresh encryption of the same key produces its own digest. The public key fingerprint identifies the recipient.

`provision-key` prints the key's **fingerprint**, eight groups of four hexadecimal digits
taken from its public key reference, and custodian creation prints the fingerprint of every
capsule's key. Before handing out any capsule, compare each fingerprint with its custodian over
a separate channel; a substituted public key would otherwise seal a capsule to the wrong person.
Custodian creation reports `kitDelivered` when its own checks pass, `kitComplete: false` and
`custodianConfirmation: "pending"`: the creator cannot open any capsule, so the kit is
complete only when each custodian has run `verify` on their own capsule and seen `opened`.
`verify` on one capsule exits with status 1, because one capsule is below the threshold;
`inputs: ["opened"]` is the confirmation.

### Recovering with custodians

The recommended recovery needs no custodian to hand over a secret. The person recovering
runs `provision-key` for a fresh key and gives its `.public-key.der` file (and fingerprint)
to two custodians. A reseal gives the holder of that key your capsule. Before you run
`rotate`, confirm the request with the person over a channel other than the one the key
arrived on, and compare the `newKeyFingerprint` that `rotate` prints with the fingerprint
their `provision-key` printed. Do not reseal to a key whose fingerprint you have not
compared. Each custodian runs `rotate` on their own capsule with the pin and that public
key, and returns the new capsule. The person recovering then runs `restore` alone with the
two returned capsules and their own key. Each returned capsule is a second carrier of the
same inner capsule, so the originals stay valid. Bringing two custodians' key backups and
secrets into one `restore` invocation also works, but only as the fallback for a custodian
who cannot run the reader.

Reseal (`provision-key` on the recovering side, `rotate` on each custodian's side) runs on
any supported macOS arm64 build.

## Private entry metadata

The archive stores the recovered file's name and media type inside the encrypted payload,
never in a capsule's clear framing, and recovery never prints them (the output path is always
the one you gave). Without a choice, creation uses the fixed values `recovered.bin` and
`application/octet-stream`, which say nothing about the source, and the result reports
`privateMetadata: "minimal-default"`. To keep something else, give **both** `logicalName`
and `mediaType` in the creation configuration; the result then reports
`privateMetadata: "operator-chosen"` and never repeats the values. `logicalName` follows the
representation path profile (portable ASCII segments separated by `/`, no leading dot,
whitespace, trailing dot or device names, at most 1,024 bytes); `mediaType` is a lowercase
`type/subtype` of at most 127 bytes, or `null` to record none. An invalid pair, or one member
alone, is `invalid-configuration` before any key or file is touched. A name you choose is
metadata that anyone who can decrypt the payload can read, so choose it as you would a file
name you were prepared to hand to a custodian who opens the archive.

## Protected-key path

The backup is produced and read by the reader's own Node 26.14.0 / OpenSSL 3.5.9;
no other tool is needed. It is a standard RFC 5958 EncryptedPrivateKeyInfo with
RFC 8018 PBES2: PBKDF2-HMAC-SHA256 (16-byte salt, 2,048 iterations) and AES-256-CBC
over the seed-only RFC 9935 private-key choice. The encoding is exactly 198 bytes
and is the only one accepted; fixed parameters and length are checked before any
decryption, and the key type and seed are checked after it. This is an existing
standard format, not a QV password container. The iteration count is not a
security parameter: the secret is a generated 256-bit value, which PBKDF2 neither
strengthens nor needs. CBC packaging is not an AEAD integrity claim: import must
also pass the exact key wrapper, public-reference and randomized pairwise checks;
capsule authentication and the independent cohort pin remain mandatory.

Import and export run in the reader's process. The key and the secret never appear
in an argument, the environment or a file, and an export is checked against the
closed profile and re-imported under the same secret before it is released.

Independence check, not a product path: any OpenSSL 3.5 or later decrypts the
backup with the secret on fd 3, for example
`openssl pkcs8 -inform DER -outform DER -passin fd:3 -provider default -propquery provider=default -provparam ml-kem.output_formats=seed-only < key.p8`,
which prints the 86-byte seed-only private key.

`/absolute/reader/qv provision-key /absolute/config.json` creates a new opening key. The
64-byte FIPS 203 seed comes from the runtime's random-bytes operation and is
expanded and checked in memory. Only the protected export, the public key
reference and the public key are written, each as a new file, and the key counts as provisioned only
after the written bytes reopen under the secret. Provisioning is always an
explicit step and never a side effect of archive creation. Configuration:

- `keyBackupOutput`: new protected key path in a private directory. The reference
  is written beside it as `<keyBackupOutput>.public-ref.json` and the public key as
  `<keyBackupOutput>.public-key.der`. The key counts as provisioned only when the
  written public key is the one the reference names.

The seed-only 86-byte RFC 5958/9935 DER object is **unprotected**. It exists only
in process memory. It is never a
disk interchange file or kit member in this workflow. The export is re-imported
before ciphertext is released, then the kit reimports the bytes actually written. There is no key directory scan, provider fallback, network
lookup or rescue mode.

Sources: [RFC 5958, August 2010](https://www.rfc-editor.org/rfc/rfc5958.txt),
[RFC 8018, January 2017](https://www.rfc-editor.org/rfc/rfc8018.html),
[RFC 9935, March 2026](https://www.rfc-editor.org/rfc/rfc9935.html),
[FIPS 203, August 2024](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf),
[OpenSSL 3.5 pkcs8](https://docs.openssl.org/3.5/man1/openssl-pkcs8/),
[OpenSSL 3.5 ML-KEM configuration](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/).
These standards and tests do not prove composition security or FIPS module validation.

## Build and use without a network

Use the exact Node 26.14.0 / OpenSSL 3.5.9 executable. With existing locked build
dependencies, run `node scripts/build-offline-reader.mjs /absolute/new-reader`.
The macOS arm64 builder copies Node and builds the reader and the native file adapter;
it needs no OpenSSL files from the host. No download
or package install occurs. Retain the entire
result. The checksum inventory detects accidental changes; it is not a software
trust root or an approval signature. A failed build leaves an incomplete directory.

Start every command through the launcher, `/absolute/reader/qv <command> <config>`.
It clears the inherited environment before the bundled runtime starts, so a variable such as
`NODE_OPTIONS` cannot run code ahead of the reader's own checks; arguments and fd 3 pass
through to the reader. The launcher also disables core dumps.

`qv --help` lists commands, required fields and the three custody modes. `qv create`
defaults to `--custody owner-key`. The explicit selectors are `--custody distinct-custodian`
and `--custody transparent`.

`qv version` reports the product version, observed Node/OpenSSL versions, platform,
architecture, OS build and environment classification. It verifies the listed files
and reports the lowercase SHA3-512 of the exact canonical `reader-manifest.json`
bytes in `readerManifestSha3_512`. Compare that digest with an independently
retained copy. The manifest also records the compiler identity, target and SDK that built
`posix.node`. Any Xcode version can build the adapter. The same manifest can be checked on any macOS arm64 build.

`/absolute/reader/qv probe` checks the exact runtime,
provider plan and native adapter load. Creation also checks
every reader file against its retained checksum inventory and runs a fresh probe.
The supported platform is macOS on arm64, any OS build, with every input and
output on local APFS (`src/core/cli/lib/platform-tuples.js`). Every command
runs on it, and every result carries `environment: "qualified"`. Linux, Intel
Macs, other runtimes and non-APFS volumes are unsupported and stop with
`unsupported-environment`. A retained reader is not a long-term recovery
guarantee by itself: keep the source revision that built it as well.

Each data command takes one configuration file of canonical RFC 8785 JSON (no
whitespace, duplicate or unknown fields), at most 16,384 bytes. Every path is
absolute, normalized, and has no symlink component. All inputs and output parents
must be on local APFS. Output parents must already exist, owned by the process
user, with mode 0700 and no extended ACL entries. Staging directories and files
are checked through held descriptors for ownership, mode and an empty extended
ACL before sensitive writes. Inherited ACL grants are rejected; the adapter does
not rewrite directory permissions. Output files must not exist.

| Command | Needs the secret | Writes |
| --- | --- | --- |
| `version`, `probe` | no | nothing |
| `inspect` | no | nothing |
| `clean-orphan` | no | nothing; removes one crashed publication's staging |
| `provision-key` | yes | protected key, its public reference and its public key |
| `create` | yes | three capsules (or `capsuleCount`), protected key, reference, two pins |
| `create --custody distinct-custodian` | no | one capsule per custodian, two pins |
| `create --custody transparent` | no | three transparent capsules, two pins |
| `rotate` | yes, the old key's | one new capsule |
| `verify` | yes, one per key | nothing |
| `restore` | yes, one per key | one recovered file |

`create` fields:

- `source`: original input file, at most 2,000,000 bytes.
- `keyBackup`: explicitly selected encrypted key backup.
- `keyRef`: the file containing the canonical typed `public-key` reference for that key.
  A read-back copy is exported beside the protected key as `<keyBackupOutput>.public-ref.json`.
- `capsuleDirectory`: private output directory for the capsules, each an independent UUID file.
- `keyBackupOutput`: new protected-key export path in a separate directory.
- `pinOutputs`: two new independent pin paths, each in a separate directory.
- `acknowledgeIndependentRetention`: `true` only after arranging separate key,
  redundant pin and offline-reader retention. This acknowledges a plan, not proof
  of physical custody. The same-owner-key concentration applies to this lane.
- `logicalName` and `mediaType` (optional, together): the archive's private entry
  metadata; see [Private entry metadata](#private-entry-metadata).
- `paddingFloorClassId` (optional): padding class 1, 2 or 3 (64 KiB, 256 KiB or 1 MiB of
  padded plaintext). Every capsule is padded to at least that class, so archives of different
  sizes up to that class produce capsules of one size. Without it, every capsule takes the
  smallest class that holds the largest of them. See
  [What the carrier size discloses](#what-the-carrier-size-discloses).
- `capsuleCount` and `threshold` (optional, together): a kit of `capsuleCount` capsules of which
  any `threshold` recover, with 2 <= `threshold` < `capsuleCount` <= 16. Without them the kit
  is 2-of-3. The creator recovers every minimal subset before publication when there are at most
  35 of them, and otherwise the `capsuleCount` cyclic windows of consecutive positions; the result
  reports which cover it used.

`create --custody distinct-custodian` fields:

- `source`: original input file, at most 2,000,000 bytes.
- `publicKeys`: one path per custodian public key (`*.public-key.der`), three by default. Capsule
  *i* is sealed to key *i*; each result output names, by key-reference digest and
  fingerprint, which key its capsule belongs to. Keys must be canonical, and no key may repeat.
- `capsuleDirectories`: one separate directory per custodian, in key order,
  such as each custodian's own medium. Capsule *i* is written to directory *i* under a fresh
  UUID name, so no directory receives a sibling capsule or a pin.
- `threshold` (optional): how many custodians recover, with 2 <= `threshold` < the number of
  keys <= 16. Without it there must be exactly three keys, and any two recover.
- `pinOutputs`, `acknowledgeIndependentRetention`, the optional `logicalName` and
  `mediaType` pair and the optional `paddingFloorClassId`: as for `create`.

A restore takes at most three keys. For a custodian threshold above three, the custodians
first `rotate` their capsules to one restorer's key, and the restore then uses that key.

The creator cannot open what it delivers, so it checks differently: before anything is
written it seals the same inner capsules to a throwaway key that is never stored or
delivered and recovers from every minimal subset (or, beyond 35 of them, from each cyclic
window) and from the full set; then it reads each written
capsule back and requires a sealed capsule byte-identical to what it produced. The
result reports `custodyMode: custodian-keys`, `reconstructionCheck` and `readback`;
only a kit that passes all of it is complete.

For several files, use `qv create --profile QV-PERSONAL-MULTI-ENTRY-v1
--custody MODE /absolute/config.json` (one line, with `MODE` set to
`owner-key`, `distinct-custodian` or `transparent`). Omitting `--custody MODE`
selects owner-key custody. Start from that custody mode's configuration.
Replace `source` with `sources`, an array of 2–16 objects each containing
exactly `source` (an absolute regular-file path), `logicalName` and `mediaType`.
Use `null` if the media type is private or unknown. For example:

```json
[{"logicalName":"documents/note.txt","mediaType":"text/plain","source":"/private/archive/note.txt"},{"logicalName":"empty.bin","mediaType":null,"source":"/private/archive/empty.bin"}]
```

The aggregate source limit is 2,000,000 bytes. The creator sorts the private
logical names and rejects duplicate sources, ambiguous names and directory
aliases. Explicit paths must use the existing portable ASCII grammar. Send
the whole archive through the normal recovery commands with the independent
pin and the keys needed for its custody mode. To restore the tree set
`outputMode` to `directory` and supply a new directory pathname as `output`.
Only file contents, names and the selected media types enter the private
manifest. Timestamps, owner/group, xattrs and ACLs from the inputs are omitted.

For a personal transparent threshold archive, run
`qv create --profile QV-PERSONAL-TRANSPARENT-THRESHOLD-v1 /absolute/config.json`.
Supply the canonical fields `source`, `capsuleDirectories` (one distinct
existing private directory per capsule, three to sixteen), `threshold` (at least 2 and
below the number of directories), `pinOutputs` (two paths in
separate directories) and `acknowledgeIndependentRetention: true`. The same
optional private entry name and media type apply. Do not supply keys or a
shared capsule directory. Keep each share and its backups in custody that
prevents any single compromise from obtaining the threshold. The pin names
the exact profile and cohort. Select distinct QVCT inputs; any `threshold` of
them restore via the ordinary verify and restore commands. A prior reader that does not recognize
this profile will refuse its pin. Retain the appropriate reader with the kit.

For an auditable variant of the same kit, run
`qv create --profile QV-PERSONAL-TRANSPARENT-INVENTORY-v1 /absolute/config.json`
with the same fields. Each capsule then also lists the Merkle leaf hash of
every capsule in the cohort. A reader checks the list against the pinned
cohort root before trusting it, so one authentic capsule can tell which other
files belong to the same archive and which capsule indices are missing,
without a key and without recovering anything (see `audit` below). Every transparent capsule
already names its cohort, so the list links no siblings that one capsule
did not already link; where a capsule must not identify its archive, use
sealed custody instead. The list does not show that a missing capsule still
exists or is intact. An inventory archive cannot be reshared.

`create --custody transparent` fields: `source`, `capsuleDirectory`, `pinOutputs`,
`acknowledgeIndependentRetention` and the optional `logicalName` and `mediaType` pair, as for
`create`, and nothing else: no recipient key, key reference or backup secret is supplied. The creator needs no recipient key to
check its work, so it recovers from the capsules in memory before writing anything, reads each
written file back (a transparent capsule, byte-identical), and then recovers from every pair of
the written files and from all three. The result reports `custodyMode: transparent`,
`disclosure: complete-inner-capsule-public` and `deliveryCheck`.

`rotate` fields (a custodian moves their own capsule to a new key):

- `capsule`: the capsule to rotate, read only; it stays valid until its owner discards it.
- `intent`: the pin. The capsule must belong to the pinned cohort, or nothing is written.
- `keyBackup` and `keyRef`: the key that currently opens the capsule; its secret on fd 3 or the terminal.
- `newPublicKey`: the new custodian's `*.public-key.der`. It must be canonical and differ
  from the current key.
- `output`: one new destination for the new carrier; an existing file is never replaced.

Rotation accepts an ordinary sealed capsule with a cohort-only pin. The launcher refuses
rotation for a pin that also names an archive-state profile. It opens the old carrier with
the old key and seals the same authenticated inner
capsule to the new key. The archive, state and cohort do not change, so the old pin, the
other capsules and the old carrier keep working: recovery counts the old and the new carrier
once (`duplicate`). The result reports `rotated`, the publication outcome and a readback
(framed as a sealed capsule, byte-identical to what was produced, old carrier unchanged).
Rotation cannot recall the old carrier, its key or any copy of it: a compromised old key
still opens every copy of the old carrier, and a lost old key with no other route cannot be
rotated away from. A sealed carrier does not show which key it was sealed to, so whether the
new key is already used by another capsule of the kit stays the operator's responsibility.

`restore` fields:

- `capsules`: two to sixteen explicit capsule paths (the largest kit, or an old copy and its
  resealed replacement together for a smaller one); no directory discovery.
- `intent`: one independently retained pin path, never selected from a capsule.
- `keyBackup` and `keyRef`: paths to the retained encrypted key and public-reference file,
  or, for custodian keys, two parallel lists (one entry per custodian present). Ordinary
  recovery reads up to three keys. The explicit large profile reads up to sixteen keys
  after input and disk admission, with at most 16 × 16 key/carrier trials. Supply one secret per key, each as 64 lowercase hexadecimal characters and one
  LF, in the order of the keys. A key that does not open fails the whole attempt, so retry
  without it; the same key twice is refused. For a transparent kit give empty lists
  (`"keyBackup": []`, `"keyRef": []`): nothing is read from fd 3, and sealed capsules supplied
  without a key are simply `locked-or-corrupt`.
- `output`: one explicit new destination; authenticated entry names never select it.
- `acknowledgeUnqualifiedEnvironment` (optional boolean, also accepted by `verify`,
  `inspect` and `clean-orphan`): accepted for older configurations and ignored.

`verify` takes the `restore` fields without `output`, and accepts one to sixteen capsules. It
performs the complete authenticated recovery into a sink that keeps nothing and reports
only whether the kit is recoverable. Use it as a periodic drill; it writes no plaintext.

`inspect` takes `artifacts`, one to sixteen explicit paths. It reads the clear
outer framing only and opens nothing. A sealed capsule reports its format
generation, suite, padded size class, record count and byte length; nothing inside
it is shown. Siblings use one padding class. A matching size can narrow an observer’s
search, and recipient-key privacy has not been established. Other files
report `unsupported`, `invalid` with a framing reason, or `unreadable`.

`audit` takes `capsules`, one to sixteen explicit paths, and an optional
`intent`. It needs no key and recovers nothing: each transparent capsule is
authenticated against its own closure and cohort root, and an inventory
capsule also against its list. Each input reports, by position, `authentic`
with a cohort ordinal and its capsule index, or `invalid`, `sealed` (it cannot
be audited without its key) or `unreadable`. Each cohort reports its size and
threshold, the present, missing and repeated capsule indices, whether the
present ones meet the threshold, whether it carries an inventory and, with an
`intent`, whether the pin names it. Cohorts are numbered in order of first
appearance; the report names no archive, cohort or path. Meeting the threshold
here does not show that the payload is recoverable; `verify` does that.

For a large transparent inventory set, add `"resourceProfile":"large"` to the
same audit configuration. Audit holds the regular input files, admits their
sizes before reading carrier content, and checks each complete transparent
capsule by bounded reads. It accepts at most 1,073,768,068 bytes per input and
16 such inputs in total. An oversized input refuses the request. The ordinary
audit retains its 17 MiB local input limit. Both modes accept the same optional
pin and return the same positional report.

## Results and refusals

Recovery needs only the inputs above, the secret, the complete reader and a
supported OS. A fresh process with an empty home and no original source/catalog
must produce the expected output digest. No alternate route is ever tried.

`restore` and `verify` report each supplied capsule by its position in `capsules`:

| Status | Meaning |
| --- | --- |
| `opened` | The reader verified this capsule. Pin agreement, eligibility and sufficient coverage are separate checks. |
| `not-evaluated` | The selection stopped before a per-input result was available. |
| `locked-or-corrupt` | it did not open; a wrong key and damage are deliberately not distinguished |
| `format-invalid`, `unsupported`, `resource-limit` | its outer framing is not a usable sealed capsule; `resource-limit` also names a file over the 17 MiB capsule bound, which is never read |
| `duplicate` | An earlier input already supplied this authenticated coordinate. Default kits count it once. Named personal threshold, transparent inventory and multi-entry kits refuse the selection. |
| `unreadable` | the file could not be opened or read |
| `policy-ineligible`, `format-invalid`, `resource-limit` | In ordinary transparent recovery, an observed inner header or policy check ruled out the capsule. |

Choose carriers of a single kind. Mixing sealed and transparent capsules yields
`input-unusable`. For a default 2-of-3 kit, an unopenable or duplicate input can
be excluded if two distinct authenticated coordinates remain. A conflicting
authenticated coordinate or ambiguous record decryption refuses the selection.

For named personal threshold and multi-entry kits, select distinct intact
coordinates from the exact pinned distribution. Every selected capsule must
authenticate. After a refusal, retry with a verified quorum for that cohort and
a fresh destination. A 3-of-4 kit requires three different coordinates even
when a fourth input is a copy.

A refusal names its cause only when the cause is not secret:

| `error` | Cause |
| --- | --- |
| `unsupported-environment` | `component` is `runtime` or `file-adapter` (the native adapter cannot load or the platform is unsupported) |
| `invalid-configuration` | unknown command, malformed configuration or wrong field set |
| `orphan-refused` | `clean-orphan` found the namespace locked by an active transaction, a symbolic link, or not a private staging namespace |
| `input-unusable` | `input` names the missing or malformed explicit input by role |
| `secret-input-invalid` | The selected pipe or terminal did not supply one valid backup-secret record per key |
| `unanchored` | every counted capsule opened, but the selected pin does not match them |
| `locked-or-incomplete` | everything that depends on a key or on capsule content |
| `cancelled` | the process was interrupted |

## Publication and crash handling

The publication unit is one file. An ordinary owner kit has seven independent
outcomes for three capsules, the protected key, its public reference and two pins.
The creator checks its own reconstruction before publishing capsules. Owner and
transparent creation check the delivered subsets and full set before publishing
either pin. Distinct-custodian creation checks reconstruction with a throwaway
key and checks the delivered bytes and framing. Confirmation with the retained
custodian keys is still pending. After an interruption, inspect each output.
Zero, one or both pins may be visible. Even two visible pins do not establish
successful readback, independent retention or a complete kit.

Each file uses an exclusive mode-0600
stage inside a new private namespace and descriptor-relative `linkat` with no
replacement. Reads and traversal reject symlinks. This isolates parent renames;
it does not defend a compromised process, root, malicious storage, or an attacker
who can modify the private staging namespace's contents. Parent directory identity
is recorded because an ancestor may be renamed after the final path check.

A result separates `visibility`, `pathConfirmed`, `durability`, `cleanup` and
`kitComplete`. After link success it stays committed, including cancellation,
directory-sync failure or orphan-cleanup failure. `full-sync-confirmed` means that
`fcntl(F_FULLFSYNC)`, which also asks the drive to flush its cache, succeeded for the
staged file and for the directories involved; there is no fallback to a weaker flush, and
a failed full sync reports `unconfirmed`. Power-loss durability is still not
established: no power-loss test was run and the drive's own behaviour is outside this claim. Never retry by replacing a visible destination. A partial kit leaves
its visible files intact and is reported incomplete.

`restore` exits with status 1 when staging cleanup is incomplete, even if the
requested output is already committed. Keep the committed output. Use the reported
`publication.namespace` and the output’s parent directory with `clean-orphan`.

After a crash, inspect the explicitly chosen output and look in its directory for a
private `.qv-v3-transaction-<uuid>` namespace. A restore that died before its commit
can leave empty scratch namespaces. A crash while writing the final publication
can also leave `.qv-v3-transaction-<uuid>/output`, mode 0600, holding recovered plaintext.
`/absolute/reader/qv clean-orphan /absolute/config.json` removes it. Run cleanup after the writer exits. A cleaner racing a new writer
between directory creation and lock acquisition can remove its empty stage and
cause the writer to fail before publication. The configuration
has exactly `directory` (the absolute output directory, mode 0700) and `namespace` (the
`.qv-v3-transaction-<uuid>` name, not a path). The command
refuses a transaction that is still active (locked), a name outside that pattern and a
symbolic link; it deletes only that staging, and never resumes or publishes. A
surviving extra link is reported as committed-or-linked-elsewhere; the final file is
preserved. No journal is
needed to restore. Removing filesystem names or wiping JS buffers does not prove
physical erasure; provider-managed objects remain subject to runtime lifetime.

## Run the bounded qualification

After building a fresh reader, run the exact Node executable with
`QV_QUALIFY=1 QV_READER=/absolute/reader QV_NATIVE=/absolute/reader/posix.node node --test tests/cli/*.test.mjs`.
The cold test must be allowed to apply its own macOS sandbox. Ordinary test runs
explicitly skip this opt-in platform suite; a skip is not qualification. Tests
use synthetic keys, real APFS links, SIGKILL, injected I/O faults and a fresh
offline reader process. No power interruption or physical media failure is claimed.

The cross-reader cases in `tests/cli` also restore through the independent Rust
companion. They find the companion through `QV_RUST_ROOT`; otherwise they use
a sibling `qv-rs` or `qv-cli` checkout. They use the binary named by
`QV_RUST_BIN`, or else that checkout's `target/debug/qvault-cli`, built with
`cargo build --locked --offline -p qvault-cli`. A missing binary skips those
cases and prints the reason. Set `QV_REQUIRE_RUST=1` to make a missing binary
fail the run instead. `tests/cli/cross-creation.test.mjs` drives both creators against
each other: each restores, rotates, reshares and checks the other's kits, and both
refuse the same mismatched or damaged inputs.

The shared recovery cases can also run on their own. Set `QV_RUST_ROOT` to the
companion checkout and `QV_READER` to a fresh reader directory. Run the following
with the pinned Node runtime:

```sh
QV_QUALIFY=1 node --test tests/cli/kit-cases.test.mjs
```

It exercises
all three custody modes, output bytes, the product manifest and refusal with a foreign
cohort pin. Add `QV_TTY=1` on a machine with a usable controlling terminal and
Python 3 to exercise hidden input and terminal restoration after success, invalid
input and interruption.

A publisher owns a staging namespace only after its exclusive directory creation
succeeds. If that call fails, it must leave any existing entry at the selected
name intact. Cleanup locks the staging directory as well as checking the staged
file's lock, including when the staged file has already been unlinked.

### Directory extraction

On the supported local APFS adapter, add `"outputMode":"directory"` to the
restore config and set `output` to the absolute path of a **new** directory.
The authenticated logical names determine the paths inside this directory.
The default file output still takes its complete name from `output`.
Directory output supports up to 128 regular entries, 512 directories including
the root, and the current representation limit. Every component must obey
the portable ASCII path grammar. Case aliases including `Notes/a` and
`notes/b` are refused before staging even on case-sensitive filesystems.

Output directories are new and private (0700), and files are new and private
(0600). Source ownership, times, extended attributes and ACLs are discarded.
The complete tree is published with one exclusive rename. An existing file,
directory or symlink at the destination is preserved. Power-loss durability
has not been established. An uncatchable kill before rename can leave private
entry names, a private cleanup plan and partial plaintext in a
`.qv-v3-tree-<uuid>` namespace under the chosen parent. The ordinary
`clean-orphan` command accepts that namespace after the writer exits. It
refuses unexpected nodes and keeps any committed destination.

### Change the threshold of a personal transparent cohort

Run `qv reshare /absolute/config.json` with an independently retained old intent and a pre-established personal owner ML-DSA-87 key. Supply the unencrypted PKCS#8 DER signing key through a private pipe on descriptor 3, with no newline. Keep the independent public key in exact DER SubjectPublicKeyInfo format. The operation accepts an epoch-zero `QV-PERSONAL-TRANSPARENT-THRESHOLD-v1` source, with two to sixteen distinct input capsules meeting its current threshold and a reconstructed encrypted payload frame of at most 1,048,576 bytes. Pick a different geometry t-of-n, with 2 <= t < n <= 16. The output epoch is one.

The canonical JSON config has `capsules` (explicit input paths), `intent`, `ownerPublicKey`, `threshold`, `capsuleDirectories` (one existing private directory for each new share), `pinOutputs` (two new files in separate private directories), `receiptOutput` (a new file in another private directory), and `acknowledgeIndependentRetention: true`. Use absolute paths. Keep old copies available until you have checked the new set. The per-file commit report identifies files made visible if publication stops.

Verify the signed handoff on the receiving machine with `qv check-reshare /absolute/config.json`. Provide the independently retained old `intent` and `ownerPublicKey`, the candidate `successorIntent` and the detached `receipt`. Verify the new capsules with that successor pin and retain independent copies. The new threshold, Shamir shares and cohort pin change. The same encrypted payload, recovery route and DEK remain in use. An old quorum still recovers the original data. Removing that confidentiality path requires re-encryption.

The default `check-reshare` policy accepts QSIG only. For a previously retained JSON receipt,
set `"historicalReceiptProfile": "QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1"`
in the local check configuration. This read-only profile uses the exact ASCII profile ID as
the ML-DSA-87 native context and signs the canonical record. QSIG uses an empty native
context and signs the complete signature input. A format mismatch ends verification.
Never derive the policy or the expected owner key from the receipt. Verify both cohorts
separately. A valid statement alone cannot establish which successor is current.

The receipt is a QSIG file (`QVSG`, wrapper version 1). Its signature input is the canonical JSON `quantum-vault-signature-input/v3` object with `purpose` `personal-reshare-continuity`, `target` the successor `custody-cohort` reference, all three `authorizationContext` references `null`, and one extra member, `continuityRecord`. That record has exactly `profile` (`QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1`), the `stateRef`, `envelopeRef`, `payloadRef` and `recoveryRouteRef` shared by both cohorts, and `predecessor` and `successor`, each with exactly `cohortRef`, `shareEpoch` (0 and 1), `threshold` and `capsules` (2 ≤ threshold < capsules ≤ 16). The two cohorts must differ and so must their threshold or capsule count. The default suite is `ML-DSA-87-FIPS204-PURE-v1` (QSIG suite code 1). The composite suite (code 3) adds `componentSignerKeyRefs`, the ML-DSA-87 and SLH-DSA references in that order. Both readers verify the shared vectors `tests/experiments/composite-qsig/ml-dsa.qsig` and `noble.qsig`.

### What the carrier size discloses

The encrypted representation contains each logical name and media type. A sealed capsule discloses its padded size class, its outer suite and its record framing. All sealed capsules of one creation share one class, the smallest that holds the largest of them, or the `paddingFloorClassId` when that is larger; a rotated capsule keeps the class of the capsule it replaces. A transparent capsule exposes the inner capsule and a recovery share. Holders of a threshold quorum can recover the private representation. Local extraction can leave authorized names and bytes in a private stage until cleanup.

The following byte counts were measured by passing synthetic inner byte strings through the pinned QVSP encoder. Each row includes the 184-byte prelude. Outer encrypted record headers and tags are additional.

| Inner bytes | Padded plaintext bytes | Zero padding bytes |
| ---: | ---: | ---: |
| 1,024 | 65,536 | 64,328 |
| 65,352 | 65,536 | 0 |
| 65,353 | 262,144 | 196,607 |
| 262,143 | 1,048,576 | 786,249 |
| 1,000,000 | 1,048,576 | 48,392 |

The current QVRP binds exact lengths and rejects trailing bytes. Finer representation-level size hiding would require a separate authenticated framing profile, its own admission bounds and cross-reader vectors. Existing sealed buckets remain the available size-hiding mechanism.

### Refusal diagnostics across the paired CLIs

For portable automation, record success or refusal, the explicit result and the state of the destination. The JS wrapper exits 1 on a refused restore or incomplete cleanup. The Rust wrapper has dedicated refusal exit codes, including 9 for certain output-transaction refusals. Before recovery the wrappers may report different diagnostic classes because they validate different configuration representations. Preserve the established per-CLI mappings. Both readers must preserve existing destinations and disclose any incomplete cleanup after a committed result. A successful link can leave output visible even when the process exits unsuccessfully.

An ordinary envelope admits a matching threshold route alongside further registered slots. Product-generated kits currently write a single threshold slot. For archives requiring a sole threshold opening path, select the named personal profile that enforces that cardinality in its reader.

### Suite selection during recovery

| Input | Reader action |
| --- | --- |
| Ordinary sealed kit | Restore a suite-1 capsule using its ML-KEM-1024 owner or designated custodian key and the independent cohort pin. |
| Sealed suite code 2 | The diagnostic is `unsupported-suite` with `provider-unavailable`. The reader stops before requesting secret work. |
| Newly created reshare receipt | Verify its ML-DSA-87 QSIG with the independent owner public key and both retained cohort pins. |
| Explicit composite receipt | Supply the exact composite `receiptSuiteId` and the independently retained SLH SPKI file in `ownerSlhPublicKey`, in addition to the ML owner key. Both signatures must verify. |

Ordinary kit creation selects suite 1. A development HQC or FrodoKEM build does not change this choice. The sealed suite code and outer header size remain visible. Keep the original historical reader and independent pin for each historical kit.
