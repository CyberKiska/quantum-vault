# Disabled V3 offline key/kit and single-file lane

This experimental lane uses synthetic local data. It does not enable production,
conforming bytes, released providers, or the main `qv` command. Initial creation
supports one file of at most 65,536 bytes, sealed to one explicitly supplied owner
ML-KEM-1024 key, with two shares and two fragments required out of three capsules.
One key for all capsules concentrates both availability and confidentiality risk.

## Retain before declaring a kit complete

Keep the following independently of the original machine and its catalog:

- At least two intact capsules from this distribution; retaining all three adds redundancy.
- Two separately held copies of the exported canonical `RecoveryIntent`. Losing
  every copy blocks this anchored route even when enough capsules survive.
- The external encrypted PKCS#8 key backup, its independently retained passphrase,
  and the exact public key reference supplied at provisioning. Keep these away
  from the capsules. The password must be 16–1024 printable non-space ASCII bytes;
  this is an input bound, not a password-strength estimate. Prefer independently
  generated high-entropy passphrases. QV neither generates nor stores them.
- The complete offline reader directory and these instructions, with its identity
  recorded through the owner's independent software-retention process.

Do not send the common pin, key backup, inventory, or reader identity beside each
recipient's sealed capsule. Fresh UUID filenames reveal no private source name.
Readback and acknowledgement establish local observations; they do not prove
separate media, durable custody, recipient delivery, anonymity, or future survival.
Preserve the old kit until the replacement passes readback and cold recovery.
Select the new pin explicitly. Adoption does not revoke an old valid kit.

## External protected-key path

The tested external tool is OpenSSL 3.6.3 (9 June 2026), default provider. The
adapter calls its `pkcs8` command using standard RFC 5958 EncryptedPrivateKeyInfo /
RFC 8018 PBES2, PBKDF2-HMAC-SHA256 (1,000,000 iterations, 16-byte salt), AES-256-CBC.
It accepts exactly that bounded encoding and the seed-only RFC 9935 private-key
choice. This is an existing external format, not a QV password container. CBC
packaging is not an AEAD integrity claim: import must also pass the exact key
wrapper, public-reference and randomized pairwise checks; capsule authentication
and the independent cohort pin remain mandatory.

The seed-only 86-byte RFC 5958/9935 DER object is **unprotected**. Provision it
externally and pass it only transiently to `exportExploratoryV3ExternalRecipientKey`
for an explicit protected export. It is never a disk interchange file or kit
member in this workflow. The adapter round-trips through OpenSSL before releasing
ciphertext, then the kit reimports the bytes actually written. Password and seed
travel over anonymous pipes, never argv, environment variables or temporary files.
There is no key directory scan, provider fallback, network lookup or rescue mode.

Sources: [RFC 5958, August 2010](https://www.rfc-editor.org/rfc/rfc5958.txt),
[RFC 8018, January 2017](https://www.rfc-editor.org/rfc/rfc8018.html),
[RFC 9935, March 2026](https://www.rfc-editor.org/rfc/rfc9935.html),
[OpenSSL 3.6 pkcs8](https://docs.openssl.org/3.6/man1/openssl-pkcs8/),
[OpenSSL 3.6 ML-KEM configuration](https://docs.openssl.org/3.6/man7/EVP_PKEY-ML-KEM/).
These standards and tests do not prove composition security or FIPS module validation.

## Build and use without a network

Use the exact Node 24.20.0 / OpenSSL 3.5.7 executable. With existing locked build
dependencies, run `node scripts/build-v3-offline-reader.mjs /absolute/new-reader`.
The macOS arm64 builder uses the installed OpenSSL 3.6.3 files, relocates its two
libraries, signs those copies locally, and copies Node plus the built reader and
native file adapter. No download or package install occurs. Retain the entire
result. The checksum inventory detects accidental changes; it is not a software
trust root or an approval signature. A failed build leaves an incomplete directory.

`/absolute/reader/node /absolute/reader/reader.mjs probe` checks the exact runtime,
provider plan, external tool version and native adapter load. Creation also checks
every reader file against its retained checksum inventory and runs a fresh probe.
Only local APFS on macOS 15.7.9 build 24G830, arm64, has filesystem execution evidence; the native adapter rejects other OS builds. browser operations
and other operating systems/filesystems are unsupported by this lane.

Commands are `reader.mjs create /absolute/config.json` and
`reader.mjs recover /absolute/config.json`. Supply the externally retained
passphrase plus one LF on anonymous **fd 3**. Never put it on the command line or
in a file. A calling password manager or local supervisor can open this pipe.
The configuration is canonical RFC 8785 JSON (no whitespace, duplicate or unknown
fields), at most 16,384 bytes. Every path is absolute, normalized, and has no
symlink component. All inputs and output parents must be on local APFS. Output parents must already exist, owned by the process
user, with mode 0700 and no extended ACL entries. Staging directories and files
are checked through held descriptors for ownership, mode and an empty extended
ACL before sensitive writes. Inherited ACL grants are rejected; the adapter does
not rewrite directory permissions. Output files must not exist.

Creation configuration fields:

- `source`: original input file, at most 65,536 bytes.
- `keyBackup`: explicitly selected external encrypted key backup.
- `keyRef`: a file containing the canonical independently retained typed `public-key` reference. A read-back copy is exported beside the protected key as `<keyBackupOutput>.public-ref.json`.
- `capsuleDirectory`: private output directory for three independent UUID files.
- `keyBackupOutput`: new external protected-key export path in a separate directory.
- `pinOutputs`: two new independent pin paths, each in a separate directory.
- `acknowledgeIndependentRetention`: `true` only after arranging separate key,
  redundant pin and offline-reader retention. This acknowledges a plan, not proof
  of physical custody. The same-owner-key concentration applies to this lane.

Recovery configuration fields:

- `capsules`: two or three explicit capsule paths; no directory discovery.
- `intent`: one independently retained pin path, never selected from a capsule.
- `keyBackup` and `keyRef`: paths to the retained encrypted key and public-reference file.
- `output`: one explicit new destination; authenticated entry names never select it.

Recovery needs only those inputs, the passphrase, complete reader and supported
OS. A fresh process with an empty home and no original source/catalog must produce
the expected output digest. Missing/wrong key, missing/wrong pin, insufficient
capsules, corruption or cancellation fails closed; no alternate route is tried.

## Publication and crash handling

The publication unit is one file. Three capsules, two pins and a key export have
seven independent outcomes. All crypto checks, source-spool cleanup and creator
self-check precede capsule publication. Each file uses an exclusive mode-0600
stage inside a new private namespace and descriptor-relative `linkat` with no
replacement. Reads and traversal reject symlinks. This isolates parent renames;
it does not defend a compromised process, root, malicious storage, or an attacker
who can modify the private staging namespace's contents. Parent directory identity
is recorded because an ancestor may be renamed after the final path check.

A result separates `visibility`, `pathConfirmed`, `durability`, `cleanup` and
`kitComplete`. After link success it stays committed, including cancellation,
directory-sync failure or orphan-cleanup failure. `fsync-confirmed` means the OS
accepted the required file/directory sync calls; power-loss durability is not
established. Never retry by replacing a visible destination. A partial kit leaves
its visible files intact and is reported incomplete.

After a crash, inspect the explicitly chosen output and private
`.qv-v3-transaction-<uuid>` namespace. `inspectExploratoryV3FileOrphan` takes an
explicit directory/namespace, refuses a live locked transaction, deletes only
owned staging, and never resumes or publishes. A surviving extra link is reported
as committed-or-linked-elsewhere; the final file is preserved. No journal is
needed to restore. Removing filesystem names or wiping JS buffers does not prove
physical erasure; provider-managed objects remain subject to runtime lifetime.

## Run the bounded qualification

After building a fresh reader, run the exact Node executable with
`QV_M3_QUALIFY=1 QV_M3_READER=/absolute/reader QV_M3_NATIVE=/absolute/reader/v3-posix.node node --test tests/cli/v3-m3-*.test.mjs`.
The cold test must be allowed to apply its own macOS sandbox. Ordinary test runs
explicitly skip this opt-in platform suite; a skip is not qualification. Tests
use synthetic keys, real APFS links, SIGKILL, injected I/O faults and a fresh
offline reader process. No power interruption or physical media failure is claimed.
