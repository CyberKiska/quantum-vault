# Quantum Vault V3

By default, Quantum Vault creates three capsules. Their holders arrange independent storage and custody. Any two intact capsules can recover it with the archive's independently retained cohort pin. The default mode seals all three capsules to one owner key. Distinct-custodian mode seals each capsule to a different key. Transparent mode allows anyone with two capsule files to reconstruct the content. Retain the protected key backups, their references and secrets when using either sealed mode.

The named personal transparent profiles support 3–16 capsules and thresholds from 2 up to one less than the capsule count. The creator checks every minimum subset when there are at most 35, and cyclic windows for larger combinations. It also checks the full set.

The self-contained `qv` launcher accepts one source file by default. With the named personal multi-entry profile it accepts 2–16 files totalling up to 2,000,000 bytes. Its operations and format are experimental and validated with synthetic data. Formal acceptance, provider qualification and release approval are pending. Power-loss durability has not been established.

## Build an offline kit

Use the Node version in `.nvmrc` (26.14.0, OpenSSL 3.5.9) and a macOS arm64 C toolchain. In the source checkout, install the locked dependencies, then build into a new absolute path on local APFS.

```sh
npm ci
node scripts/build-v3-offline-reader.mjs /absolute/new-kit
/absolute/new-kit/qv version
/absolute/new-kit/qv --help
```

The builder copies the runtime, native adapter, JS entry point, launcher, recovery guide and manifest. Retain the whole directory. Record the SHA3-512 identity reported by `qv version` independently. The guide is also included as `RECOVERY.md`.

## Choose a reader

| Operation | Supported route |
| --- | --- |
| Provision keys, create any of the three custody modes or rotate a sealed capsule | Bundled `qv` on macOS arm64 build 26B131 with local APFS |
| Inspect, verify or restore | Bundled `qv` on that tuple. Other macOS arm64 builds on local APFS require the explicit per-invocation recovery acknowledgement |
| Independently inspect, verify or restore | Unix Rust companion, `qvault-cli v3 inspect`, `verify` and `restore` |
| Independently provision, create, rotate, reshare or check a reshare | Rust companion `qvault-cli v3 provision-key`, `create`, `rotate`, `reshare` and `check-reshare` on macOS arm64 build 26B131, with the documented paired configuration and per-command limits |
| Recover a predecessor archive | Preserve its original evidence and use the pinned historical tools below |

For a recovery drill, select the capsules, independent pin and applicable key material in a canonical JSON configuration and run `qv verify /absolute/config.json`. For file recovery, supply an explicit new output path and run `qv restore /absolute/config.json`. The launcher accepts secrets on anonymous descriptor 3 or through a hidden controlling-terminal prompt. The guide documents the configuration fields, custodian confirmation and separate publication outcomes. [Offline kit and recovery guide](docs/v3-offline-kit.md) · [Public format specification](docs/v3-format-specification.md) · [Documentation and test vectors](docs/README.md)

## Privacy, audit and algorithm selection

| Operator question | What this build supports | Evidence boundary |
| --- | --- | --- |
| What can a recipient see before opening a sealed capsule? | Clear generation, suite, padded size class, record count and file length. Siblings share a padding class. | Storage location, timing and matching lengths can correlate deliveries. Recipient-key privacy remains unestablished. |
| What can an auditor check without keys? | The named transparent inventory profile exposes the cohort commitments. `audit` verifies membership and identifies present, repeated and missing indices. | Possession and successful decryption of a recoverable quorum require a separate recovery drill. |
| Can a personal creator select a second-family sealed suite? | The product currently creates sealed carriers with ML-KEM-1024. | Research KATs measure specific implementations. They grant no production eligibility, acceptance or authority to change a retained pin. |

## Algorithm policy

Quantum Vault uses only post-quantum public-key algorithms and 256-bit symmetric primitives.

| Purpose | Algorithm |
| --- | --- |
| Recipient and provider keys | ML-KEM-1024, held as 64-byte seeds |
| Ordinary continuity receipts | ML-DSA-87 under the independently retained owner public key |
| Explicit composite receipt verification | ML-DSA-87 and SLH-DSA-SHA2-256s, with both external public keys |
| Payload and key wrapping | AES-256-GCM, AES-256-KW |
| Keyed derivation and digests | KMAC256, SHA3-512 |
| Protected key backup | 198-byte PKCS#8 PBES2 container (PBKDF2-HMAC-SHA-256, AES-256-CBC) under a generated 256-bit secret |

RSA, elliptic-curve cryptography (including Ed25519 and X25519), finite-field Diffie-Hellman and DSA are not supported. The test `tests/core/pq-only-scan.test.mjs` fails when product code (`src/`, `scripts/`) generates a non-ML key, calls a Diffie-Hellman or ECDH API, names a classical WebCrypto algorithm, or imports any package outside a short allow-list, which excludes `@noble/curves` and the `@noble/post-quantum` hybrid module. Every place that imports an asymmetric key checks the exact post-quantum key type and fails closed; `tests/core/pq-only-key-refusal.test.mjs` and the key-backup tests present Ed25519 and X25519 keys to those boundaries. The JavaScript lane runs on Node's bundled OpenSSL, which cannot be reduced, so it relies on this scan and these checks. The Rust reader additionally builds OpenSSL without EC, DH and DSA.

PBKDF2-HMAC-SHA-256 stays inside the key backup because the secret is 256 random bits, not a password, and symmetric hashing is not what a quantum computer breaks. Replacing it would migrate the key-backup format. SLH-DSA-SHA2-256s is available for explicitly selected experimental receipt verification. Administrative approval remains disabled. The policy follows the NSA's advice to transition to post-quantum cryptography: [NSA press release of 2026-12-02](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

The sealed carrier creator uses ML-KEM-1024 suite 1. Suite 2 (ML-KEM-1024 + HQC-5) is reserved. Both readers return `unsupported-suite` with detail `provider-unavailable`. Suite identifiers and header lengths are public. See the [candidate suite specification](docs/v3-format-specification.md#candidate-suite-admission-and-successor-objects).

## Predecessor archives

A QVqcont-7 archive uses its own historical reader. Preserve the original shards, any lifecycle bundle, detached evidence, independent signer key and the matching software. Dry-run on copies, restore to a fresh destination, decrypt, and compare with an independent digest or original file where available. A new V3 archive has a new cohort and pin. Its predecessor's signature covers the state originally signed. [Pinned JavaScript CLI](https://github.com/CyberKiska/quantum-vault/blob/485a51388d0d26ee6cae9cd4785753a12eee9d32/docs/cli.md) · [Pinned Rust CLI](https://github.com/CyberKiska/qv-rs/blob/05a30136dc59e822b96e0e87ab9f198f4e0fd81e/USAGE.md)
