# Quantum Vault V3

Quantum Vault stores a file in three independently held capsules. Any two intact capsules can recover it with the archive's independently retained cohort pin. The default mode seals all three capsules to one owner key. Distinct-custodian mode seals each capsule to a different key. Transparent mode allows anyone with two capsule files to reconstruct the content. Retain the protected key backups, their references and secrets when using either sealed mode.

The self-contained `qv` launcher creates one file per archive up to 2,000,000 bytes. Its operations and format are experimental and validated with synthetic data. Formal acceptance, provider qualification and release approval are pending. Power-loss durability has not been established.

## Build an offline kit

Use the Node version in `.nvmrc` (26.13.0, OpenSSL 3.5.9) and a macOS arm64 C toolchain. In the source checkout, install the locked dependencies, then build into a new absolute path on local APFS.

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
| Provision keys, create any of the three custody modes or rotate a sealed capsule | Bundled `qv` on macOS arm64 build 24G830 with local APFS |
| Inspect, verify or restore | Bundled `qv` on that tuple. Other macOS arm64 builds on local APFS require the explicit per-invocation recovery acknowledgement |
| Independently inspect, verify or restore | Unix Rust companion, `qvault-cli v3 inspect`, `verify` and `restore` |
| Recover a predecessor archive | Preserve its original evidence and use the pinned historical tools below |

For a recovery drill, select the capsules, independent pin and applicable key material in a canonical JSON configuration and run `qv verify /absolute/config.json`. For file recovery, supply an explicit new output path and run `qv restore /absolute/config.json`. The launcher accepts secrets on anonymous descriptor 3 or through a hidden controlling-terminal prompt. The guide documents the configuration fields, custodian confirmation and separate publication outcomes. [Offline kit and recovery guide](docs/v3-offline-kit.md) · [Public format specification](docs/v3-format-specification.md) · [Documentation and test vectors](docs/README.md)

## Predecessor archives

A QVqcont-7 archive uses its own historical reader. Preserve the original shards, any lifecycle bundle, detached evidence, independent signer key and the matching software. Dry-run on copies, restore to a fresh destination, decrypt, and compare with an independent digest or original file where available. A new V3 archive has a new cohort and pin. Its predecessor's signature covers the state originally signed. [Pinned JavaScript CLI](https://github.com/CyberKiska/quantum-vault/blob/485a51388d0d26ee6cae9cd4785753a12eee9d32/docs/cli.md) · [Pinned Rust CLI](https://github.com/CyberKiska/qv-rs/blob/05a30136dc59e822b96e0e87ab9f198f4e0fd81e/USAGE.md)
