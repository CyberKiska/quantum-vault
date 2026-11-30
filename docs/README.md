# Quantum Vault V3 documentation

- Build and retain the self-contained launcher, choose a custody mode, drill recovery, interpret output and recover older archives with their pinned readers. [Offline kit and recovery guide](v3-offline-kit.md)
- Implement an independent decoder and verify the format against its source-bound constants and committed vector digests. [V3 format specification](v3-format-specification.md)
- Inspect the machine-readable definitions for wire formats, cohort pins, cryptographic objects and public results. [V3 registries and schemas](schema/v3/)
- Cross-check canonical bytes, framing, cryptographic composition and error cases. [V3 test vectors](schema/corpus/v3/)

The Unix Rust companion reads the same V3 kit format. Its command namespace is `qvault-cli v3`. [Companion source and usage](https://github.com/CyberKiska/qv-rs/tree/codex/rework-v3)
