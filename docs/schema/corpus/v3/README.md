# Quantum Vault v3 corpus manifest

Status: planned expectations only; no conforming v3 vectors or bytes

`index.json` maps every checked-in v3 review invariant to named positive, boundary, and negative JavaScript/Rust parity expectations. The named critical cases make the highest-risk substitutions and dependency directions explicit before vector bytes exist.

An expectation profile is not evidence that a case passes. A case remains `planned` until independently committed input bytes and expected outputs/rejection classes exist. Rust expectations must be authored from the ADRs and committed values; Rust must not call JavaScript to generate them.

Run `npm run v3:corpus-manifest` to detect invariant omissions, missing lanes, duplicate cases, language asymmetry, or loss of a required critical case.
