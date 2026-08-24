# Quantum Vault v3 corpus manifest

Status: partial proposed-disabled identity groundwork; no conforming v3 artifact bytes

`index.json` maps every checked-in v3 review invariant to named positive, boundary, and negative JavaScript/Rust parity expectations. The named critical cases make the highest-risk substitutions and dependency directions explicit.

`preimages/index.json` separately inventories the source-instance and known-answer pairs for the identity preimages whose source grammars are already mechanically extractable. Each source instance remains proposed-disabled, is validated against its pinned closed schema, and is passed through the authoritative extractor before its exact frame and SHA3-512 result are compared with the committed KAT. These vectors enable no archive or container byte path and make no algorithm-qualification claim.

`crypto-suite/composition.kat.json` is a public deterministic proposed-disabled composition KAT. It fixes the exact KMAC256 contexts and outputs, derived GCM key/nonce/AAD/ciphertext/tag, AES-256-KW wrapped DEK, slot-set authentication, and payload/envelope identities. Its verifier recomputes the result through the current Node Web Crypto and pinned KMAC candidate surfaces; that agreement is a test result, not provider qualification, independent implementation evidence, or permission to emit conforming v3 artifacts.

`key-objects/ml-kem-1024.kat.json` is public deterministic proposed-disabled key-object data. It fixes ADR 005's seed-only RFC 9935/RFC 5958 wrapper, raw encapsulation-key normalization, SPKI adapter, expanded-key checks, public-key reference, and pairwise result. It neither qualifies a provider nor approves an at-rest private-key container.

An expectation profile is not evidence that a case passes. A case remains `planned` until independently committed input bytes and expected outputs/rejection classes exist. The source-derived JavaScript identity KATs do not satisfy the planned Rust parity lanes. Rust expectations must be authored from the ADRs and committed values; Rust must not call JavaScript to generate them.

Run `npm run v3:corpus-manifest` to detect invariant omissions, missing lanes, duplicate cases, language asymmetry, an undeclared corpus file, a changed KAT/source digest, or loss of a required critical case.
