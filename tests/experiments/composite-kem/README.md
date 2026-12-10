# Reserved composite KEM vectors

The ordinary test uses a seeded ML-KEM-1024 execution and a reproducible HQC-shaped test input. The additional offline experiment takes all 100 official HQC-5 v5.1 response records, whose public file is identified by SHA-256 in the [paired HQC harness](../hqc-kat/README.md). The JS combiner verifies each record using both WebCrypto and Noble KMAC and changes the carrier salt for each negative control. The Rust test independently regenerates the ML-KEM contribution and reproduces the same digest over the 100 32-byte results.

```sh
node tests/experiments/composite-kem/official-hqc.mjs 3< "$HQC5_PUBLIC_RSP"
```

This experiment checks the reserved composition against component outputs. Recovery and creation continue to refuse the reserved suite. The differential KATs for the actual HQC key generation, encapsulation and decapsulation use the separate HQC harness.
