# V3 preimage-source extraction groundwork

Status: proposed and creation-disabled.

This directory binds each of the twenty G0-required v3 identity preimages to one closed source schema, an exact field-source mapping, and a canonical `qv-hash-frame-v1` purpose. The extractor accepts strict JSON bytes, validates the complete source object before deriving any field, and rejects caller-provided field arrays or purpose aliases. Binary identities additionally accept one explicitly bounded byte input because artifact bytes are not JSON metadata.

`registry.json` classifies every G0-required preimage exactly once. All twenty entries have executable proposed-disabled extraction mappings and source-derived KATs; the residual set is empty. Payload and envelope inputs must pass their exact ADR 009 frame parsers before hashing. Share and fragment inputs bind their exact profile, index/coordinate, encoded length, and all bytes. The initial fragment mapping is deliberately a 1-of-1 identity profile and makes no erasure-coding claim.

The checked-in extractor is a bounded groundwork/KAT surface, not the future payload writer or opener. M2 must hash large payload and fragment fields incrementally while applying ADR 008 cancellation, allocation, and aggregate-length checks; it may not allocate a complete multi-gigabyte frame or bypass the exact streaming frame parser. This groundwork therefore enables no large-object or secret-bearing production path.

The mapping and source-schema semantic digests are SHA3-512 pinned by `scripts/lib/v3-preimage-source-extractor.mjs`. Package-object extraction uses a closed object-type dispatch table and deliberately excludes `LocalCapabilityReport`, which is ephemeral rather than a content-addressed release object.

Successful extraction establishes only deterministic source validation, preimage framing, and a typed fixity value. It does not enable artifact creation or establish provenance, authority, approval, time, provider qualification, graph closure, custody, or trust. Those results remain separate fail-closed gates.

Run the standalone groundwork check with:

```text
node scripts/verify-v3-preimage-sources.mjs
```
