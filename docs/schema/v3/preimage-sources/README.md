# V3 preimage-source extraction groundwork

Status: proposed and creation-disabled.

This directory binds each currently executable v3 identity preimage to one closed source schema, an exact field-source mapping, and a canonical `qv-hash-frame-v1` purpose. The extractor accepts strict JSON bytes, validates the complete source object before deriving any field, and rejects caller-provided field arrays or purpose aliases. `buildArtifactId` additionally accepts one explicitly bounded byte input because artifact bytes are not JSON metadata.

`registry.json` classifies every G0-required preimage exactly once. Eleven entries have executable extraction mappings. Nine entries remain in the machine-readable `residuals` set because their owning ADRs have not yet fixed a complete schema, binary grammar, profile, or numeric field table. A residual is unsupported; it is never replaced with an opaque-byte fallback.

The mapping and source-schema semantic digests are SHA3-512 pinned by `scripts/lib/v3-preimage-source-extractor.mjs`. Package-object extraction uses a closed object-type dispatch table and deliberately excludes `LocalCapabilityReport`, which is ephemeral rather than a content-addressed release object.

Successful extraction establishes only deterministic source validation, preimage framing, and a typed fixity value. It does not enable artifact creation or establish provenance, authority, approval, time, provider qualification, graph closure, custody, or trust. Those results remain separate fail-closed gates.

Run the standalone groundwork check with:

```text
node scripts/verify-v3-preimage-sources.mjs
```
