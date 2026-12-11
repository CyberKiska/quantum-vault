# Preserve a large build artifact outside the V3 release carrier

Status: candidate engineering contract, disabled for release. This detached record covers build products such as the offline Node executable. It grants no authority and introduces no archive wire bytes.

The existing build-artifact reference and QVRE carrier have independent size limits. Preserve those limits. A future evidence role can authenticate the digest of a small external record and a custody location for the large object. Until that role is reviewed, an operator must pin the record digest through an independent channel. Co-locating an unsigned record and a binary establishes no provenance.

## Candidate record

The profile is `QV-LARGE-BUILD-ARTIFACT-FIXITY-v1`. The record is exactly the UTF-8 RFC 8785 serialization of the object described in [the record schema](../schema/v3/preservation/large-build-artifact.schema.json). Its identity is SHA3-512 of those exact bytes. The record contains no path, hostname, source account or timestamp. The original file must contain 1 through 1,073,741,824 bytes. This upper bound applies to a build artifact only.

Record the byte length, raw SHA-256 and raw SHA3-512 over the complete file in order. Also record the ordered SHA3-512 of each 1,048,576-byte chunk; only the final chunk may be short. The chunk count must equal the ceiling of the length divided by 1,048,576. A digest is lowercase hexadecimal. Length, order, chunk boundaries, both full-file digests and the profile are covered by the independent record pin. Repeated equal chunks are permitted. A program may preserve the original binary or a sequence of numbered chunks. Publication and activation require re-reading the entire intended byte sequence, including its exact end, before reporting a match.

## Local replay

With the pinned Node runtime, run the following against an explicitly selected local regular file. The output of `describe` is the record, without a trailing newline. Store it privately with the preserved binary. On a second copy, use the record digest obtained independently from the builder or owner.

```sh
node scripts/verify-v31-large-build-artifact.mjs describe /path/to/reader/node > node-fixity.json
node scripts/verify-v31-large-build-artifact.mjs verify /path/to/second/reader/node node-fixity.json "$independent_record_sha3_512"
```

The verifier bounds the record at 192 KiB, holds the artifact descriptor throughout, and requires an unchanged identity, size, modification time and change time at the end of the scan. Successful replay binds the bytes read from that descriptor. Stage or copy the verified object under independent custody before relying on it later. The profile neither updates an existing QVRE role nor establishes signer authority, toolchain provenance, physical independence, or G0.
