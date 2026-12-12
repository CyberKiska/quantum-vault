# Quantum Vault V3 format specification

Candidate specification for the exploratory V3 implementation. This document describes the implemented candidate bytes and their verification rules. Production operations remain disabled. Formal acceptance, provider qualification and release approval are pending.

An independent reader should be able to recover a kit offline from the retained recovery material, this specification, the schemas and the test vectors. Preserve the reader and the matching revisions of those artifacts with the kit.

## 0. How to read and verify this document

Every constant that an independent reader needs sits in a **source-bound block**: a region between a `qv-block` opening comment (carrying the block's identifier) and its closing comment, whose content is rendered mechanically from the file, module export or committed vector that owns it. The checker `scripts/verify-format-specification.mjs` re-renders every block and compares it byte for byte, so this document cannot disagree with the registries, the schemas or the vectors without the check failing. Never edit a block by hand: change its source, then re-render with `node scripts/verify-format-specification.mjs --render` and review the difference. Prose outside the blocks explains and orders; where it restates a number, the block governs.

The owners of the blocks are:

| Source | Owns |
| --- | --- |
| `docs/schema/v3/m2/wire-profiles.json` | the binary families QVRP, QVSH, QVFR, QVCL, QVIC, QVCT and QVCS, the recovery stage order and the result taxonomy |
| `docs/schema/v3/m2/sealed-carrier-registry.json` | the sealed carrier's suite, its context framing and its semantic validation |
| `docs/schema/v3/crypto-suite/composition.json` | the payload frame QVPL, the envelope frame QVEN, key wrap, slots and slot-set authentication |
| `docs/schema/v3/registry/*.json`, `docs/schema/v3/key-objects/ml-kem-1024-profile.json` | algorithms, typed digest purposes, object types, error codes and the recipient key object |
| `docs/schema/v3/m2/*.schema.json` | the inner capsule descriptor and the recovery intent |
| `docs/schema/corpus/v3/` | the vectors that make every claim here executable |
| the module exports and derived facts named in each block | decoder limits, the Merkle tree constants, the typed digest frame grammar and the key-backup profile |

Normative words (must, must not, may) are used in the RFC 2119 sense. An unknown version, flag, reserved value, suite, length or trailing byte is rejected, never skipped or guessed.

### 0.1 Format index

| Name | Magic | Role | Section |
| --- | --- | --- | --- |
| QVRP | `QVRP` | the private representation stream (manifest and entries), the plaintext of the payload | 4.1 |
| QVPL | `QVPL` | the immutable payload frame: header and authenticated encrypted records (some registry texts call it the QENC payload) | 4.8 |
| QVEN | `QVEN` | the envelope frame: slots that wrap the data encryption key | 4.9 |
| QVSH | `QVSH` | one Shamir share of the 32-byte recovery secret | 4.2 |
| QVFR | `QVFR` | one Reed-Solomon fragment of the exact QVPL frame | 4.3 |
| QVCL | `QVCL` | the offline recovery closure carried inside every capsule | 4.4 |
| QVIC | `QVIC` | the inner capsule: descriptor, share, closure and fragment | 4.5 |
| QVCT | `QVCT` | the transparent carrier of one QVIC | 4.6 |
| QVCS | `QVCS` | the sealed carrier of one QVIC, under ML-KEM-1024 | 4.7 |

## 1. The model in one page

An archive is one **immutable payload** (QVPL) holding the private representation (QVRP) under AES-256-GCM records, and a replaceable **envelope** (QVEN) holding the key-encryption slots for the random data encryption key. The threshold slot opens with a KEK derived from a 32-byte **recovery secret**, which is split with Shamir sharing into `n` shares (QVSH, threshold `t`), while the exact QVPL frame is split with Reed-Solomon coding into `n` fragments (QVFR, any `k` rebuild it). One share, one fragment, the closure (QVCL) and a Merkle membership proof for the capsule's leaf are packed into one **inner capsule** (QVIC) per custodian. The cohort of all capsules is committed by a static binary Merkle tree whose root is bound into the custody cohort object; the cohort's identity is the **pin**.

A QVIC leaves the creator inside a **carrier**. The transparent carrier (QVCT) is a 16-byte header around the QVIC and discloses everything by deliberate profile choice. The sealed carrier (QVCS) hides the QVIC under ML-KEM-1024: an outer header with the KEM ciphertext, a padded plaintext encrypted in 1 MiB AES-256-GCM records under keys derived with KMAC256.

```text
QVCS or QVCT
 └─ QVIC  = canonical descriptor || QVSH || QVCL || QVFR
      ├─ QVSH : share of the recovery secret
      ├─ QVCL : closure and package snapshot
      └─ QVFR : fragment of QVPL
           QVPL (rebuilt from k fragments)
             └─ AES-256-GCM records ── decrypt with the DEK ──> QVRP (manifest, entries)
           QVEN (envelope slots) wraps the DEK; the threshold slot opens with the recovery secret
```

The exploratory creator accepts one entry of up to 2,000,000 bytes. The recovery profile bounds the encoded representation at 8 MiB. Section 6 specifies the offline recovery procedure. It needs at least `max(t, k)` readable capsules (one share and one fragment per intact capsule), the necessary opening keys when the capsules are sealed, the independently retained pin, and a reader. It never needs the creator.

## 2. Conventions

<!-- qv-block id=wire-conventions -->
- `format`: `quantum-vault-v3-m2-wire-profile-registry/v1`
- `status`: `proposed-disabled`
- `formatGeneration`: 3
- `integerEncoding`: `unsigned-big-endian`
- `unknownFlagsPolicy`: `reject`
- `trailingBytesPolicy`: `reject`
<!-- /qv-block -->

Standards the registry names as the basis of the constructions:

<!-- qv-block id=wire-standards -->
1. `NIST-FIPS-202-final-2015-08-04`
2. `NIST-FIPS-203-final-2024-08-13`
3. `NIST-SP-800-38D-final-2007-11-28`
4. `NIST-SP-800-38F-final-2012-12-13`
5. `NIST-SP-800-185-final-2016-12-22`
6. `NIST-SP-800-227-final-2025-09-18`
7. `RFC-3394-2002-09`
8. `RFC-5116-2008-01`
9. `RFC-5510-2009-04`
10. `RFC-5958-2010-08`
11. `RFC-8785-2020-06`
12. `RFC-9162-2021-12`
13. `RFC-9562-2024-05`
14. `RFC-9935-2026-03`
15. `SHAMIR-CACM-1979`
<!-- /qv-block -->

Statements this document and the formats do **not** make:

<!-- qv-block id=wire-non-claims -->
1. `no mandatory external trust root authority server vendor CA timestamp or live policy service`
2. `artifact signature or encryption validity is not institutional authority or approval`
3. `Shamir is not VSS and Reed-Solomon is not authentication`
4. `AEAD is not provenance and Merkle membership is not delivery availability or honest-dealer consistency`
5. `sealed padding and UUIDv4 locators do not establish anonymity or unlinkability`
6. `equal public failure codes do not establish timing work power memory or progress indistinguishability and the recovery API is not a remote oracle`
7. `JavaScript zeroization is best effort and no physical-erasure claim is made`
8. `offline closure establishes current bounded resolvability not multi-decade durability`
9. `a self-consistent personal package is origin-unanchored until independent local RecoveryIntent or deployment-local governance input pins its distribution`
10. `a threshold subset and one participant-set record do not prove unseen roster or full Merkle-leaf inventory completeness`
11. `the multi-trillion Reed-Solomon wire work maximum is not a practical runtime or release enablement claim`
12. `future algorithm migration requires explicit successor state continuity and does not inherit approvals`
<!-- /qv-block -->

Additional conventions that hold everywhere: multi-byte integers are unsigned big-endian; magics are ASCII; every `flags` and `reserved` field is zero in this generation; lengths and counts are computed in wide arithmetic and bounded before any allocation or provider call; a parse that has to read past its declared region or leaves a trailing byte fails.

## 3. Encodings

### 3.1 Canonical JSON

Every control object (the descriptor, the closure, the cohort, the recovery intent, a typed reference, the QVRP manifest) is strict UTF-8 JSON serialized by RFC 8785 (JCS). A decoder must refuse, with one format-invalid class and before interpreting any member: bytes that are not valid UTF-8 (a byte-order mark is not skipped); a duplicate member name; a number that is not a non-negative integer no larger than 2^53 − 1 (no sign, fraction, exponent or leading zero); a lone surrogate or an unescaped control character in a string; a depth, member count, array length, string length or total size beyond the limits below; and any input whose RFC 8785 re-serialization differs from it byte for byte, which also rules out whitespace and unsorted members. Objects are closed: a schema names its members and no other is accepted.

<!-- qv-block id=decoder-limits -->

| name | value |
| --- | --- |
| `DECODER_PROFILE` | `{"format":"quantum-vault-v3-resource-limit-profile/v1","status":"proposed-disabled"}` |
| `DECODER_LIMITS` | `{"controlObjectMaximumBytes":1048576,"binaryControlRegionMaximumBytes":1048576,"jsonMaximumDepth":24,"objectMaximumMembers":256,"arrayMaximumItems":4096,"textMaximumUtf8Bytes":65536,"identifierMaximumAsciiBytes":128}` |

<!-- /qv-block -->

### 3.2 Typed digest framing

Every identity in V3 is a SHA3-512 digest over a **frame**, never over bare bytes. A frame begins with `QVHF`, a version, the format generation, the frame profile and the **purpose** identifier, then lists typed fields in strictly ascending field-id order. The purpose fixes the number, order and type of the fields. Distinct purposes encode distinct frame inputs even for identical field values. Digest uniqueness relies on the collision resistance of SHA3-512.

<!-- qv-block id=hash-frame-constants -->

| name | value |
| --- | --- |
| `HASH_FRAME_MAGIC` | `[81,86,72,70]` |
| `HASH_FRAME_VERSION` | 1 |
| `DIGEST_ERROR_CODES` | `{"CANCELLED":"digest-cancelled","INVALID_FRAME":"digest-frame-invalid","INVALID_REFERENCE":"digest-reference-invalid","RESOURCE_LIMIT":"digest-resource-limit","UNSUPPORTED_PURPOSE":"digest-purpose-unsupported"}` |

<!-- /qv-block -->

<!-- qv-block id=hash-frame-grammar -->
- `frame`: `magic[4]="QVHF" || UINT16_BE(version=1) || LP16(formatGeneration) || LP16(frameProfileId) || LP16(purposeId) || UINT16_BE(fieldCount) || fields`
- `lp16`: `UINT16_BE(length) || ASCII bytes`
- `field`: `UINT16_BE(fieldId) || UINT8(typeCode) || UINT8(0) || UINT64_BE(valueLength) || valueBytes`
- `fieldIds`: `strictly ascending`
- `formatGeneration`: `qv-v3`
- `frameProfileId`: `qv-hash-frame-v1`
- `typeCodes`
  - `OCTETS`: 1
  - `ASCII_ID`: 2
  - `UINT64`: 3
  - `BOOLEAN`: 4
  - `NULL`: 5
  - `CANONICAL_JCS`: 6
- `digest`: `SHA3-512 over the complete frame`
- `committedVectorsParsedAndClosed`: 21
- `selfTestFrameAgrees`: true
<!-- /qv-block -->

A **typed reference** is the canonical JSON object with exactly the members `digestAlgorithm` (the identifier of SHA3-512), `digestValue` (128 lowercase hexadecimal characters) and `objectType` (one of the object types below). It names an object by its framed digest and by nothing else: no filename, URI or label.

The registered purposes and their field grammars:

<!-- qv-block id=registry-preimages -->
- `format`: `quantum-vault-v3-preimage-registry/v1`
- `status`: `proposed`
- `digestAlgorithm`: `QV-DIGEST-SHA3-512-v1`
- `preimageProfile`: `qv-hash-frame-v1`
- `entries`
  - [0]
    - `id`: `buildArtifactId`
    - `purpose`: `build-artifact-id/v1`
    - `objectType`: `build-artifact`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact build-artifact profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `artifactProfileId`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RAW-OCTETS`
        - `id`: 2
        - `semantic`: `exact artifact bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 16777216
          - `minimumBytes`: 0
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `970e529d5dac92e20b8b6839006a61db26e3decbc8036c2c30c73645ca978c62e614dbaf9432ece52f35caaacbaaf71d57a5cc63115ffed6fdcbea3f5e86e359`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `buildArtifactId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/buildArtifactId.kat.json`
      - `bundleSha3_512`: `2d0e0b3aa03aaf18f61b15ca9a21de427b9e0c90facecc0502ad00f21fc961ba5442b99a8e81e7f9b0c9751cd7e4f428f74fec410d111b2b279b179367536c5b`
      - `expectedDigestValue`: `411351ac94728bab9c9e8c3f94f0114f0e913057f1b433218701fa2612e10337a75b5709d612dc3265e0fa4819b4e4ca8f52dcadfdc9e60469d893a2640a518c`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [1]
    - `id`: `ceremonyResultId`
    - `purpose`: `custody-ceremony-result-id/v1`
    - `objectType`: `custody-ceremony-result`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `merkleRoot`
      2. `participantSetId`
      3. `publicKeyRef`
      4. `recoveryRouteId`
      5. `stateId`
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact CeremonyResult bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `41f003c313c97edf869a1d30a1548a965c87c17a136a848556c69a57d1ff30780782583f716b8565d3072777906e4886ca1523af1c0889bb88e6ea0bda6cc1c5`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `ceremonyResultId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/ceremonyResultId.kat.json`
      - `bundleSha3_512`: `93eebe4ef1008eacd88b21cf7e43a72591526fcd6629aeab87a6e5123456ca978712ef05ebffb1485b74c014b14b7f0598e4b043818f21489001a934451b6169`
      - `expectedDigestValue`: `e2d913aa9a02c460c0884b170dcfd54b0e454a8e2b44245e932989e173a79f3b9c2072abcad2503128c8a7ee22cef82b69b72cdd7fbf5df2a9b94a227a7dcc7b`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [2]
    - `id`: `closureCommitment`
    - `purpose`: `recovery-closure-id/v1`
    - `objectType`: `recovery-closure`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact closed RecoveryClosure canonical bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `20a4ba56cc772e2810336eca4a5750a7f3ce026c38bc501e5d3658569f4f20f3a3762f9a8405ddddcf29da942b2823baf5365d15099d82cc2f7a85962993406e`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `closureCommitment`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/closureCommitment.kat.json`
      - `bundleSha3_512`: `c03d49cfcb4da405a13efb3399599a400d88fecca0eb6555295fd69126fb5388d7e597c7eaecb940e7881d200b86ea092b066550873174da575e3e8986ef3e73`
      - `expectedDigestValue`: `7e5aa3671d9b48d2b9f790b119158dc18a9103cd4b8486df5cf8864f797eedbe40830f54b818bf6d1b1e450815308cba7a22a6c738672b9746f2a6c33917b7c6`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [3]
    - `id`: `cohortId`
    - `purpose`: `custody-cohort-id/v1`
    - `objectType`: `custody-cohort`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `ceremonyResultId`
      2. `merkleRoot`
      3. `participantSetId`
      4. `recoveryRouteId`
      5. `stateId`
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact CustodyCohort bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `7a8fa52b634b61b55d611a04c62f687472861902b2e107c1296c729e05a97330796a39c990cd965ccdea50966590d11ee91837091db7d14bdef86fc08878326c`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `cohortId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/cohortId.kat.json`
      - `bundleSha3_512`: `7aa17aaa7c8a272b1e18893fdc946cb085e9df9bdae404ea535a59738e6fd1e6321997b02c0fa22c43dc63adede8b969053e46322a369eb8767c5d51acd9d222`
      - `expectedDigestValue`: `fb8ca74b1a3813f353409a10fb1f4b2490c1618b6df318c88cf35adbd78e55c77bf4f02a1d6561ac425b05c7a3cf7fa1cd00a41e1cc1c59c626eb5dfc03d378a`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [4]
    - `id`: `continuityId`
    - `purpose`: `continuity-id/v1`
    - `objectType`: `continuity-statement`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
    - `dependsOn`
      1. `cohortId`
      2. `stateId`
    - `fields`: null
  - [5]
    - `id`: `envelopeId`
    - `purpose`: `envelope-id/v1`
    - `objectType`: `envelope`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `payloadId`
      2. `publicKeyRef`
      3. `recoveryRouteId`
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact envelope frame profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `envelopeFrameProfileId`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RAW-OCTETS`
        - `id`: 2
        - `semantic`: `exact complete validated envelope frame bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 1048588
          - `minimumBytes`: 14
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `9542e2946b37ba2b8e17b5815e8a7442a46b993e04eeb9d9989dc1d949910481238fb71281e39e91ac1727782c5f09d5cc685e899df31d1876606c4e60c614b6`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `envelopeId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/envelopeId.kat.json`
      - `bundleSha3_512`: `2608efe07f691b6614db5de7b81fc09712b2ea071e329aa90cb69bab43641a3c08bc354dd09608bae8d03ec64c8b3eb68d11beb8cfea0338b19772a57e8c6826`
      - `expectedDigestValue`: `13a2fc067b032e6ff850aa45261fdc08decf273cc85f462fedf6367c9b1a5c06d153026f7cf31a0a543a6d29ce215c41d24883584ebbafcb64f3c9310f6ffebb`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [6]
    - `id`: `fragmentCommitment`
    - `purpose`: `payload-fragment-commitment/v1`
    - `objectType`: `payload-fragment`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `payloadId`
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact registered fragment profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `fragmentProfileId`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `UINT64-BE`
        - `id`: 2
        - `semantic`: `fragment index`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `fragmentIndex`
        - `type`: `UINT64`
      - [2]
        - `encoding`: `UINT64-BE`
        - `id`: 3
        - `semantic`: `exact encoded fragment length`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `encodedLength`
        - `type`: `UINT64`
      - [3]
        - `encoding`: `RAW-OCTETS`
        - `id`: 4
        - `semantic`: `exact complete fragment bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 8590659620
          - `minimumBytes`: 4132
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `98713edcc48ae4c0f11fb274bd96d2eb65a32b086a9f3c307b703b1be8f7629f3270c014418bdaa5a5db0f49d6d9ec78a08e246ddff01a262b3048636b0eba65`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `fragmentCommitment`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/fragmentCommitment.kat.json`
      - `bundleSha3_512`: `11de0b21cc20a077e403245014cc372b0df36b9884acdcac728bbc2d8068f17e0009b86a9d593d65e7617072d96c882b6321ee36c0229fc590c1b08b031ce50c`
      - `expectedDigestValue`: `d79a34f80029249b4899166eb0ee545e5fe93beb2b517a2a32869216911aa8a92bf9cdbdc2f1353a88e5fc57c7a24ba5a23e0f390a392b12868cfe49d26bde71`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [7]
    - `id`: `merkleLeafHash`
    - `purpose`: `cohort-merkle-leaf/v1`
    - `objectType`: `cohort-merkle-leaf`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `fragmentCommitment`
      2. `participantSetId`
      3. `publicKeyRef`
      4. `shareCommitment`
      5. `stateId`
    - `fields`
      - [0]
        - `encoding`: `RAW-OCTETS`
        - `id`: 1
        - `semantic`: `exact single leaf marker byte 0x00`
        - `source`
          - `hex`: `00`
          - `kind`: `literal-hex`
        - `type`: `OCTETS`
      - [1]
        - `encoding`: `RFC8785`
        - `id`: 2
        - `semantic`: `exact canonical ADR 002 cohort leaf entry`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `8c620dd8c870e66f6905c32f626e64b91cb11fa8e0b57458f4ef8beb578c96b1713b8ccf1f2652084991eb705a97a87fcb9fa70376465c847b2f951edc00fb13`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `merkleLeafHash`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/merkleLeafHash.kat.json`
      - `bundleSha3_512`: `759299a0e32cdeec9b5d0fc643300fa9378eeb94c4c00243f70922d5e194e64559de6a143e71126e5c25abe1ac4560b3a43feb150bc24953cb194df8c00bb8fb`
      - `expectedDigestValue`: `4f38bb8d2431c985b7e33878e299ead5f33a39a573e82f5167bbf65073d7b22daddf7b254ba32adc547cfce34dedc43d334529d95b515e809d7f1e623c538392`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [8]
    - `id`: `merkleNodeHash`
    - `purpose`: `cohort-merkle-node/v1`
    - `objectType`: `cohort-merkle-node`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `merkleLeafHash`
    - `recursiveComposition`: true
    - `fields`
      - [0]
        - `encoding`: `RAW-OCTETS`
        - `id`: 1
        - `semantic`: `exact single node marker byte 0x01`
        - `source`
          - `hex`: `01`
          - `kind`: `literal-hex`
        - `type`: `OCTETS`
      - [1]
        - `encoding`: `RAW-OCTETS`
        - `id`: 2
        - `semantic`: `exact 64-byte left child hash`
        - `source`
          - `kind`: `member-hex-octets`
          - `member`: `leftChildHash`
        - `type`: `OCTETS`
      - [2]
        - `encoding`: `RAW-OCTETS`
        - `id`: 3
        - `semantic`: `exact 64-byte right child hash`
        - `source`
          - `kind`: `member-hex-octets`
          - `member`: `rightChildHash`
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `7e9a92f66006b752777f3120ef4b8a98c78b386ef2e71faaa997346f71613d039cc7107580b6833774cfac7f91aa4a851ecb936209084b6725b03b3e872bb29f`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `merkleNodeHash`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/merkleNodeHash.kat.json`
      - `bundleSha3_512`: `d4b455271bc219c28622a693bc6a082666886675373696dc8d4d43137ec24029d1cbb1602351f9d93d15851e5645b9d47a9c558cb85cf8390ee480490a363c7a`
      - `expectedDigestValue`: `ebec608c0bba7e76e4a2ae116cbc2d44326a4396d236d9108949d9a25c3988a2cc69ce267dfb46f5fe1702030cb0011ca88d4eed9336f9168edf8c12ca272915`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [9]
    - `id`: `merkleRoot`
    - `purpose`: `cohort-merkle-root/v1`
    - `objectType`: `cohort-merkle-root`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `merkleLeafHash`
      2. `merkleNodeHash`
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact tree profile QV-STATIC-BINARY-MERKLE-SHA3-512-v1`
        - `source`
          - `kind`: `literal-ascii`
          - `value`: `QV-STATIC-BINARY-MERKLE-SHA3-512-v1`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `ASCII`
        - `id`: 2
        - `semantic`: `exact digest profile QV-DIGEST-SHA3-512-v1`
        - `source`
          - `kind`: `literal-ascii`
          - `value`: `QV-DIGEST-SHA3-512-v1`
        - `type`: `ASCII_ID`
      - [2]
        - `encoding`: `UINT64-BE`
        - `id`: 3
        - `semantic`: `leaf count in 1..255`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `leafCount`
        - `type`: `UINT64`
      - [3]
        - `encoding`: `RAW-OCTETS`
        - `id`: 4
        - `semantic`: `exact 64-byte recursive tree hash`
        - `source`
          - `kind`: `member-hex-octets`
          - `member`: `root`
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `71a7d9821c78e0bc9fcd65fa4fd66aa4fe3f97aa8a38a46af68c0506a708c6d6ada9071bbc55f79b4cecf7ae3f395e4832fd43b0f9a5c0d5fccd3aff301f3a61`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `merkleRoot`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/merkleRoot.kat.json`
      - `bundleSha3_512`: `c82f0028733469af36392ef5ab66aa51c344b061ff425ba2ac47da2f3dd609ed797b86c6a446ebd92b3dacd484cb5ac267e19824ab28a088168724a90493afe3`
      - `expectedDigestValue`: `15954ebf27b6a3669c426d4ce1d5ea0d8a8040ccb07ad9e2b88db59daf4b671f8f16171ba17347e370efe50b110c79ec00d55d8930f7be79ac467a0dd9d96ec8`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [10]
    - `id`: `packageObjectId`
    - `purpose`: `package-object-id/v1`
    - `objectType`: `package-object`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact semantic package object type`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `objectType`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RFC8785`
        - `id`: 2
        - `semantic`: `exact canonical object bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `0e4be464563db9ff4642475893546f8bb5cf9ca0f8aef21387a871784cfd12e42d3a9b09d60a8b17495cdcc0fe5c25b1ab60010dce7606e9785b378e97efe645`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `packageObjectId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/packageObjectId.kat.json`
      - `bundleSha3_512`: `d11cc962e4039b7f77e13af160b7d95dec3084ea414bfd8fa29a5bacb3682f29eb6a2128d74086a2b448f2a30e377b132b7154aa65a6ace681ee7364f8a8f0b6`
      - `expectedDigestValue`: `024437e7a693779fb03981ff33bc3cf68a99bb84dbb3662894a6b145a946f895f82e523076ea49925aa03ecdaa93307219979713292c3cee23b1e53b8b658de8`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [11]
    - `id`: `packageSnapshotId`
    - `purpose`: `package-snapshot-id/v1`
    - `objectType`: `archive-package-snapshot`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `packageObjectId`
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact closed ArchivePackageSnapshotManifest canonical bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `canonicalManifestMembers`
      1. `criticalRoots`
      2. `inventory`
      3. `predecessorSnapshotRef`
      4. `schema`
      5. `snapshotProfileId`
      6. `snapshotStage`
      7. `version`
    - `forbiddenIdentity`: `inventory-only`
    - `excludesOwnReference`: true
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `33c6c7a190bdc8b9c9a6292b2780e755703254e6055a75d35306cc1e5336cf79f6d17d96a841d409b5eee02ba827b258edac88e23ff43cd36e6a6aecffc42e84`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `packageSnapshotId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/packageSnapshotId.kat.json`
      - `bundleSha3_512`: `37ed6d293d76bab4bdced5cd4213b679a2542e42bdcd658e869ff64900a4f3470ab1931014cfaeed3bf45980241cca922ad6d53368891e7a3836dfb74972c67b`
      - `expectedDigestValue`: `0618112979a50361f0dd216ab625202ca6af5ead4c9cc8389b19f6501764293e5c33102dc442c7744c8982b2db295fa764cd68d6cb6737ea7f992452b9042bd0`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [12]
    - `id`: `participantSetId`
    - `purpose`: `participant-set-id/v1`
    - `objectType`: `participant-set`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `publicKeyRef`
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact ParticipantSet bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `0a2531bf2049d206640959b4d3090cd54bd2251451c7e6cd9399734245348d8efd1065783a3663ae063a19ab88751d5f50b3dabe0b603031c0aa6fedae236b77`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `participantSetId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/participantSetId.kat.json`
      - `bundleSha3_512`: `f461e416c4cca22b7ea62689576facfcf3dcaabcb82b6f980aeb5a59ed95a04a02b6f825b0d7ce99f3f6a1516debfea97c9c1721b5f9ad6abaf405c9a3bbbecb`
      - `expectedDigestValue`: `990b263bea7890f43c2b893d05075eec9b3c95f132e71fc66994ca1ec9232c112331894ee3b30f2c749c7fba520b8fb2bbd456ba18e0033e60283d327f3c05aa`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [13]
    - `id`: `payloadId`
    - `purpose`: `payload-id/v1`
    - `objectType`: `immutable-payload`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact immutable payload frame profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `payloadFrameProfileId`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RAW-OCTETS`
        - `id`: 2
        - `semantic`: `exact complete validated immutable payload frame bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 17181311000
          - `minimumBytes`: 40
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `75eba8befa53f52dee435dcf5bfdc8eb7dfee916e6679303b0709faa85d75e4f1c619d5125f5e375fcb8a5b2220b4dcdb33df129f89e5b7c8da9e413809f1dab`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `payloadId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/payloadId.kat.json`
      - `bundleSha3_512`: `234fc82c5e3e0aa837d39f73857b9c39e9930c2af7809a42edcccbd5f05bbae3c81ecaef326bae1b50c29d1e29329adf1688584fcd4bcab8b4133de39fa2ccc3`
      - `expectedDigestValue`: `5692d374b2c1000d67bc5eaa39fb17e4b7308bed2f91d8b14885ed9fac8892a5d742d6e8a340270cbd17c460e0c85aecee73fc72b5c131b2d5697e9639e77f1d`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [14]
    - `id`: `publicDescriptionRef`
    - `purpose`: `public-description-id/v1`
    - `objectType`: `public-description`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact explicitly disclosed PublicDescription canonical bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `1a862303b76a8af2739bcf27f07e537b3d30e8dfc453e4e5203815599298c4e7a3e70a208a007ea42a754d8ad5fe9264128d12b21c164c4b5dec7b8476076dbe`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `publicDescriptionRef`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/publicDescriptionRef.kat.json`
      - `bundleSha3_512`: `3de64583a241182fbd61b9cb7892f6e625d0abc6fa623dfbcc3d2ec35c05856007c6cf3e2895ae2880ca7f36c51329ea9050f2978b01cf12164f6cad07876bc4`
      - `expectedDigestValue`: `c92f9468893b2983e0834ffb1c655b605db6b6df6df04af0c5bb102ccb31e59874f7819135b4724d3f1c8dda5081395fce5c6f4a1cf11d69ef404e5f04a79227`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [15]
    - `id`: `publicKeyRef`
    - `purpose`: `public-key-reference/v1`
    - `objectType`: `public-key`
    - `ownerAdr`: `001`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `keyObjectGeneration`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `keyObjectGeneration`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `ASCII`
        - `id`: 2
        - `semantic`: `publicKeySuiteId`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `publicKeySuiteId`
        - `type`: `ASCII_ID`
      - [2]
        - `encoding`: `ASCII`
        - `id`: 3
        - `semantic`: `publicKeyEncodingId`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `publicKeyEncodingId`
        - `type`: `ASCII_ID`
      - [3]
        - `encoding`: `RAW-OCTETS`
        - `id`: 4
        - `semantic`: `exact canonical public-key bytes`
        - `source`
          - `kind`: `member-hex-octets`
          - `member`: `canonicalPublicKeyBytes`
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `c371a466f1fdb5c7957401722d19191b9f1dd20d2b2afe6d69b70a4e2ea288f7a807a8fc18323d3760553acbafeba82cb4243be715df2be8a262e90c64f66f82`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `publicKeyRef`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/publicKeyRef.kat.json`
      - `bundleSha3_512`: `875e8545e9b2179e0d19ce7ec06f2ec71e3e425bc7d4b7df443bfc81172a1192ab9f728d0584cef5bd079f58d9647209bc27029766e08141f528cd7f85d96499`
      - `expectedDigestValue`: `418115aa7ad5c9160e738a67b9b264e02d90470e74b0b0b20a26b277994e70ba540908fc0b494ff848600f6598982f6548dc6073a157945e504733a96eb2b3ba`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [16]
    - `id`: `recoveryRouteId`
    - `purpose`: `recovery-route-id/v1`
    - `objectType`: `recovery-route`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact RecoveryRouteDescriptor bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `70723d606d298ba004a2a328f93893524c022159cced690b14fec47948bb7a3e62e676e1a13318c34330264c025a8649df1b76d9341cb412be83b19662f8005e`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `recoveryRouteId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/recoveryRouteId.kat.json`
      - `bundleSha3_512`: `a1871465593d60613cca56bac053e8868601378fc0cffc0b9ebc1644b8ae068601fc323fe611035b88b740ff48491e4808b714c4cb409a3d7b14efbd0986e952`
      - `expectedDigestValue`: `bddb7edba626f8f54797122b8a4f55312e0f7585f89f75ea68f88e8e59d2519b060ec8450acaa7a4efe5182fde951b79a476624e593403185eddc0e421745f8e`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [17]
    - `id`: `representationEntryId`
    - `purpose`: `representation-entry-id/v1`
    - `objectType`: `representation-entry`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact representation-entry byte-domain literal`
        - `source`
          - `kind`: `literal-ascii`
          - `value`: `QV-REPRESENTATION-ENTRY-BYTES-v1`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `UINT64-BE`
        - `id`: 2
        - `semantic`: `exact encoded representation-entry length`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `encodedLength`
        - `type`: `UINT64`
      - [2]
        - `encoding`: `RAW-OCTETS`
        - `id`: 3
        - `semantic`: `exact complete representation-entry bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 17179869184
          - `minimumBytes`: 0
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `aadc5720ab4ab1963b73d27ae71d01c63b6c3a602244b748e3f438dd7e4f1e91f7f821db33beb7f30ad1990eb48b0e7cdbe5a7897032bd811e0d3206b82bbc4a`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `representationEntryId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/representationEntryId.kat.json`
      - `bundleSha3_512`: `a44dac1c3634a850e1614804697c605f2bfc31f6965ba3afe2c99eadf3e291a8a366efa2a21409d53b17ec23bf2b64a49126a17545a9fe0f120de6b3645f994e`
      - `expectedDigestValue`: `362f4ce2522fb8c12256c9375a1dda4b3042ca80c7feb781e12d7ede0b10fde385286fa642a737e323ef03044d2f7f19d05fb134401193e7bf2ee22135f2e3e6`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [18]
    - `id`: `representationManifestRef`
    - `purpose`: `representation-manifest-commitment/v1`
    - `objectType`: `representation-manifest`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact private representation profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `profile`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RAW-OCTETS`
        - `id`: 2
        - `semantic`: `exact 32-byte representation salt`
        - `source`
          - `kind`: `member-hex-octets`
          - `member`: `salt`
        - `type`: `OCTETS`
      - [2]
        - `encoding`: `RFC8785`
        - `id`: 3
        - `semantic`: `exact closed private representation manifest canonical bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `c6cd4db8411470461c19726232a2942587d29ca90011595998b31e82bf8e14f96f9ea7fde271efd21af76666ac3a1545e221ecc36edf122929f4ed59200c65c5`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `representationManifestRef`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/representationManifestRef.kat.json`
      - `bundleSha3_512`: `71f5c436a61f99464931565786b729793935f019c41232b0551e680456391afc1ce9111570ebfc5e1ff8f2ab569ba5fcf126a089c88848845a4c52d8b0c68881`
      - `expectedDigestValue`: `713a17991c444eaa379d7760d1da649e557ed06bbb8ef678383cbf5d08764459730b569049ec02130505bf746b853bf202d4ce01fee620ee230873b705838c13`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [19]
    - `id`: `shareCommitment`
    - `purpose`: `recovery-share-commitment/v1`
    - `objectType`: `recovery-share`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      - (empty)
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact registered share profile identifier`
        - `source`
          - `kind`: `member-ascii`
          - `member`: `shareProfileId`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `UINT64-BE`
        - `id`: 2
        - `semantic`: `nonzero GF(256) share coordinate`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `shareCoordinate`
        - `type`: `UINT64`
      - [2]
        - `encoding`: `UINT64-BE`
        - `id`: 3
        - `semantic`: `exact encoded share length`
        - `source`
          - `kind`: `member-uint64`
          - `member`: `encodedLength`
        - `type`: `UINT64`
      - [3]
        - `encoding`: `RAW-OCTETS`
        - `id`: 4
        - `semantic`: `exact complete fixed-width share bytes`
        - `source`
          - `kind`: `external-artifact-bytes`
          - `maximumBytes`: 41
          - `minimumBytes`: 41
        - `type`: `OCTETS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `43e05fb75adbefdfd272e227f2f2d708bc3821f8b7d355e2b2e8df25b70916f0d82ce1537d4cb74c7c00257e5925188a61766adeedacc4bc825c7c6817f88184`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `shareCommitment`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/shareCommitment.kat.json`
      - `bundleSha3_512`: `00bcee367581e6cb6c49d6080a0782561e6d98dccf1bed2a8cdbd4afb59a2846d51fe9f666576e73b79e820c199e2952798feb81ee2347fb92764be60e18b123`
      - `expectedDigestValue`: `1aa2d6e92d8e61ed681f80e1ed4ece0f673153d01279b0c791b67677225de91d5b527b39f5f640e9ec03f8979b03549e4022d834a59cf9ab7750446eb06b285c`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [20]
    - `id`: `signatureRequestMatchingDigest`
    - `purpose`: `signature-request-match/v1`
    - `objectType`: `signature-request-match`
    - `ownerAdr`: `010`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `publicKeyRef`
    - `fields`
      - [0]
        - `encoding`: `ASCII`
        - `id`: 1
        - `semantic`: `exact signing-request transport profile identifier`
        - `source`
          - `kind`: `literal-ascii`
          - `value`: `QV-SIGNATURE-REQUEST-v1`
        - `type`: `ASCII_ID`
      - [1]
        - `encoding`: `RFC8785`
        - `id`: 2
        - `semantic`: `exact canonical SignatureInput bytes; transport matching only and never a signature prehash`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `786cc2b3bb01cd1b786df4977a2ae56b4da501bfa85eeca7276d24603034b291866429cb312ea528983e08718f4a2c015500c9b305843fea3815b7c024df7c18`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `signatureRequestMatchingDigest`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/signatureRequestMatchingDigest.kat.json`
      - `bundleSha3_512`: `13ba70ea7f52dfa33b2bab895a7f787e36bd67ba740c245056970ac73a7507cab32b64f6386311dd4bc9d10a3f4c0aa9c1e210148ec9f760d454bcd57220f8b4`
      - `expectedDigestValue`: `d587bf7e41190aa5f6de0785ace16e86da58a04e2776b4499e7bc05e0fccc9e9927146b8f42b8f2412c76696e371159c5a684a0d8a12e3d997714aada344c296`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
  - [21]
    - `id`: `sourceEvidenceId`
    - `purpose`: `source-evidence-id/v1`
    - `objectType`: `source-evidence`
    - `ownerAdr`: `001`
    - `eligibility`: `reserved-disabled`
    - `dependsOn`
      - (empty)
    - `fields`: null
  - [22]
    - `id`: `stateId`
    - `purpose`: `archive-state-id/v1`
    - `objectType`: `archive-state`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `dependsOn`
      1. `envelopeId`
      2. `payloadId`
      3. `publicDescriptionRef`
      4. `representationManifestRef`
    - `fields`
      - [0]
        - `encoding`: `RFC8785`
        - `id`: 1
        - `semantic`: `exact ArchiveState bytes`
        - `source`
          - `kind`: `canonical-source-object`
        - `type`: `CANONICAL_JCS`
    - `sourceContract`
      - `bundlePath`: `docs/schema/v3/preimage-sources/registry.json`
      - `entrySha3_512`: `d6e79a3db77fcf078b611bb7fefc0936490732fb2b3dd24fcb52cd86c4d154f36eda1369b3a9e86733a206d87cc85e85107b7f6aae81c61156a8c24e559deba0`
      - `format`: `quantum-vault-v3-preimage-source-registry/v1`
      - `preimageId`: `stateId`
    - `conformanceVector`
      - `bundlePath`: `docs/schema/corpus/v3/preimages/stateId.kat.json`
      - `bundleSha3_512`: `42ebb5510b4e334c0070f78c29165c747b13bddc209dbef22dc6fa0698587109d8feeaa37606e879ef68653469a0afe8d2d01a2faed9f2954f294863bf69e4cf`
      - `expectedDigestValue`: `80bf66a6f961b53d97dfb93ec7804996aa03b565fb72c14f9666a70111ce77f9b89ab2eef4dfcd318bbae09679fcba8ff68de17da8d34561bbdc21e695221112`
      - `vectorProfile`: `QV-PREIMAGE-KAT-v1`
<!-- /qv-block -->

Registered object types:

<!-- qv-block id=registry-object-types -->
- `format`: `quantum-vault-v3-object-type-registry/v1`
- `status`: `proposed`
- `objectBagPolicy`
  - `isObjectType`: false
  - `identityPurpose`: null
  - `claimEligible`: false
  - `ownerAdr`: `006`
- `objectTypes`
  - [0]
    - `id`: `action-policy`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [1]
    - `id`: `archive-approval-policy`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [2]
    - `id`: `archive-package-snapshot`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-snapshot-id/v1`
  - [3]
    - `id`: `archive-state`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `archive-state-id/v1`
    - `schema`: `quantum-vault-archive-state/v3`
    - `requiredMembers`
      1. `archiveApprovalPolicyRef`
      2. `archiveId`
      3. `archiveStateProfileId`
      4. `canonicalizationProfileId`
      5. `cryptoSuiteId`
      6. `disclosurePolicyId`
      7. `envelopeRef`
      8. `formatGeneration`
      9. `governanceRootRef`
      10. `minimumDisclosureProfileId`
      11. `operatingProfileId`
      12. `payloadRef`
      13. `publicDescriptionRef`
      14. `representationManifestRef`
      15. `representationProfileId`
      16. `schema`
      17. `version`
  - [4]
    - `id`: `audit-scope`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [5]
    - `id`: `build-artifact`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `build-artifact-id/v1`
  - [6]
    - `id`: `cohort-merkle-leaf`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `cohort-merkle-leaf/v1`
  - [7]
    - `id`: `cohort-merkle-node`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `cohort-merkle-node/v1`
  - [8]
    - `id`: `cohort-merkle-root`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `cohort-merkle-root/v1`
  - [9]
    - `id`: `continuity-statement`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
    - `identityPurpose`: `continuity-id/v1`
  - [10]
    - `id`: `crypto-policy-issuance-policy`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [11]
    - `id`: `crypto-policy-snapshot`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [12]
    - `id`: `custody-action-policy`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [13]
    - `id`: `custody-activation-plan`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [14]
    - `id`: `custody-capsule-acceptance`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [15]
    - `id`: `custody-ceremony-plan`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [16]
    - `id`: `custody-ceremony-result`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `custody-ceremony-result-id/v1`
  - [17]
    - `id`: `custody-cohort`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `custody-cohort-id/v1`
    - `schema`: `quantum-vault-custody-cohort/v3`
    - `requiredMembers`
      1. `archiveId`
      2. `ceremonyResultRef`
      3. `custodySchemeId`
      4. `distributionNonce`
      5. `fragmentCount`
      6. `fragmentProfileId`
      7. `fragmentRecoveryCount`
      8. `indexProfileId`
      9. `outputCardinality`
      10. `participantSetRef`
      11. `recoveryRouteRef`
      12. `recoverySecretProfileId`
      13. `rootDescriptor`
      14. `schema`
      15. `shareCount`
      16. `shareEpoch`
      17. `shareProfileId`
      18. `shareThreshold`
      19. `stateRef`
      20. `version`
    - `fixedIndexProfileId`: `QV-CONTIGUOUS-CAPSULE-INDEX-v1`
  - [18]
    - `id`: `envelope`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `envelope-id/v1`
  - [19]
    - `id`: `evidence-record`
    - `ownerAdr`: `120`
    - `eligibility`: `reserved-disabled`
  - [20]
    - `id`: `evidence-renewal-policy`
    - `ownerAdr`: `120`
    - `eligibility`: `reserved-disabled`
  - [21]
    - `id`: `evidence-renewal-request`
    - `ownerAdr`: `120`
    - `eligibility`: `reserved-disabled`
  - [22]
    - `id`: `governance-policy`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [23]
    - `id`: `governance-root`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [24]
    - `id`: `governance-statement`
    - `ownerAdr`: `100`
    - `eligibility`: `reserved-disabled`
  - [25]
    - `id`: `immutable-payload`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `payload-id/v1`
  - [26]
    - `id`: `implementation-manifest`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [27]
    - `id`: `offline-input-archive`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [28]
    - `id`: `package-object`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
  - [29]
    - `id`: `participant-set`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `participant-set-id/v1`
  - [30]
    - `id`: `payload-fragment`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `payload-fragment-commitment/v1`
  - [31]
    - `id`: `provenance`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [32]
    - `id`: `public-description`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `public-description-id/v1`
  - [33]
    - `id`: `public-key`
    - `ownerAdr`: `001`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `public-key-reference/v1`
  - [34]
    - `id`: `recipient-route-acceptance`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [35]
    - `id`: `recovery-closure`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `recovery-closure-id/v1`
  - [36]
    - `id`: `recovery-route`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `recovery-route-id/v1`
  - [37]
    - `id`: `recovery-share`
    - `ownerAdr`: `011`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `recovery-share-commitment/v1`
  - [38]
    - `id`: `release-evidence-snapshot`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [39]
    - `id`: `release-preservation-inventory`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [40]
    - `id`: `representation-entry`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `representation-entry-id/v1`
  - [41]
    - `id`: `representation-manifest`
    - `ownerAdr`: `007`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `representation-manifest-commitment/v1`
  - [42]
    - `id`: `reproduction`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [43]
    - `id`: `sbom-envelope`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [44]
    - `id`: `signature-request-match`
    - `ownerAdr`: `010`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `signature-request-match/v1`
  - [45]
    - `id`: `source-evidence`
    - `ownerAdr`: `001`
    - `eligibility`: `reserved-disabled`
    - `identityPurpose`: `source-evidence-id/v1`
  - [46]
    - `id`: `stewardship-decision`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [47]
    - `id`: `stewardship-policy`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [48]
    - `id`: `test-evidence`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
  - [49]
    - `id`: `transformation-attestation`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [50]
    - `id`: `transformation-plan`
    - `ownerAdr`: `110`
    - `eligibility`: `reserved-disabled`
  - [51]
    - `id`: `vulnerability-snapshot`
    - `ownerAdr`: `015`
    - `eligibility`: `proposed-disabled`
    - `identityPurpose`: `package-object-id/v1`
    - `identityFamily`: `package-object`
<!-- /qv-block -->

Registered algorithms and profiles:

<!-- qv-block id=registry-algorithms -->
- `format`: `quantum-vault-v3-algorithm-registry/v1`
- `status`: `proposed`
- `algorithms`

  | id | kind | ownerAdr | eligibility | standardEdition | parameterSet | mode | nativeContextHex | prehashAllowed | publicKeyBytes | signatureBytes | keyObjectProfile | suiteCode | carrierProfileId | sealingContextProfileId | sealingContextCode | semanticRegistry | outputBytes |
  | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
  | `ML-DSA-87-FIPS204-PURE-v1` | `signature-suite` | `010` | `proposed-disabled` | `NIST-FIPS-204-final-2024-08-13` | `ML-DSA-87` | `Pure-ML-DSA` | `` | false | 2592 | 4627 | `quantum-vault-v3-ml-dsa-87-key-profile/v1` |  |  |  |  |  |  |
  | `QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1` | `archive-suite` | `009` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
  | `QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1` | `sealed-carrier-suite` | `004` | `proposed-disabled` |  |  |  |  |  |  |  |  | 1 | `QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1` | `QV-SEALED-CAPSULE-CONTEXT-v1` | 1 | `docs/schema/v3/m2/sealed-carrier-registry.json` |  |
  | `QV-DIGEST-SHA3-512-v1` | `core-digest` | `001` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  | 64 |
  | `QV-PAYLOAD-AES-256-GCM-CHUNKED-v1` | `payload-suite` | `009` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
  | `QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1` | `slot-suite` | `009` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
  | `QV-SLOT-SET-KMAC256-v1` | `slot-set-authentication` | `009` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  | 32 |
  | `QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1` | `slot-suite` | `009` | `proposed-disabled` |  |  |  |  |  |  |  |  |  |  |  |  |  |  |

- `profiles`
  - [0]
    - `id`: `QV-CONTIGUOUS-CAPSULE-INDEX-v1`
    - `kind`: `index-profile`
    - `ownerAdr`: `006`
    - `eligibility`: `proposed-disabled`
    - `mapping`
      - `capsuleIndex`: `0..outputCardinality-1`
      - `fragmentIndex`: `capsuleIndex`
      - `shareCoordinate`: `capsuleIndex+1`
    - `compatibleTreeProfileId`: `QV-STATIC-BINARY-MERKLE-SHA3-512-v1`
  - [1]
    - `id`: `QV-STATIC-BINARY-MERKLE-SHA3-512-v1`
    - `kind`: `merkle-tree-profile`
    - `ownerAdr`: `002`
    - `eligibility`: `proposed-disabled`
    - `digestAlgorithmId`: `QV-DIGEST-SHA3-512-v1`
    - `leafCountMinimum`: 1
    - `leafCountMaximum`: 255
    - `maximumProofSiblings`: 8
    - `splitRule`: `largest-power-of-two-strictly-less-than-leaf-count`
    - `singletonProofSiblingCount`: 0
    - `emptyTreeAllowed`: false
    - `duplicateLastLeafAllowed`: false
  - [2]
    - `id`: `ml-kem-recipient`
    - `kind`: `slot-variant`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `schema`: `quantum-vault-envelope-slot/v3`
    - `requiredMembers`
      1. `kemCiphertext`
      2. `recipientAcceptanceKeyRef`
      3. `recipientKeyRef`
      4. `schema`
      5. `slotId`
      6. `slotKind`
      7. `slotSuiteId`
      8. `version`
      9. `wrappedDEK`
    - `forbiddenMembers`
      1. `recoveryRouteRef`
  - [3]
    - `id`: `quantum-vault-recovery-route/v3`
    - `kind`: `recovery-route-schema`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `schema`: `quantum-vault-recovery-route/v3`
    - `requiredMembers`
      1. `archiveId`
      2. `recoverySecretProfileId`
      3. `routeNonce`
      4. `schema`
      5. `thresholdSlotSuiteId`
      6. `version`
  - [4]
    - `id`: `threshold-recovery`
    - `kind`: `slot-variant`
    - `ownerAdr`: `009`
    - `eligibility`: `proposed-disabled`
    - `schema`: `quantum-vault-envelope-slot/v3`
    - `requiredMembers`
      1. `recoveryRouteRef`
      2. `schema`
      3. `slotId`
      4. `slotKind`
      5. `slotSuiteId`
      6. `version`
      7. `wrappedDEK`
    - `forbiddenMembers`
      1. `kemCiphertext`
      2. `recipientAcceptanceKeyRef`
      3. `recipientKeyRef`
<!-- /qv-block -->

### 3.3 The cohort Merkle tree

The cohort commits to the capsules by a static binary Merkle tree over `leafCount` leaves in capsule-index order (RFC 9162 section 2.1 shape: a range of more than one leaf splits at the largest power of two below its size, the left subtree hashing the first part). A leaf is the framed digest of its canonical leaf entry (purpose `cohort-merkle-leaf/v1`), an interior node the framed digest of its two child hashes (purpose `cohort-merkle-node/v1`), and the committed root is the framed digest of the leaf count and the recursive root (purpose `cohort-merkle-root/v1`); all three purposes are in the table above. A **proof** is one byte holding the sibling count followed by that many 64-byte sibling hashes, ordered from the leaf upward; the count must equal the exact number the leaf's position requires. In the descriptor of a QVIC the proof is carried as lowercase hexadecimal.

<!-- qv-block id=merkle-constants -->

| name | value |
| --- | --- |
| `COHORT_MERKLE_TREE_PROFILE_ID` | `QV-STATIC-BINARY-MERKLE-SHA3-512-v1` |
| `COHORT_MERKLE_HASH_ALGORITHM_ID` | `QV-DIGEST-SHA3-512-v1` |
| `COHORT_MERKLE_MAXIMUM_LEAVES` | 255 |
| `COHORT_MERKLE_MAXIMUM_SIBLINGS` | 8 |
| `COHORT_MERKLE_HASH_BYTES` | 64 |
| `COHORT_MERKLE_PROOF_MAXIMUM_BYTES` | 513 |
| `COHORT_MERKLE_ERROR_CODES` | `{"CONFLICT":"merkle-index-conflict","INVALID_LEAF":"merkle-leaf-invalid","INVALID_PROOF":"merkle-proof-invalid","INVALID_ROOT":"merkle-root-invalid","RESOURCE_LIMIT":"merkle-resource-limit","ROOT_MISMATCH":"merkle-root-mismatch"}` |

<!-- /qv-block -->

## 4. Wire formats

### 4.1 QVRP: the private representation

The representation is the plaintext of the payload: a fixed header, a canonical manifest, and the entries in manifest order, each preceded by its 8-byte length. Entry identities, the path profile and the validation order are part of the profile.

<!-- qv-block id=qvrp-representation -->
- `profileId`: `QV-PRIVATE-REPRESENTATION-v1`
- `wireProfileId`: `QV-PRIVATE-REPRESENTATION-STREAM-v1`
- `manifestSchema`: `quantum-vault-private-representation-manifest/v3`
- `entryObjectType`: `representation-entry`
- `entryIdentity`
  - `purposeId`: `representation-entry-id/v1`
  - `preimageId`: `representationEntryId`
  - `preimageProfileId`: `qv-hash-frame-v1`
  - `digestAlgorithmId`: `QV-DIGEST-SHA3-512-v1`
  - `fields`

    | id | type | source | value |
    | --- | --- | --- | --- |
    | 1 | `ASCII_ID` | `literal` | `QV-REPRESENTATION-ENTRY-BYTES-v1` |
    | 2 | `UINT64` | `exact-entry-length` |  |
    | 3 | `OCTETS` | `exact-entry-bytes` |  |

- `manifestSalt`
  - `bytes`: 32
  - `encoding`: `64-lowercase-hexadecimal-characters`
  - `generation`: `fresh qualified CSPRNG output for every new representation manifest; caller supplied deterministic salt is test-only and no production creator may accept it`
  - `reuse`: `forbidden across distinct representation creation transactions`
- `header`
  - `fixedBytes`: 24
  - `fields`

    | offset | bytes | name | encoding | value |
    | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVRP` |
    | 4 | 2 | `version` | `UINT16_BE` | 1 |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |
    | 8 | 4 | `manifestLength` | `UINT32_BE` |  |
    | 12 | 4 | `entryCount` | `UINT32_BE` |  |
    | 16 | 8 | `aggregateEntryBytes` | `UINT64_BE` |  |

- `bodyOrder`
  1. `canonicalManifest[manifestLength]`
  2. `for each manifest entry in order: UINT64_BE(entryLength) || exactEntryBytes[entryLength]`
- `pathProfile`
  - `characterSet`: `portable-ASCII-subset-without-whitespace`
  - `normalization`: `none`
  - `separator`: `/`
  - `minimumPathBytes`: 1
  - `maximumPathBytes`: 1024
  - `minimumSegments`: 1
  - `maximumSegments`: 32
  - `minimumSegmentBytes`: 1
  - `maximumSegmentBytes`: 128
  - `segmentPattern`: `^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$`
  - `rejectAsciiCaseFoldDuplicates`: true
  - `asciiCaseFold`: `for each ASCII byte map 0x41 through 0x5a to byte+0x20 and leave every other permitted byte unchanged`
  - `rejectAncestorDescendantCollisions`: true
  - `prefixCollisionRule`: `insert path segments into both exact-byte and asciiCaseFold prefix tries; reject when an existing terminal is encountered before the candidate ends or the candidate ends at a node with descendants, so a and a/b and their ASCII-fold equivalents cannot coexist`
  - `rejectLeadingDot`: true
  - `rejectTrailingDotOrSpace`: true
  - `rejectDotSegments`: true
  - `rejectWhitespace`: true
  - `rejectAbsoluteDriveBackslashColonControlOrNonAscii`: true
  - `rejectWindowsDeviceBasenameBeforeFirstDot`
    1. `AUX`
    2. `COM1`
    3. `COM2`
    4. `COM3`
    5. `COM4`
    6. `COM5`
    7. `COM6`
    8. `COM7`
    9. `COM8`
    10. `COM9`
    11. `CON`
    12. `LPT1`
    13. `LPT2`
    14. `LPT3`
    15. `LPT4`
    16. `LPT5`
    17. `LPT6`
    18. `LPT7`
    19. `LPT8`
    20. `LPT9`
    21. `NUL`
    22. `PRN`
  - `ordering`: `strict ascending unsigned ASCII bytes of the complete logical path`
- `mediaTypeProfile`
  - `nullable`: true
  - `parametersAllowed`: false
  - `lowercaseAsciiOnly`: true
  - `maximumBytes`: 127
  - `pattern`: ``^[a-z0-9!#$%&'*+.^_`|~-]+/[a-z0-9!#$%&'*+.^_`|~-]+$``
  - `semantics`: `descriptive-only-not-executable`
- `limits`
  - `minimumEntries`: 1
  - `maximumEntries`: 4096
  - `manifestMaximumBytes`: 1048552
  - `headerAndManifestMaximumBytes`: 1048576
  - `streamMaximumBytes`: 17179869184
  - `entryLengthPrefixBytes`: 8
  - `dynamicInvariant`: `24 + manifestLength + 8*entryCount + aggregateEntryBytes <= 17179869184`
- `validationOrder`
  1. `authenticate-complete-qenc-payload-before-representation-interpretation-or-release`
  2. `preflight-qvrp-total-and-control-region-bounds`
  3. `parse-fixed-header-and-reject-unknown-version-flags-or-trailing-bytes`
  4. `strict-rfc8785-jcs-decode-and-closed-schema-validation`
  5. `validate-ascii-path-profile-case-fold-uniqueness-and-byte-order`
  6. `validate-count-length-sum-and-stream-geometry`
  7. `recompute-every-representation-entry-id-from-exact-bytes`
  8. `recompute-representation-manifest-reference-and-compare-archive-state`
  9. `extract-only-through-explicit-root-exclusive-create-and-symlink-safe-component-walk`
<!-- /qv-block -->

### 4.2 QVSH: the share

One Shamir share of the 32-byte recovery secret over GF(2^8) with the AES polynomial. The coordinate is the capsule index plus one.

<!-- qv-block id=qvsh-share -->
- `profileId`: `QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1`
- `purpose`: `threshold-secrecy-for-one-32-byte-recovery-secret`
- `field`
  - `construction`: `GF(2)[x]/(x^8+x^4+x^3+x+1)`
  - `modulus`: `0x11b`
  - `basis`: `polynomial-byte-basis-bit-i-is-coefficient-of-x^i`
  - `addition`: `bitwise-xor`
  - `multiplication`: `carryless-shift-left-and-reduce-high-bit-with-0x1b`
  - `zeroInverse`: `error`
  - `nonzeroInverse`: `a^254`
  - `logTableOrGeneratorNormative`: false
- `parameters`
  - `secretBytes`: 32
  - `minimumThreshold`: 2
  - `maximumThreshold`: 254
  - `minimumShareCount`: 3
  - `maximumShareCount`: 255
  - `invariant`: `2 <= threshold < shareCount <= 255`
  - `coordinate`: `capsuleIndex + 1`
- `dealer`
  - `polynomialPerSecretByte`: `p_b(z)=s_b XOR sum(d=1..threshold-1, a_b_d * z^d)`
  - `coefficientSampling`: `every a_b_d is independently uniform over all 256 field elements including zero`
  - `coefficientReuseAcrossBytesOrCohorts`: `forbidden`
  - `honestDealerSelfCheck`: `before output commit, recompute every QVSH directly from the retained recovery secret and coefficient matrix, reconstruct from the lowest threshold coordinates, constant-time compare all 32 recovered bytes with the retained secret, and evaluate and compare the reconstructed interpolant at every remaining coordinate; reconstruct the exact padded QVPL source from the lowest recoveryCount produced QVFR bodies, require its virtual tail to be zero, compare its first originalLength bytes with the retained exact QVPL frame, re-encode that reconstructed source and compare every produced QVFR in increasing fragmentIndex; then open the unique threshold slot, authenticate the complete canonical slot-set tag, authenticate every QVPL record, strictly parse the complete QVRP, recompute every representation-entry identity and the representation-manifest identity, and require the exact payload archive representation envelope state closure and sole internal QVRP manifest commitment to payload-header and state joins; any mismatch aborts and rolls back the complete creation transaction before any output commit`
  - `selfCheckClaim`: `detects implementation and transaction faults in an honest local dealer only; it is not a malicious-dealer proof or VSS`
- `wire`
  - `fixedBytes`: 41
  - `fields`

    | offset | bytes | name | encoding | value | minimum | maximum |
    | --- | --- | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVSH` |  |  |
    | 4 | 2 | `version` | `UINT16_BE` | 1 |  |  |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |  |  |
    | 8 | 1 | `coordinate` | `UINT8` |  | 1 | 255 |
    | 9 | 32 | `evaluations` | `OCTETS` |  |  |  |

- `reconstruction`
  - `candidateOrdering`: `strict ascending coordinate`
  - `basisSubset`: `lowest threshold distinct authenticated coordinates`
  - `secretEvaluationPoint`: 0
  - `interpolationFormula`: `for basis coordinates x_i and byte evaluations y_i,b: p_b(z)=XOR_i(y_i,b * product_(m!=i)((z XOR x_m) * inverse(x_i XOR x_m))); recovered secret byte is p_b(0); all operations are in GF(0x11b) and duplicate coordinates are rejected before inversion`
  - `extraShareRule`: `evaluate the unique degree-less-than-threshold interpolant at every extra authenticated coordinate and fail on any mismatch`
  - `extraShareWorkSchedule`: `visit every authenticated extra in increasing coordinate order without early exit; evaluate and full-byte constant-time compare all 32 bytes, OR each difference into one irreversible mismatch accumulator, execute exactly extraShareCount evaluations and 32*extraShareCount byte comparisons, then return one fixity-failed after the complete traversal when the accumulator is nonzero; expose no mismatch coordinate and perform no subset search`
  - `duplicateCoordinateRule`: `identical duplicate counts once; any byte conflict at one coordinate fails the cohort`
  - `tooFewSharesRule`: `report insufficient-share-coverage and never attempt slot opening`
- `securityClaims`
  - `thresholdSecrecy`: `honest-dealer-information-theoretic-against-fewer-than-threshold-shares`
  - `maliciousDealerConsistency`: `not-established`
  - `vss`: `not-established`
  - `shareAuthentication`: `the separate SHA3-512 commitment and cohort Merkle membership bind bytes only after the state and cohort root are independently authenticated; neither mechanism proves correct dealing`
  - `zeroization`: `best-effort-in-managed-runtimes-no-physical-erasure-claim`
<!-- /qv-block -->

### 4.3 QVFR: the fragment

One Reed-Solomon fragment of the exact QVPL frame over GF(2^8) with the 0x11d polynomial, systematic generator matrix as in RFC 5510 sections 8.1 to 8.2.1 and 8.4 (only that field and matrix construction is reused). The source is cut into blocks of `recoveryCount × 4096` bytes with a virtual zero tail.

<!-- qv-block id=qvfr-fragment -->
- `profileId`: `QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1`
- `codecCode`: 1
- `purpose`: `erasure-availability-for-the-exact-immutable-qenc-payload-frame`
- `field`
  - `construction`: `GF(2)[x]/(x^8+x^4+x^3+x^2+1)`
  - `modulus`: `0x11d`
  - `primitiveElement`: `0x02`
  - `basis`: `polynomial-byte-basis-bit-i-is-coefficient-of-x^i`
  - `addition`: `bitwise-xor`
  - `multiplication`: `carryless-shift-left-and-reduce-high-bit-with-0x1d`
  - `zeroInverse`: `error`
  - `nonzeroInverse`: `a^254`
- `matrix`
  - `indexBase`: 0
  - `vandermonde`: `V[i,j]=alpha^((i*j) mod 255) for 0<=i<k and 0<=j<n`
  - `systematicGenerator`: `G=inverse(V[:,0..k-1]) * V[:,0..n-1]`
  - `sourceOrientation`: `one-by-k-row-vector`
  - `encoding`: `encodedRow=sourceRow*G`
  - `firstKColumns`: `identity`
  - `reference`: `RFC-5510-sections-8.1-8.2.1-and-8.4`
  - `scope`: `only the RFC 5510 finite-field representation and systematic generator-matrix construction are reused; QV source partitioning and QVFR are not FEC Encoding ID 5, an RFC 5510 FEC Payload ID or OTI, or the RFC 5052 object-partition algorithm`
- `parameters`
  - `elementBits`: 8
  - `sourceSymbolBytes`: 4096
  - `minimumRecoveryCount`: 2
  - `maximumRecoveryCount`: 254
  - `minimumFragmentCount`: 3
  - `maximumFragmentCount`: 255
  - `invariant`: `2 <= recoveryCount < fragmentCount <= 255`
  - `fragmentIndex`: `zero-based-generator-column-index`
- `sourcePartition`
  - `sourceBytes`: `exact-complete-immutable-payload-frame`
  - `sourceBlockBytes`: `recoveryCount*4096`
  - `blockCount`: `ceil(originalLength/(recoveryCount*4096))`
  - `lastBlockPadding`: `virtual-zero-bytes-only-up-to-blockCount*recoveryCount*4096`
  - `symbolOrder`: `within each block source symbol i is the next 4096 bytes; for byte offset u encode [symbol_0[u]..symbol_(k-1)[u]] by the generator matrix`
  - `fragmentBody`: `for fragment j concatenate encoded symbol j for blocks 0..blockCount-1`
- `wire`
  - `fixedBytes`: 36
  - `fields`

    | offset | bytes | name | encoding | value |
    | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVFR` |
    | 4 | 2 | `version` | `UINT16_BE` | 1 |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |
    | 8 | 2 | `codecCode` | `UINT16_BE` | 1 |
    | 10 | 1 | `fragmentIndex` | `UINT8` |  |
    | 11 | 1 | `recoveryCount` | `UINT8` |  |
    | 12 | 1 | `fragmentCount` | `UINT8` |  |
    | 13 | 1 | `elementBits` | `UINT8` | 8 |
    | 14 | 2 | `reserved` | `UINT16_BE` | 0 |
    | 16 | 4 | `sourceSymbolBytes` | `UINT32_BE` | 4096 |
    | 20 | 8 | `originalLength` | `UINT64_BE` |  |
    | 28 | 8 | `blockCount` | `UINT64_BE` |  |

  - `body`: `blockCount*4096 bytes`
- `standaloneValidationOrder`

  | order | failureResult | rule |
  | --- | --- | --- |
  | 1 | `resource-limit` | `before narrowing allocation or body read use checked wide arithmetic for declared originalLength blockCount and 36+blockCount*4096 against the frozen profile maxima` |
  | 2 | `format-invalid` | `require magic QVFR version 1 flags 0 codecCode 1 elementBits 8 reserved 0 and sourceSymbolBytes 4096` |
  | 3 | `format-invalid` | `require 2<=recoveryCount<fragmentCount<=255 and 0<=fragmentIndex<fragmentCount; fragmentIndex=255 is valid only if fragmentCount would exceed 255 and therefore is never valid in this profile` |
  | 4 | `format-invalid` | `require originalLength in 1..17181311000 and blockCount=ceil(originalLength/(recoveryCount*4096)) with checked wide arithmetic` |
  | 5 | `format-invalid` | `require exact total bytes=36+blockCount*4096 and exact EOF with no truncation extension or trailing byte` |

- `limits`
  - `originalLengthMinimumBytes`: 1
  - `originalLengthMaximumBytes`: 17181311000
  - `blockCountMaximum`: 2097329
  - `fragmentBodyMaximumBytes`: 8590659584
  - `fragmentMaximumBytes`: 8590659620
  - `geometryInvariant`: `blockCount=ceil(originalLength/(recoveryCount*4096)) and exactTotal=36+blockCount*4096`
- `workProfile`
  - `chargedUnit`: `one conservative GF work unit; charge blockCount*4096*recoveryCount*fragmentCount for lowest-basis decode plus re-encoding all authenticated extras and charge 2*recoveryCount^3 for matrix inversion`
  - `formula`: `workUnits=blockCount*4096*k*n+2*k^3 where k=recoveryCount and n=the authenticated distinct same-context fragment count after deduplication`
  - `profileTheoreticalMaximumWorkUnits`: 4381523161938
  - `maximumCase`: `originalLength=17181311000 k=249 n=255 blockCount=16847`
  - `cancellationObservationMaximumWorkUnits`: 1048576
  - `enablementRule`: `every practical JS and Rust runtime profile must publish and enforce a substantially lower local maximumRsWorkUnits before allocation or matrix work and return resource-limit without reinterpretation when exceeded; the multi-trillion theoretical wire maximum is not an enablement claim`
- `decoder`
  - `eligibleInput`: `only exact commitment-and-Merkle-authenticated fragments from one state/cohort/epoch/payload/geometry`
  - `invalidCommitmentTreatment`: `erasure-not-error-correction-input`
  - `basisSubset`: `lowest recoveryCount distinct authenticated fragment indices`
  - `inverse`: `sourceRows=receivedRows*inverse(G[:,selectedIndices])`
  - `tailRule`: `all reconstructed virtual bytes after originalLength are zero`
  - `extraFragmentRule`: `re-encode and constant-time compare every extra authenticated fragment; any mismatch fails without subset search`
  - `extraFragmentWorkSchedule`: `visit every authenticated extra in increasing fragmentIndex order without early exit; re-encode and full-byte constant-time compare its complete body, OR every difference into one irreversible mismatch accumulator, charge the exact workProfile units for all extras, then return one fixity-failed only after complete traversal when the accumulator is nonzero; expose no mismatch index and perform no subset search`
  - `finalAuthentication`: `recompute payloadId then authenticate every QENC record and slot-set relationship before release`
- `securityClaims`
  - `erasures`: `up-to-fragmentCount-minus-recoveryCount-missing-authenticated-fragments`
  - `unauthenticatedErrorCorrection`: `not-established`
  - `confidentiality`: `not-established`
  - `authenticity`: `not-established-by-Reed-Solomon`
  - `maliciousDealerConsistencyWithExactlyKFragments`: `not-established`
  - `legacyPrototypeCompatibility`: `forbidden`
<!-- /qv-block -->

### 4.4 QVCL: the recovery closure carrier

The closure carries the canonical recovery closure, the canonical package snapshot and the objects the snapshot inventory names, so that a reader can recompute the cohort reference offline and compare it with the independently retained pin.

<!-- qv-block id=qvcl-closure-carrier -->
- `profileId`: `QV-OFFLINE-RECOVERY-CLOSURE-CARRIER-v1`
- `magic`: `QVCL`
- `header`
  - `fixedBytes`: 28
  - `fields`

    | offset | bytes | name | encoding | value |
    | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVCL` |
    | 4 | 2 | `formatGeneration` | `UINT16_BE` | 3 |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |
    | 8 | 4 | `closureLength` | `UINT32_BE` |  |
    | 12 | 4 | `snapshotLength` | `UINT32_BE` |  |
    | 16 | 4 | `recordCount` | `UINT32_BE` |  |
    | 20 | 8 | `recordAreaLength` | `UINT64_BE` |  |

- `bodyOrder`
  1. `canonicalRecoveryClosure[closureLength]`
  2. `canonicalArchivePackageSnapshot[snapshotLength]`
  3. `for each snapshot.inventory reference in order: UINT64_BE(objectLength) || exactObjectBytes[objectLength]`
- `packageRules`
  - `closureProfileId`: `QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2`
  - `closureControlObject`
    - `encoding`: `strict-utf8-rfc8785-exact-bytes`
    - `schemaPath`: `docs/schema/v3/preimage-sources/recovery-closure-source.schema.json`
    - `identityPurposeId`: `recovery-closure-id/v1`
    - `preimageId`: `closureCommitment`
  - `snapshotStage`: `pre-acceptance`
  - `snapshotProfileId`: `QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1`
  - `snapshotPredecessor`: null
  - `snapshotControlObject`
    - `encoding`: `strict-utf8-rfc8785-exact-bytes`
    - `schemaPath`: `docs/schema/v3/preimage-sources/package-snapshot-manifest-source.schema.json`
    - `identityPurposeId`: `package-snapshot-id/v1`
    - `preimageId`: `packageSnapshotId`
  - `inventory`: `exactly-equal-to-closure.dependencies`
  - `criticalRoots`: `exactly-equal-by-role-and-reference-to-closure.requiredRoots`
  - `typedReferenceSortKey`: `ASCII(objectType) || 0x00 || ASCII(digestAlgorithm) || 0x00 || ASCII(lowercase-digestValue)`
  - `typedReferenceOrdering`: `strict ascending unsigned-byte lexicographic comparison of typedReferenceSortKey; digestAlgorithm is exactly QV-DIGEST-SHA3-512-v1 and digestValue is exactly 128 lowercase hexadecimal characters`
  - `rootRoleOrdering`: `strict ascending unsigned ASCII bytes of role`
  - `recordOrder`: `snapshot.inventory-order, which is byte-identical to closure.dependencies in typedReferenceOrdering`
  - `recordIdentity`: `strictly parse each exact object byte string under the object-type reader selected by its inventory reference, recompute that object's typed SHA3-512 identity, and require exact equality with the corresponding inventory reference before following any of its references`
  - `recordCardinality`: `one and only one record for every inventory reference; no unreferenced record, alias, duplicate identity, or alternate byte representation`
  - `recordReaders`
    - [0]
      - `objectType`: `archive-state`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/archive-state.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `stateId`
        - `semanticValidatorId`: `none`
        - `entrySha3_512`: `d6e79a3db77fcf078b611bb7fefc0936490732fb2b3dd24fcb52cd86c4d154f36eda1369b3a9e86733a206d87cc85e85107b7f6aae81c61156a8c24e559deba0`
      - `identityPurposeId`: `archive-state-id/v1`
      - `preimageId`: `stateId`
      - `referencePaths`
        1. `/envelopeRef`
        2. `/payloadRef`
        3. `/publicDescriptionRef?`
        4. `/representationManifestRef`
      - `profileConstraints`
        1. `operatingProfileId=QV-OPERATING-PERSONAL-BACKUP-v1`
        2. `archiveApprovalPolicyRef=null`
        3. `governanceRootRef=null`
    - [1]
      - `objectType`: `custody-ceremony-result`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/preimage-sources/ceremony-result-source.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `ceremonyResultId`
        - `semanticValidatorId`: `ceremony-result-v1`
        - `entrySha3_512`: `41f003c313c97edf869a1d30a1548a965c87c17a136a848556c69a57d1ff30780782583f716b8565d3072777906e4886ca1523af1c0889bb88e6ea0bda6cc1c5`
      - `identityPurposeId`: `custody-ceremony-result-id/v1`
      - `preimageId`: `ceremonyResultId`
      - `referencePaths`
        1. `/actorAuthenticationKeyRef`
        2. `/participantSetRef`
        3. `/predecessorCohortRef?`
        4. `/recoveryRouteRef`
        5. `/stateRef`
    - [2]
      - `objectType`: `custody-cohort`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/custody-cohort.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `cohortId`
        - `semanticValidatorId`: `custody-cohort-v1`
        - `entrySha3_512`: `7a8fa52b634b61b55d611a04c62f687472861902b2e107c1296c729e05a97330796a39c990cd965ccdea50966590d11ee91837091db7d14bdef86fc08878326c`
      - `identityPurposeId`: `custody-cohort-id/v1`
      - `preimageId`: `cohortId`
      - `referencePaths`
        1. `/ceremonyResultRef?`
        2. `/participantSetRef?`
        3. `/recoveryRouteRef`
        4. `/stateRef`
    - [3]
      - `objectType`: `envelope`
      - `encoding`: `QV-ENVELOPE-FRAME-v1: 12-byte QVEN prefix followed by strict UTF-8 RFC 8785 envelope bytes and no trailing bytes`
      - `schemaPath`: `docs/schema/v3/crypto-suite/envelope.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `envelopeId`
        - `semanticValidatorId`: `envelope-frame-v1`
        - `entrySha3_512`: `9542e2946b37ba2b8e17b5815e8a7442a46b993e04eeb9d9989dc1d949910481238fb71281e39e91ac1727782c5f09d5cc685e899df31d1876606c4e60c614b6`
      - `identityPurposeId`: `envelope-id/v1`
      - `preimageId`: `envelopeId`
      - `referencePaths`
        1. `/manifest/payloadRef`
        2. `/manifest/slots/*`
      - `referenceTraversal`: `emit manifest.payloadRef first; then visit slots in array order and for each ml-kem-recipient slot emit recipientAcceptanceKeyRef then recipientKeyRef, or for each threshold-recovery slot emit recoveryRouteRef; no other slot member or order is accepted`
    - [4]
      - `objectType`: `participant-set`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/preimage-sources/participant-set-source.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `participantSetId`
        - `semanticValidatorId`: `participant-set-v1`
        - `entrySha3_512`: `0a2531bf2049d206640959b4d3090cd54bd2251451c7e6cd9399734245348d8efd1065783a3663ae063a19ab88751d5f50b3dabe0b603031c0aa6fedae236b77`
      - `identityPurposeId`: `participant-set-id/v1`
      - `preimageId`: `participantSetId`
      - `referencePaths`
        1. `/participants/*/authenticationKeyRef`
    - [5]
      - `objectType`: `public-description`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/preimage-sources/public-description-source.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `publicDescriptionRef`
        - `semanticValidatorId`: `none`
        - `entrySha3_512`: `1a862303b76a8af2739bcf27f07e537b3d30e8dfc453e4e5203815599298c4e7a3e70a208a007ea42a754d8ad5fe9264128d12b21c164c4b5dec7b8476076dbe`
      - `identityPurposeId`: `public-description-id/v1`
      - `preimageId`: `publicDescriptionRef`
      - `referencePaths`
        - (empty)
    - [6]
      - `objectType`: `recovery-route`
      - `encoding`: `strict-utf8-rfc8785-exact-bytes`
      - `schemaPath`: `docs/schema/v3/preimage-sources/recovery-route-source.schema.json`
      - `semanticValidator`
        - `registryPath`: `docs/schema/v3/preimage-sources/registry.json`
        - `preimageId`: `recoveryRouteId`
        - `semanticValidatorId`: `none`
        - `entrySha3_512`: `70723d606d298ba004a2a328f93893524c022159cced690b14fec47948bb7a3e62e676e1a13318c34330264c025a8649df1b76d9341cb412be83b19662f8005e`
      - `identityPurposeId`: `recovery-route-id/v1`
      - `preimageId`: `recoveryRouteId`
      - `referencePaths`
        - (empty)
  - `referenceExtraction`: `after exact registered semantic validation, visit only each reader's listed JSON-pointer-like paths: a literal member selects exactly that closed-schema member, ? skips only exact null, and * visits array indices from zero upward; envelope /manifest/slots/* uses its record-specific referenceTraversal and interleaves each ML-KEM slot acceptance reference before recipient reference; encountering a typed-reference-shaped object at an unlisted path, an unlisted record objectType, a missing required selected member, or a path/reference-type mismatch is context-mismatch before graph traversal; extracted references are deduplicated only by exact typedReferenceSortKey after their first ordered occurrence and a repeated edge has no second traversal effect`
  - `closureIncludedInInventory`: false
  - `forbiddenDependencyObjectTypes`
    1. `archive-package-snapshot`
    2. `recovery-closure`
    3. `representation-entry`
    4. `representation-manifest`
  - `forbiddenDependencyPhase`: `standalone-framing: the recovery-closure-v2 semantic validator refuses a closure.dependencies entry of any forbiddenDependencyObjectTypes type as format-invalid, before inventory identity or graph traversal; the same type reached only through a record reference path remains a closed-reference-graph context-mismatch`
  - `allowedNonPackageTerminals`

    | objectType | location |
    | --- | --- |
    | `immutable-payload` | `type-and-location eligibility only at stage 9; exact material is reconstructed authenticated and identity-checked at stage 11` |
    | `representation-manifest` | `only archive-state /representationManifestRef; authenticate the state identity and exact typed SHA3-512 reference now, resolve no manifest bytes or entry references; at stage 11 compare the sole internal QVRP manifest commitment with this state reference and the authenticated payload header` |
    | `public-key` | `typed-reference-only recovery terminal that never requires packaged or stage-11 bytes; key bytes are not needed to open the threshold slot, and absence establishes no key existence identity ownership authority or approval claim` |

  - `transitiveRule`: `orient every inventory edge from the referencing record to its referenced dependency; require each of the four closure.requiredRoots to be an inventory vertex and seed breadth-first traversal only from those roots in rootRoleOrdering; for each visited record enqueue referenced inventory vertices in typedReferenceOrdering, validate nonpackage terminals only for registered object type and declared location eligibility without requiring bytes or treating them as inventory vertices, and visit each inventory identity once; after traversal require visitedInventory exactly equals snapshot.inventory exactly equals closure.dependencies, so any unvisited inventory record is fixity-failed; run Kahn topological sorting over the same complete inventory edge set with the zero-indegree queue in typedReferenceOrdering and require every inventory vertex to be emitted, otherwise context-mismatch cycle; multiple incoming references to one identity are permitted; no subset search or network lookup is permitted`
  - `networkMutableLatestAndLocalTrustPins`: `forbidden`
- `limits`
  - `recordMaximumCount`: 4094
  - `objectMaximumBytes`: 1048588
  - `aggregateObjectBytesMaximum`: 67108864
  - `recordLengthPrefixBytes`: 8
  - `recordAreaMaximumBytes`: 67141616
  - `headerClosureAndSnapshotMaximumBytes`: 1048576
  - `carrierMaximumBytes`: 68190192
  - `verificationObjectMaximumCount`: 4096
  - `verificationObjectCountRule`: `recordCount plus the closure and snapshot control objects is at most 4096`
  - `geometryInvariant`: `28+closureLength+snapshotLength<=1048576 and recordAreaLength=sum(8+objectLength)`
<!-- /qv-block -->

### 4.5 QVIC: the inner capsule

The inner capsule joins the descriptor, one share, the closure and one fragment. The descriptor is closed canonical JSON validated by the schema below, and the join rules tie every part to the same cohort, state, payload and index.

<!-- qv-block id=qvic-inner-capsule -->
- `profileId`: `QV-INNER-CAPSULE-v1`
- `descriptorSchemaPath`: `docs/schema/v3/m2/inner-capsule-descriptor.schema.json`
- `descriptorSchema`: `quantum-vault-inner-capsule-descriptor/v3`
- `descriptorSchemaSha3_512`: `6175f262c89758d1283478a42c816f9606f1b72e3d4cc46545de93e1ebdf8bdb4f6716204b9131cf38c8661518d8506ad97e21c806f2ae574d5b0bcd200738b0`
- `header`
  - `fixedBytes`: 32
  - `fields`

    | offset | bytes | name | encoding | value |
    | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVIC` |
    | 4 | 2 | `formatGeneration` | `UINT16_BE` | 3 |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |
    | 8 | 4 | `descriptorLength` | `UINT32_BE` |  |
    | 12 | 2 | `shareLength` | `UINT16_BE` | 41 |
    | 14 | 2 | `reserved` | `UINT16_BE` | 0 |
    | 16 | 8 | `closureCarrierLength` | `UINT64_BE` |  |
    | 24 | 8 | `fragmentLength` | `UINT64_BE` |  |

- `bodyOrder`
  1. `canonicalInnerCapsuleDescriptor[descriptorLength]`
  2. `QVSH[shareLength]`
  3. `QVCL[closureCarrierLength]`
  4. `QVFR[fragmentLength]`
- `merkleProofEncoding`: `lowercase-hex-of-existing-binary-proof-u8-siblingCount-followed-by-siblingCount-64-byte-hashes`
- `merkleProofGrammar`: `decode lowercase hex to exactly 1+64*siblingCount bytes, where the first byte is siblingCount in 0..8 and siblings are in the existing bottom-up QV RFC-9162-inspired proof order; the capsule index and authenticated cohort leafCount determine left/right position and exact expected sibling count`
- `equalityRules`
  1. `descriptor.capsuleIndex equals descriptor.merkleLeaf.capsuleIndex`
  2. `descriptor.cohortRef equals the parsed custody cohort identity`
  3. `descriptor.recoveryRouteRef equals cohort.recoveryRouteRef and the parsed route identity`
  4. `descriptor.closureRef equals the QVCL closure identity`
  5. `descriptor.packageSnapshotRef equals the QVCL snapshot identity`
  6. `descriptor.merkleLeaf is canonical and its stateRef equals cohort.stateRef`
  7. `descriptor.merkleProofHex verifies descriptor.merkleLeaf against cohort.rootDescriptor`
  8. `QVSH coordinate and length equal descriptor.merkleLeaf shareCoordinate and shareLength`
  9. `QVSH profile equals descriptor.shareProfileId and cohort.shareProfileId`
  10. `QVSH commitment equals descriptor.merkleLeaf.shareDigest`
  11. `QVFR index and length equal descriptor.merkleLeaf fragmentIndex and fragmentLength`
  12. `QVFR profile and geometry equal descriptor.fragmentProfileId and cohort fragment profile/count/recovery count`
  13. `QVFR commitment equals descriptor.merkleLeaf.fragmentDigest`
  14. `descriptor.merkleLeaf capsuleIndex plus one equals its shareCoordinate and its capsuleIndex equals its fragmentIndex`
- `stage9FailurePrecedence`

  | order | phase | failureResult | rule |
  | --- | --- | --- | --- |
  | 1 | `standalone-framing` | `format-invalid` | `before any typed-identity calculation or relationship join, strictly parse the exact QVIC descriptor QVSH QVFR QVCL closure snapshot and every QVCL inventory record with closed schema semantic validation checked bounds canonical bytes and exact EOF; QVEN duplicate slotId or duplicate threshold-recovery recoveryRouteRef is envelope format-invalid here and never a join-12 context failure` |
  | 2 | `inventory-identity-and-cardinality` | `fixity-failed` | `recompute every QVCL inventory-record typed identity and require exact one-to-one inventory cardinality; a missing extra duplicate aliased identity-mismatched or root-unreachable inventory record fails before relationship joins, while nonpackage terminals receive only type/location eligibility here and never require stage-9 bytes` |
  | 3 | `closed-reference-graph` | `context-mismatch` | `apply the closed semantic validators reference paths root-seeded traversal terminal rules and complete-edge Kahn cycle check; an unlisted type or path forbidden control dependency path or type mismatch cycle mutable latest network lookup or local trust pin fails before relationship joins` |
  | 4 | `ordered-joins` | `per-subcheck` | `execute stage9JoinOrder by increasing order and within each entry by increasing suborder; stop at the first failing subcheck and return its exact failureResult; no later subcheck provider call secret work disclosure-floor count or plaintext callback is permitted` |

- `stage9JoinOrder`
  - [0]
    - `order`: 1
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `typed-identity-recomputation` | `fixity-failed` | `recompute recovery-closure-id/v1 from the exact QVCL canonicalRecoveryClosure bytes and require descriptor.closureRef equality` |

  - [1]
    - `order`: 2
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `typed-identity-recomputation` | `fixity-failed` | `recompute package-snapshot-id/v1 from the exact QVCL canonicalArchivePackageSnapshot bytes and require descriptor.packageSnapshotRef equality` |

  - [2]
    - `order`: 3
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `require closure.requiredRoots roles to be exactly cohort envelope recovery-route state in rootRoleOrdering` |
      | 2 | `authenticated-reference-equality` | `context-mismatch` | `require snapshot.criticalRoots to be byte-identical to closure.requiredRoots` |

  - [3]
    - `order`: 4
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require requiredRoots[cohort].reference = descriptor.cohortRef = the already identity-authenticated QVCL custody-cohort record reference` |

  - [4]
    - `order`: 5
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require requiredRoots[state].reference = cohort.stateRef = descriptor.merkleLeaf.stateRef = the already identity-authenticated QVCL archive-state record reference` |

  - [5]
    - `order`: 6
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require requiredRoots[recovery-route].reference = descriptor.recoveryRouteRef = cohort.recoveryRouteRef = the already identity-authenticated QVCL recovery-route record reference` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require recoveryRoute.recoverySecretProfileId = cohort.recoverySecretProfileId` |

  - [6]
    - `order`: 7
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require requiredRoots[envelope].reference = state.envelopeRef = the already identity-authenticated QVCL QVEN record reference` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require state.cryptoSuiteId = envelope.manifest.cryptoSuiteId` |

  - [7]
    - `order`: 8
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require the identity-authenticated state representationManifestRef to be the exact typed representation-manifest terminal extracted only from archive-state /representationManifestRef; no manifest or representation-entry is an inventory record or required root` |

  - [8]
    - `order`: 9
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `require closure.archiveId = state.archiveId = cohort.archiveId = recoveryRoute.archiveId = envelope.manifest.archiveId` |

  - [9]
    - `order`: 10
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require state.payloadRef = envelope.manifest.payloadRef; QVPL does not yet exist and no payload identity is recomputed at stage 9` |

  - [10]
    - `order`: 11
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `require state.representationProfileId = QV-PRIVATE-REPRESENTATION-v1; QVRP is not authenticated or inspected at stage 9` |

  - [11]
    - `order`: 12
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `after standalone QVEN parsing has already rejected duplicate route slots, require exactly one threshold-recovery slot whose recoveryRouteRef equals descriptor.recoveryRouteRef` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require recoveryRoute.thresholdSlotSuiteId = the unique threshold-recovery slot.slotSuiteId` |
      | 3 | `authenticated-semantic-equality` | `policy-ineligible` | `require a QVCT carrier and a sole threshold slot for independently pinnable Deep Archive, personal threshold and personal inventory states; also require equal thresholds for Deep Archive, personal threshold and inventory states, and personal holders and shareCount <= 16 for the inventory state or descriptor; for the multi-entry state require a sole threshold slot, equal thresholds and the carrier selected by its disclosure floor; the personal reshared descriptor additionally requires personal holders, a personal threshold state and 2 <= shareThreshold < shareCount <= 16` |

  - [12]
    - `order`: 13
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `require cohort.distributionNonce = descriptor.merkleLeaf.distributionNonce` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require cohort.rootDescriptor.leafCount = cohort.shareCount = cohort.fragmentCount = cohort.outputCardinality` |
      | 3 | `authenticated-semantic-equality` | `context-mismatch` | `require descriptor.shareProfileId = cohort.shareProfileId and QVSH coordinate = descriptor.merkleLeaf.shareCoordinate` |
      | 4 | `authenticated-semantic-equality` | `context-mismatch` | `require descriptor.fragmentProfileId = cohort.fragmentProfileId and QVFR recoveryCount and fragmentCount equal cohort.fragmentRecoveryCount and cohort.fragmentCount; require QVFR blockCount body length and originalLength to satisfy their standalone internal formula only, without comparing to a not-yet-reconstructed QVPL` |
      | 5 | `authenticated-semantic-equality` | `context-mismatch` | `require descriptor.capsuleIndex = descriptor.merkleLeaf.capsuleIndex = QVFR.fragmentIndex and QVSH.coordinate = descriptor.capsuleIndex+1` |
      | 6 | `authenticated-semantic-equality` | `context-mismatch` | `require cohort.indexProfileId = QV-CONTIGUOUS-CAPSULE-INDEX-v1 and descriptor share and fragment lengths equal the authenticated leaf lengths and exact QVSH QVFR byte lengths` |

  - [13]
    - `order`: 14
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `for the personal branch require cohort.participantSetRef=null and cohort.ceremonyResultRef=null` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `for the personal branch require leaf.holderKind=personal and leaf.participantSetRef leaf.participantId leaf.participantAuthenticationKeyRef all null` |
      | 3 | `profile-eligibility` | `context-mismatch` | `for personal QV-INNER-CAPSULE-v1 require cohort.shareEpoch=0; QV-PERSONAL-RESHARED-CAPSULE-v1 requires epoch 1 and the personal transparent threshold state with personal holders, equal thresholds and 2 <= shareThreshold < shareCount <= 16; QV-INNER-CAPSULE-INVENTORY-v1 requires epoch 0 and the personal transparent inventory state, which admits no other descriptor profile` |
      | 4 | `carrier-conditional-authenticated-equality` | `context-mismatch` | `for QVCS only require the already authenticated QVSP participantBindingKind=0 and participantSetReferenceDigest and participantId all zero; QVCT has no QVSP and this subcheck is skipped without synthesizing zero bytes` |

  - [14]
    - `order`: 15
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `for the participant branch require cohort.participantSetRef and cohort.ceremonyResultRef both non-null` |
      | 2 | `authenticated-reference-equality` | `context-mismatch` | `for the participant branch require leaf.holderKind=participant and leaf.participantSetRef=cohort.participantSetRef with non-null participantId and participantAuthenticationKeyRef` |
      | 3 | `carrier-conditional-authenticated-equality` | `context-mismatch` | `for QVCS only require the already authenticated QVSP participantBindingKind=1 and participantSetReferenceDigest and participantId equal the leaf; QVCT has no QVSP and this subcheck is skipped without synthesizing a binding` |

  - [15]
    - `order`: 16
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-semantic-equality` | `context-mismatch` | `for a participant leaf require participantSet.archiveId = state.archiveId = cohort.archiveId` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require participantSet.participants.length <= cohort.outputCardinality` |
      | 3 | `authenticated-semantic-equality` | `context-mismatch` | `resolve cohort.participantSetRef and require exactly one participant with participantId=leaf.participantId and authenticationKeyRef=leaf.participantAuthenticationKeyRef` |

  - [16]
    - `order`: 17
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `for a participant cohort require cohort.ceremonyResultRef = the already identity-authenticated QVCL ceremony-result record reference` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `require ceremony archiveId stateRef participantSetRef recoveryRouteRef distributionNonce rootDescriptor custodySchemeId indexProfileId shareEpoch shareProfileId shareThreshold shareCount fragmentProfileId fragmentRecoveryCount fragmentCount and outputCardinality to equal the cohort fields exactly` |

  - [17]
    - `order`: 18
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `profile-eligibility` | `context-mismatch` | `for a participant cohort require ceremony.ceremonyKind=dealer-genesis; state-rebind is reserved for a later ADR-110/M4 profile and is ineligible for this M2 closure without any authorization approval or share-reuse inference` |
      | 2 | `authenticated-semantic-equality` | `context-mismatch` | `for dealer-genesis require predecessorCohortRef=null predecessorShareEpoch=null and ceremony.shareEpoch=cohort.shareEpoch=0` |

  - [18]
    - `order`: 19
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `authenticated-reference-equality` | `context-mismatch` | `require state.publicDescriptionRef null or exactly resolved by the already closed QVCL traversal` |
      | 2 | `profile-eligibility` | `context-mismatch` | `require state.archiveApprovalPolicyRef=null and state.governanceRootRef=null; this personal closure makes no authority approval or governance claim` |

  - [19]
    - `order`: 20
    - `subchecks`

      | suborder | kind | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `commitment-recomputation` | `fixity-failed` | `recompute the exact QVSH commitment and require descriptor.merkleLeaf.shareDigest equality` |
      | 2 | `commitment-recomputation` | `fixity-failed` | `recompute the exact QVFR commitment and require descriptor.merkleLeaf.fragmentDigest equality` |
      | 3 | `merkle-proof-recomputation` | `fixity-failed` | `recompute the canonical Merkle leaf and verify the exact proof against cohort.rootDescriptor` |
      | 4 | `merkle-proof-recomputation` | `fixity-failed` | `for QV-INNER-CAPSULE-INVENTORY-v1 require descriptor.cohortLeafHashesHex to hold cohort.rootDescriptor.leafCount leaf hashes whose tree rebuilds cohort.rootDescriptor exactly and whose capsuleIndex entry equals this capsule's own recomputed leaf hash; other descriptor profiles skip this subcheck` |

    - `successEffect`: `only after all stage-9 preconditions and subchecks succeed is this capsule eligible for stage-10 disclosure-floor counting`
- `limits`
  - `headerAndDescriptorMaximumBytes`: 1048576
  - `descriptorMaximumBytes`: 1048544
  - `shareBytes`: 41
  - `closureCarrierMaximumBytes`: 68190192
  - `fragmentMaximumBytes`: 8590659620
  - `innerCapsuleMaximumBytes`: 8659898429
  - `geometryInvariant`: `exactTotal=32+descriptorLength+41+closureCarrierLength+fragmentLength`
<!-- /qv-block -->

The descriptor schema (JSON Schema, committed in the repository):

<!-- qv-block id=schema-inner-capsule-descriptor -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://quantum-vault.local/schema/v3/m2/inner-capsule-descriptor.schema.json",
  "title": "Quantum Vault v3 proposed-disabled inner capsule descriptor",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "capsuleIndex",
    "closureRef",
    "cohortRef",
    "fragmentProfileId",
    "merkleLeaf",
    "merkleProofHex",
    "packageSnapshotRef",
    "profileId",
    "recoveryRouteRef",
    "schema",
    "shareProfileId",
    "version"
  ],
  "if": {
    "properties": {
      "profileId": {
        "const": "QV-INNER-CAPSULE-INVENTORY-v1"
      }
    }
  },
  "then": {
    "required": [
      "cohortLeafHashesHex"
    ]
  },
  "else": {
    "not": {
      "required": [
        "cohortLeafHashesHex"
      ]
    }
  },
  "properties": {
    "capsuleIndex": {
      "type": "integer",
      "minimum": 0,
      "maximum": 254
    },
    "cohortLeafHashesHex": {
      "description": "Every Merkle leaf hash of the cohort in capsule-index order; only for QV-INNER-CAPSULE-INVENTORY-v1, whose reader rebuilds cohort.rootDescriptor from it.",
      "type": "array",
      "minItems": 3,
      "maxItems": 16,
      "items": {
        "type": "string",
        "pattern": "^[0-9a-f]{128}$"
      }
    },
    "closureRef": {
      "$ref": "#/$defs/closureRef"
    },
    "cohortRef": {
      "$ref": "#/$defs/cohortRef"
    },
    "fragmentProfileId": {
      "const": "QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1"
    },
    "merkleLeaf": {
      "$ref": "../preimage-sources/cohort-merkle-leaf-source.schema.json"
    },
    "merkleProofHex": {
      "type": "string",
      "minLength": 2,
      "maxLength": 1026,
      "pattern": "^(?:[0-9a-f]{2})+$"
    },
    "packageSnapshotRef": {
      "$ref": "#/$defs/packageSnapshotRef"
    },
    "profileId": {
      "enum": [
        "QV-INNER-CAPSULE-v1",
        "QV-PERSONAL-RESHARED-CAPSULE-v1",
        "QV-INNER-CAPSULE-INVENTORY-v1"
      ]
    },
    "recoveryRouteRef": {
      "$ref": "#/$defs/recoveryRouteRef"
    },
    "schema": {
      "const": "quantum-vault-inner-capsule-descriptor/v3"
    },
    "shareProfileId": {
      "const": "QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1"
    },
    "version": {
      "const": 3
    }
  },
  "$defs": {
    "closureRef": {
      "allOf": [
        {
          "$ref": "../common-types.schema.json#/$defs/typedReference"
        },
        {
          "properties": {
            "objectType": {
              "const": "recovery-closure"
            }
          }
        }
      ]
    },
    "cohortRef": {
      "allOf": [
        {
          "$ref": "../common-types.schema.json#/$defs/typedReference"
        },
        {
          "properties": {
            "objectType": {
              "const": "custody-cohort"
            }
          }
        }
      ]
    },
    "packageSnapshotRef": {
      "allOf": [
        {
          "$ref": "../common-types.schema.json#/$defs/typedReference"
        },
        {
          "properties": {
            "objectType": {
              "const": "archive-package-snapshot"
            }
          }
        }
      ]
    },
    "recoveryRouteRef": {
      "allOf": [
        {
          "$ref": "../common-types.schema.json#/$defs/typedReference"
        },
        {
          "properties": {
            "objectType": {
              "const": "recovery-route"
            }
          }
        }
      ]
    }
  }
}
```
<!-- /qv-block -->

### 4.6 QVCT: the transparent carrier

<!-- qv-block id=qvct-transparent-carrier -->
- `profileId`: `QV-DISCLOSURE-TRANSPARENT-AUDIT-v1`
- `header`
  - `fixedBytes`: 16
  - `fields`

    | offset | bytes | name | encoding | value |
    | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVCT` |
    | 4 | 2 | `formatGeneration` | `UINT16_BE` | 3 |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |
    | 8 | 8 | `innerCapsuleLength` | `UINT64_BE` |  |

- `body`: `exact-QVIC-bytes`
- `maximumBytes`: 8659898445
- `disclosure`: `the complete inner capsule including names, references, share, closure, and fragment is public by deliberate profile selection`
<!-- /qv-block -->

### 4.7 QVCS: the sealed carrier

The sealed carrier hides a QVIC under ML-KEM-1024. The outer header carries the clear generation, suite, padded size class and record geometry (and nothing that names the contents); the KEM ciphertext and a salt follow; the QVIC is wrapped in a sealed plaintext, padded to a class, and encrypted in records. The context framing, derivations and the semantic validation of the sealed plaintext are given in the three registry blocks after the profile.

<!-- qv-block id=qvcs-sealed-carrier -->
- `profileId`: `QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1`
- `suiteId`: `QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1`
- `suiteCode`: 1
- `sealingContextProfileId`: `QV-SEALED-CAPSULE-CONTEXT-v1`
- `sealingContextCode`: 1
- `outerHeader`
  - `fixedBytes`: 1668
  - `outerCoreBytes`: 1636
  - `fields`

    | offset | bytes | name | encoding | value | freshCSPRNG |
    | --- | --- | --- | --- | --- | --- |
    | 0 | 4 | `magic` | `ASCII` | `QVCS` |  |
    | 4 | 2 | `formatGeneration` | `UINT16_BE` | 3 |  |
    | 6 | 2 | `flags` | `UINT16_BE` | 0 |  |
    | 8 | 2 | `suiteCode` | `UINT16_BE` | 1 |  |
    | 10 | 2 | `paddedSizeClassId` | `UINT16_BE` |  |  |
    | 12 | 4 | `recordCount` | `UINT32_BE` |  |  |
    | 16 | 4 | `recordPlaintextMaximum` | `UINT32_BE` | 1048576 |  |
    | 20 | 8 | `paddedPlaintextLength` | `UINT64_BE` |  |  |
    | 28 | 8 | `recordAreaLength` | `UINT64_BE` |  |  |
    | 36 | 1568 | `mlKem1024Ciphertext` | `OCTETS` |  |  |
    | 1604 | 32 | `carrierSalt` | `OCTETS` |  | true |
    | 1636 | 32 | `keyCheck` | `OCTETS` |  |  |

- `paddingClasses`

  | id | capacityBytes |
  | --- | --- |
  | 1 | 65536 |
  | 2 | 262144 |
  | 3 | 1048576 |
  | 4 | 4194304 |
  | 5 | 16777216 |
  | 6 | 67108864 |
  | 7 | 268435456 |
  | 8 | 536870912 |
  | 9 | 1073741824 |
  | 10 | 2147483648 |
  | 11 | 4294967296 |
  | 12 | 8589934592 |
  | 13 | 12884901888 |

- `paddingRule`: `a writer selects one class for all sibling capsules of a distribution: the smallest class whose capacity is at least 184+innerCapsuleLength for the largest sibling, raised to an operator-selected floor when one is given; a reseal keeps the class of its source carrier; paddedPlaintextLength equals the selected capacity and every byte after the inner capsule is zero; a reader accepts any class whose capacity is at least 184+innerCapsuleLength`
- `sealedPlaintext`
  - `fixedPreludeBytes`: 176
  - `bytesBeforeInnerCapsule`: 184
  - `fields`
    - [0]
      - `offset`: 0
      - `bytes`: 4
      - `name`: `magic`
      - `encoding`: `ASCII`
      - `value`: `QVSP`
    - [1]
      - `offset`: 4
      - `bytes`: 2
      - `name`: `preludeVersion`
      - `encoding`: `UINT16_BE`
      - `value`: 1
    - [2]
      - `offset`: 6
      - `bytes`: 2
      - `name`: `flags`
      - `encoding`: `UINT16_BE`
      - `value`: 0
    - [3]
      - `offset`: 8
      - `bytes`: 2
      - `name`: `formatGeneration`
      - `encoding`: `UINT16_BE`
      - `value`: 3
    - [4]
      - `offset`: 10
      - `bytes`: 2
      - `name`: `suiteCode`
      - `encoding`: `UINT16_BE`
      - `value`: 1
    - [5]
      - `offset`: 12
      - `bytes`: 2
      - `name`: `sealingContextCode`
      - `encoding`: `UINT16_BE`
      - `value`: 1
    - [6]
      - `offset`: 14
      - `bytes`: 1
      - `name`: `participantBindingKind`
      - `encoding`: `UINT8`
      - `allowed`
        1. 0
        2. 1
    - [7]
      - `offset`: 15
      - `bytes`: 1
      - `name`: `reserved`
      - `encoding`: `UINT8`
      - `value`: 0
    - [8]
      - `offset`: 16
      - `bytes`: 64
      - `name`: `recipientPublicKeyReferenceDigest`
      - `encoding`: `OCTETS`
    - [9]
      - `offset`: 80
      - `bytes`: 64
      - `name`: `participantSetReferenceDigest`
      - `encoding`: `OCTETS`
    - [10]
      - `offset`: 144
      - `bytes`: 32
      - `name`: `participantId`
      - `encoding`: `OCTETS`
    - [11]
      - `offset`: 176
      - `bytes`: 8
      - `name`: `innerCapsuleLength`
      - `encoding`: `UINT64_BE`
  - `bindingRules`
    - `recipientDigest`: `digestValue bytes of the exact public-key typed reference used in the KDF`
    - `kindZero`: `personal leaf; participantSetReferenceDigest and participantId are all-zero`
    - `kindOne`: `participant leaf; participantSetReferenceDigest and participantId exactly equal the authenticated Merkle leaf bindings`
    - `inner`: `exact QVIC bytes begin at offset 184`
    - `padding`: `all remaining bytes through paddedPlaintextLength are zero and are validated incrementally`
- `keyContext`
  - `profileId`: `qv-hash-frame-v1`
  - `purposeId`: `sealed-carrier-key-context/v1`
  - `fields`

    | id | type | value |
    | --- | --- | --- |
    | 1 | `UINT64` | 3 |
    | 2 | `ASCII_ID` | `QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1` |
    | 3 | `ASCII_ID` | `QV-SEALED-CAPSULE-CONTEXT-v1` |
    | 4 | `OCTETS` | `exact outer header bytes offsets 0..1635 inclusive` |
    | 5 | `CANONICAL_JCS` | `exact candidate public-key typed reference` |

- `derivations`
  - `kemSharedSecretBytes`: 32
  - `kmacFunction`: `KMAC256(K=key, X=contextBytes, L=outputBits, S=ASCII-customization), fixed output, never truncate another output length`
  - `keyCheck`
    - `key`: `ML-KEM shared secret`
    - `input`: `keyContext QVHF bytes`
    - `outputBits`: 256
    - `customization`: `QV-v3 sealed carrier key check`
  - `recordRootKey`
    - `key`: `ML-KEM shared secret`
    - `input`: `keyContext QVHF bytes`
    - `outputBits`: 256
    - `customization`: `QV-v3 sealed carrier record root`
  - `ivKey`
    - `key`: `ML-KEM shared secret`
    - `input`: `keyContext QVHF bytes`
    - `outputBits`: 256
    - `customization`: `QV-v3 sealed carrier IV key`
  - `noncePrefix`
    - `key`: `ivKey`
    - `input`: `keyContext QVHF bytes`
    - `outputBits`: 64
    - `customization`: `QV-v3 sealed carrier nonce prefix`
- `recordContext`
  - `keyPurposeId`: `sealed-carrier-record-key-context/v1`
  - `aadPurposeId`: `sealed-carrier-record-aad/v1`
  - `fields`

    | id | type | value |
    | --- | --- | --- |
    | 1 | `OCTETS` | `exact complete 1668-byte outer header including keyCheck` |
    | 2 | `UINT64` | `recordIndex` |
    | 3 | `UINT64` | `exact record plaintext length` |
    | 4 | `UINT64` | `exact record ciphertext length` |
    | 5 | `UINT64` | `recordCount` |

  - `recordKey`: `KMAC256(K=recordRootKey,X=key-purpose-QVHF,L=256,S=ASCII('QV-v3 sealed carrier record key'))`
  - `nonce`: `noncePrefix[8] || UINT32_BE(recordIndex)`
  - `aad`: `aad-purpose-QVHF bytes`
  - `aead`: `AES-256-GCM with 96-bit nonce and 128-bit tag`
  - `perRecordKeyUse`: `exactly one distinct encrypted message and one encryption invocation, containing at most 1048576 plaintext bytes, per derived record key; repeat decryption is permitted only for the byte-identical nonce, AAD, ciphertext, and tag of that message`
- `recordWire`
  - `prefixBytes`: 8
  - `tagBytes`: 16
  - `fields`

    | relativeOffset | bytes | name | encoding |
    | --- | --- | --- | --- |
    | 0 | 4 | `recordIndex` | `UINT32_BE` |
    | 4 | 4 | `ciphertextLength` | `UINT32_BE` |
    | 8 | `ciphertextLength` | `ciphertext` | `OCTETS` |
    | `8+ciphertextLength` | 16 | `tag` | `OCTETS` |

  - `geometry`: `recordCount=ceil(paddedPlaintextLength/1048576); indices are exactly 0..recordCount-1; every non-final ciphertextLength is 1048576; final length is the exact positive remainder; recordAreaLength=paddedPlaintextLength+24*recordCount`
- `keyTrial`
  - `candidateMinimumCount`: 0
  - `candidateMaximumCount`: 64
  - `zeroCandidates`: `after explicit authorization, zero supplied candidates returns locked-or-corrupt with zero provider-preflight, normalization, KEM, KMAC, or GCM calls`
  - `candidateTuple`
    - `exactMembers`
      1. `keyObjectGeneration`
      2. `kemSuiteId`
      3. `privateKeyEncodingId`
      4. `privateKeyDer`
      5. `claimedPublicKeyRef`
    - `constants`: `keyObjectGeneration=QV-KEY-OBJECT-GENERATION-1; kemSuiteId=ML-KEM-1024-FIPS203-v1; privateKeyEncodingId=ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1`
    - `privateKeyDer`: `exact 86-octet RFC-5958/RFC-9935 seed-only DER byte string; the JS adapter accepts only a Uint8Array byte view not backed by SharedArrayBuffer and defensively copies its exact viewed range, while the Rust adapter copies an owned byte slice or array; API types backing-store aliases and object identity are implementation surfaces and not format authority`
    - `claimedPublicKeyRef`: `exact closed ADR-001 typed reference with objectType=public-key digestAlgorithm=QV-DIGEST-SHA3-512-v1 and 128 lowercase hexadecimal digestValue characters`
    - `ordering`: `after every tuple validates, reject duplicate claimedPublicKeyRef values and sort by the exact ADR-001 typedReferenceSortKey unsigned-byte comparator; caller order has no semantics`
  - `structuralPhase`: `defensively snapshot the candidate array, every exact tuple, and every non-SharedArrayBuffer Uint8Array viewed byte range before use; multiple inputs may alias one non-shared backing store and each view is copied independently, so backing-store alias caller object identity and every post-snapshot mutation have no semantics and are not rejection reasons; before provider entry reject count above 64 as resource-limit and reject unknown or missing tuple members wrong constants SharedArrayBuffer views invalid exact DER or duplicate claimedPublicKeyRef as policy-ineligible`
  - `providerRoles`
    - `seedExpansion`: `ml-kem-1024-seed-expand`
    - `pairwiseEncapsulation`: `ml-kem-1024-encapsulate`
    - `pairwiseDecapsulation`: `ml-kem-1024-decapsulate`
    - `carrierTrialDecapsulation`: `ml-kem-1024-decapsulate`
    - `keyCheck`: `kmac256-l256`
  - `providerPreflight`: `for one through 64 structurally valid candidates and before candidate-secret work, execute the single carrier-independent recoveryExecution.providerPreflight QVCS batch; only this preflight may return provider-failure and its retained public KAT tuple supplies the candidate-independent dummy continuation bytes`
  - `privateConsistencyPhase`: `in sorted order, for every structurally valid candidate without early exit: decode the exact 64-byte seed, attempt one FIPS 203 ML-KEM.KeyGen_internal(d,z) inside the provider, which returns only the encapsulation key because the seed is the only private key that crosses the provider boundary and decapsulation receives the seed, enforce every ADR-005/FIPS-203 public-key check and exact claimed-public-reference equality (the FIPS 203 section 7.3 decapsulation-key checks hold by construction for a key pair derived from the seed), then attempt exactly one fresh pairwise encapsulation and one decapsulation and constant-time compare two exact 32-byte shared secrets; record a failure bit, use no failed candidate in carrier trials, wipe all transient material, and continue the same attempted operation schedule for every remaining candidate`
  - `dummyContinuation`: `stage-5 preflight retains the exact public test-only seed ek ciphertext and 32-byte shared secret derived from docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json (an implementation that expands in process may retain the matching expanded test key instead of the seed); after a candidate KeyGen_internal exception or invalid output substitute that retained ek and test private key for every remaining validation and pairwise provider input while keeping the failure bit; after an encapsulation exception or invalid ciphertext substitute the retained ciphertext; after a decapsulation exception or non-32-byte output substitute 32 zero bytes; always perform the exact-length constant-time comparison; these substitutions are scheduling inputs only and can never clear a failure bit qualify a candidate or reach carrier trials`
  - `privateConsistencyResult`: `after every candidate consistency schedule completes, any representation, regeneration, key-check, pairwise mismatch, or candidate-dependent provider exception returns policy-ineligible and schedules zero carrier-ciphertext decapsulations, keyCheck KMACs, or GCM calls; diagnostics do not identify the candidate or failed check`
  - `normalizationWorkCounters`: `for C structurally valid nonzero candidates: one batch snapshot/sort, one provider preflight, C seed decodes, C KeyGen_internal expansions, C public-key checks, C fresh pairwise encapsulations, C pairwise decapsulations, C constant-time shared-secret comparisons; if and only if every candidate passes, carrier trials add C carrier-ciphertext decapsulations and C keyCheck KMAC derivations`
  - `workRule`: `attempt exactly one ML-KEM-1024 decapsulation and exactly one KMAC keyCheck derivation for every valid supplied candidate without early success; if decapsulation throws or returns a non-32-byte value, set a trial-failure bit, substitute a fixed all-zero 32-byte value only for that trial's KMAC schedule, mask that trial from matching, and continue all remaining trials`
  - `comparison`: `constant-time-compare all 32 keyCheck bytes`
  - `successCardinality`: `exactly one matching candidate`
  - `zeroOrMultipleMatches`: `locked-or-corrupt`
  - `candidateOperationFailure`: `if any carrier-dependent decapsulation or KMAC operation fails, accept no match even if another trial matched and return locked-or-corrupt; diagnostics must not expose which candidate or carrier field triggered the failure`
  - `trialTagClaim`: `local bounded key-selection aid only; not carrier authentication and not a recipient-anonymity proof`
  - `postTrial`: `only after all trials complete, use the one matching candidate to derive and authenticate every record`
- `creationRandomness`
  - `mlKemEncapsulationRandomness`: `fresh qualified CSPRNG output for every carrier`
  - `carrierSalt`: `distinct fresh 32-byte qualified CSPRNG output for every carrier`
  - `separation`: `encapsulation randomness and carrierSalt are drawn from nonoverlapping output and are never caller-selected format inputs`
  - `transactionReuseCheck`: `reject a repeated carrierSalt within the creation or reseal transaction`
  - `reuse`: `shared secret key context root keys IV key nonce prefix and record keys are never cached or reused across carriers`
- `limits`
  - `recordPlaintextMaximumBytes`: 1048576
  - `recordMaximumCount`: 12288
  - `paddedPlaintextMaximumBytes`: 12884901888
  - `recordAreaMaximumBytes`: 12885196800
  - `carrierMaximumBytes`: 12885198468
  - `truePlaintextMaximumBytes`: 8659898613
  - `maximumPaddingBytesAtMaximumInner`: 4225003275
  - `aadMaximumBytesPerInvocation`: 4096
  - `maximumSingleAllocationBytes`: 1048576
  - `inMemoryPlaintextStagingMaximumBytes`: 8388608
  - `twoPassThresholdBytes`: 8388608
  - `sourceNativeStructuralInspectionMaximumBytes`: 12885198468
  - `sourceNativeAdvertisedOperationalMaximumBytes`: 17825792
- `streaming`
  - `carrierIdentity`: `raw FIPS-202 SHA3-512 over every exact QVCS byte from offset zero through exact EOF, used only as an ephemeral same-source check and never as an object identity authority approval or substitute for AEAD`
  - `smallOpen`: `when paddedPlaintextLength is at most 8388608, authenticate records once in increasing index order into bounded non-release memory, parse no QVSP or QVIC field until every tag succeeds, then parse from the staged bytes; success schedules exactly recordCount GCM decryption invocations`
  - `largeOpenPassOne`: `when paddedPlaintextLength is greater than 8388608, recheck outer geometry, compute the complete raw carrierIdentity, authenticate every record in increasing index order, immediately wipe and discard each authenticated plaintext record, and parse or count no QVSP QVIC padding closure share fragment or other hidden field`
  - `largeOpenPassTwo`: `re-read from offset zero, require byte-identical outer header and record framing, recompute carrierIdentity, reauthenticate each byte-identical nonce AAD ciphertext and tag in increasing index order, and feed authenticated plaintext only to a rollback-capable no-release parser/reconstruction transaction; require the pass-two carrierIdentity to equal pass one before transaction validation may commit`
  - `largeOpenInvocationCount`: `a successful large-open operation schedules exactly 2*recordCount GCM decryption invocations; repeated opens repeat this schedule, but no open or retry may encrypt or accept a distinct nonce AAD ciphertext or tag under an existing derived record key`
  - `sourceNativeStructuralInspection`: `standalone seekable-source structural inspection admits exact source byte lengths through the 12885198468-byte QVCS wire maximum, reads the 1668-byte outer header and exactly recordCount separate 8-byte record framing headers, validates record offsets lengths and exact EOF using checked arithmetic, reads no ciphertext or tag body byte, invokes no cryptographic provider, authenticates nothing, and releases no plaintext`
  - `sourceNativeOperationalAdmission`: `every operational seekable-source open first requires exact source.byteLength at most the advertised 17825792-byte implementation maximum before any source read or cryptographic provider entry; a larger source returns resource-limit with zero record-body reads and zero provider calls even when its geometry could be structurally valid under the larger wire maximum; structural inspection alone does not authorize or imply an operational open`
  - `sourceNativeOpenPassOne`: `every admitted operational seekable-source open uses pass one regardless of paddedPlaintextLength or the 8388608-byte byte-array threshold: recheck exact outer geometry, compute carrierIdentity over every exact source byte, authenticate records in increasing recordIndex order, immediately wipe and discard each authenticated plaintext record, and parse or count no QVSP QVIC padding closure share fragment or other hidden field`
  - `sourceNativeOpenPassTwo`: `only after all source-native pass-one records authenticate, re-read the same exact source from offset zero, require byte-identical outer header record framing ciphertext and tags, recompute carrierIdentity, reauthenticate every record in increasing recordIndex order, parse authenticated QVSP and QVIC control data without release, and encrypt authenticated QVFR bytes only into recoveryExecution.ephemeralRollbackSpool purpose authenticated-qvfr-from-qvcs-pass2; require pass-two carrierIdentity equality and purpose-bound spool handoff validation before the capsule may be admitted, and forbid a third outer pass`
  - `sourceNativeOpenInvocationCount`: `for N=recordCount, every successful operational seekable-source open schedules exactly 2*N outer AES-256-GCM decryption invocations regardless of source size; local-spool encryption and later decryption calls are separate and never change this outer count`
  - `sourceNativeRecordFailureCounters`: `for zero-based failing record f, a source-native pass-one failure attempts exactly f+1 outer GCM decryptions and starts no pass two, while a source-native pass-two failure attempts exactly N+f+1 total outer GCM decryptions after exactly N pass-one successes; a failure before provider entry for record f counts only earlier completed attempts, schedules no later record or spool work, and commits and releases nothing`
  - `authenticatedInnerRetention`: `during QVCS pass two stream authenticated QVFR bytes directly into recoveryExecution.ephemeralRollbackSpool purpose authenticated-qvfr-from-qvcs-pass2; descriptor and bounded QVCL control data may be normalized in bounded transaction memory; QVFR remains confidential outer plaintext even though it encodes encrypted QVPL, and a third outer-carrier decryption pass is forbidden`
  - `authenticatedInnerSpoolCounters`: `for each QVFR of F exact bytes schedule ceil(F/1048576) separate local-spool AES-GCM encrypt calls during outer pass two and the same number of local-spool decrypt calls during stage11 reconstruction; these calls are separate from and do not alter the exact 2*outerRecordCount QVCS decryption count`
  - `recordFailureSchedule`: `in either pass process increasing recordIndex and stop immediately after the first tag mismatch, AES-GCM provider exception, length/AAD mismatch, or cancellation observation; wipe current and all retained plaintext, roll back every parser/reconstruction side effect, schedule no later record, return cancelled only for explicit cancellation and otherwise locked-or-corrupt, and expose no failing index`
  - `recordFailureCounters`: `if zero-based record f first fails in pass one or a small open, exactly f+1 GCM decryptions were attempted; pass two begins only after recordCount pass-one successes, so a pass-two failure at f has exactly recordCount+f+1 total attempts; a failure before provider entry at f counts only prior completed attempts`
  - `changedSource`: `any pass-two byte difference, truncation, extension, outer/framing change, or final carrierIdentity mismatch is internal source-changed at stage 7 and publicly locked-or-corrupt; the rollback transaction releases and commits nothing`
  - `sourceRule`: `seekable immutable source or bounded encrypted spool whose complete SHA3-512 identity is revalidated for both passes`
  - `plaintextTemporaryStorage`: `forbidden`
  - `paddingMaterialization`: `forbidden-stream-zero-generation-and-validation`
  - `cancellation`: `check before every read allocation KEM KMAC GCM matrix work unit and after every provider return; cancellation schedules no further work, wipes staged and transient secrets, rolls back, and returns cancelled`
- `publicResults`
  - `beforeAuthorization`: `locked`
  - `wrongKeyKemTrialGcmPreludePaddingOrAuthenticatedInnerFailure`: `locked-or-corrupt`
  - `outerUnsupportedGeneration`: `unsupported-generation`
  - `outerUnsupportedSuite`: `unsupported-suite`
  - `outerStructuralInvalidity`: `format-invalid`
  - `resourceExhaustion`: `resource-limit`
  - `userDenialOrInvalidLocalCandidateSet`: `policy-ineligible`
  - `cancellation`: `cancelled`
  - `carrierIndependentProviderPreflightFailure`: `provider-failure`
  - `carrierDependentProviderFailure`: `locked-or-corrupt`
- `securityClaims`
  - `innerConfidentialityAndIntegrity`: `established-only-after-all-record-tags-and-authenticated-bindings-validate`
  - `recipientAnonymity`: `not-established`
  - `recipientKeyPrivacy`: `not-established`
  - `trafficAnalysisResistance`: `not-established`
  - `padding`: `coarse-size-obfuscation-only`
  - `authorityOrApproval`: `not-established-by-encryption`
  - `reseal`: `requires-authenticated-inner-bytes-fresh-ML-KEM-encapsulation-fresh-carrierSalt-and-new-ciphertext-and-does-not-inherit-approvals`
<!-- /qv-block -->

The sealed-carrier registry defines the suite and the hash-frame contexts that feed the KMAC256 derivations:

<!-- qv-block id=sealed-registry-suite -->
- `id`: `QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1`
- `code`: 1
- `carrierProfileId`: `QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1`
- `sealingContextProfileId`: `QV-SEALED-CAPSULE-CONTEXT-v1`
- `sealingContextCode`: 1
- `kemProfileId`: `ML-KEM-1024-FIPS203-v1`
- `kemCiphertextBytes`: 1568
- `kemSharedSecretBytes`: 32
- `kdf`: `KMAC256-fixed-output-SP800-185`
- `aead`: `AES-256-GCM`
- `aeadKeyBytes`: 32
- `aeadNonceBytes`: 12
- `aeadTagBytes`: 16
- `recordPlaintextMaximumBytes`: 1048576
- `recordMaximumCount`: 12288
- `contextIds`
  1. `sealedCarrierKeyContext`
  2. `sealedCarrierRecordKeyContext`
  3. `sealedCarrierRecordAad`
<!-- /qv-block -->

<!-- qv-block id=sealed-registry-qvhf -->
- `magic`: `QVHF`
- `version`: 1
- `formatGenerationId`: `qv-v3`
- `profileId`: `qv-hash-frame-v1`
- `integerEncoding`: `unsigned-big-endian`
- `fieldFlags`: 0
- `callerSuppliedPurposeAllowed`: false
- `dispatch`: `contextId-selects-one-registered-immutable-descriptor`
<!-- /qv-block -->

<!-- qv-block id=sealed-registry-contexts -->
- [0]
  - `id`: `sealedCarrierKeyContext`
  - `purposeId`: `sealed-carrier-key-context/v1`
  - `maximumFrameBytes`: 4096
  - `fields`

    | id | type | source | constant | exactBytes | schema |
    | --- | --- | --- | --- | --- | --- |
    | 1 | `UINT64` | `formatGeneration` | 3 |  |  |
    | 2 | `ASCII_ID` | `suite.id` | `QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1` |  |  |
    | 3 | `ASCII_ID` | `suite.sealingContextProfileId` | `QV-SEALED-CAPSULE-CONTEXT-v1` |  |  |
    | 4 | `OCTETS` | `exact-QVCS-outerCore-offsets-0-through-1635-inclusive` |  | 1636 |  |
    | 5 | `CANONICAL_JCS` | `exact-candidate-public-key-typed-reference` |  |  | `docs/schema/v3/common-types.schema.json#/$defs/typedReference` |

- [1]
  - `id`: `sealedCarrierRecordKeyContext`
  - `purposeId`: `sealed-carrier-record-key-context/v1`
  - `maximumFrameBytes`: 4096
  - `fields`

    | id | type | source | exactBytes | minimum | maximum | equalsField | greaterThanField |
    | --- | --- | --- | --- | --- | --- | --- | --- |
    | 1 | `OCTETS` | `exact-complete-QVCS-header-including-keyCheck` | 1668 |  |  |  |  |
    | 2 | `UINT64` | `recordIndex` |  | 0 | 12287 |  |  |
    | 3 | `UINT64` | `current-record-plaintext-length` |  | 1 | 1048576 |  |  |
    | 4 | `UINT64` | `current-record-ciphertext-length-excluding-tag` |  | 1 | 1048576 | 3 |  |
    | 5 | `UINT64` | `recordCount` |  | 1 | 12288 |  | 2 |

- [2]
  - `id`: `sealedCarrierRecordAad`
  - `purposeId`: `sealed-carrier-record-aad/v1`
  - `maximumFrameBytes`: 4096
  - `fields`

    | id | type | source | exactBytes | minimum | maximum | equalsField | greaterThanField |
    | --- | --- | --- | --- | --- | --- | --- | --- |
    | 1 | `OCTETS` | `exact-complete-QVCS-header-including-keyCheck` | 1668 |  |  |  |  |
    | 2 | `UINT64` | `recordIndex` |  | 0 | 12287 |  |  |
    | 3 | `UINT64` | `current-record-plaintext-length` |  | 1 | 1048576 |  |  |
    | 4 | `UINT64` | `current-record-ciphertext-length-excluding-tag` |  | 1 | 1048576 | 3 |  |
    | 5 | `UINT64` | `recordCount` |  | 1 | 12288 |  | 2 |

<!-- /qv-block -->

<!-- qv-block id=sealed-registry-semantic-validation -->
- `timing`: `before-QVHF-encoding-and-before-any-provider-call`
- `inputOwnership`: `reject-shared-array-buffer-views-copy-byte-inputs-and-snapshot-the-public-key-reference-to-exact-canonical-JCS-before-semantic-validation`
- `keyContextConstants`: `field-1-exactly-3-field-2-exact-suite-id-field-3-exact-sealing-context-profile-id`
- `outerCore`: `field-4-exactly-1636-octets-and-valid-QVCS-outerCore-under-wire-profiles-json-including-one-of-13-closed-class-capacities-exact-recordCount-recordMaximum-and-recordAreaLength`
- `publicKeyReference`: `field-5-exact-closed-common-types-typedReference-with-digestAlgorithm-QV-DIGEST-SHA3-512-v1-128-lowercase-hex-digestValue-and-objectType-public-key`
- `recordContext`: `field-1-exactly-1668-octets-and-valid-complete-QVCS-header;field-5-equals-header-recordCount-in-1-through-12288;field-2-is-less-than-field-5;fields-3-and-4-are-equal-in-1-through-1048576-and-equal-the-wire-derived-current-record-length`
- `failure`: `sealed-context-invalid-zero-provider-calls-zero-plaintext-callbacks`
<!-- /qv-block -->

### 4.8 QVPL: the payload frame

The immutable payload: a fixed prefix, the canonical payload header, and the AEAD records. Its bytes are exactly what the QVFR fragments encode; its identity is the framed digest of the whole frame (purpose `payload-id/v1` in section 3.2).

<!-- qv-block id=qvpl-payload-frame -->
- `magicHex`: `5156504c`
- `frameVersion`: 1
- `reserved`: 0
- `prefixBytes`: 24
- `numericFields`

  | name | offset | bytes | encoding |
  | --- | --- | --- | --- |
  | `magic` | 0 | 4 | `fixed-octets` |
  | `frameVersion` | 4 | 2 | `uint16-be` |
  | `reserved` | 6 | 2 | `uint16-be-zero` |
  | `headerLength` | 8 | 4 | `uint32-be` |
  | `recordCount` | 12 | 4 | `uint32-be` |
  | `plaintextLength` | 16 | 8 | `uint64-be` |

- `headerSchema`: `payload-header.schema.json`
- `headerEncoding`: `strict-utf8-rfc8785-exact-bytes`
- `record`
  - `prefixBytes`: 8
  - `numericFields`

    | name | offset | bytes | encoding |
    | --- | --- | --- | --- |
    | `recordIndex` | 0 | 4 | `uint32-be` |
    | `ciphertextLength` | 4 | 4 | `uint32-be` |

  - `body`: `ciphertext-exact-declared-length-then-16-byte-tag`
  - `ordering`: `contiguous-record-index-from-zero`
  - `finalRecord`: `all-nonfinal-records-exactly-1048576-bytes-final-record-is-remainder-or-zero-for-empty-payload`
- `identity`: `qv-hash-frame-v1-purpose-payload-id/v1`
- `identityFields`
  1. `1:ASCII_ID:QV-PAYLOAD-FRAME-v1`
  2. `2:OCTETS:exact-complete-payload-frame`
- `trailingBytes`: `forbidden`
<!-- /qv-block -->

<!-- qv-block id=qvpl-payload-crypto -->
- `payloadContextPurpose`: `payload-key-context/v1`
- `payloadContextFields`
  1. `1:ASCII_ID:archive-crypto-suite-id`
  2. `2:ASCII_ID:payload-suite-id`
  3. `3:OCTETS:archive-id-32`
  4. `4:OCTETS:payload-domain-32`
  5. `5:CANONICAL_JCS:exact-payload-header`
- `encryptionKey`: `KMAC256(DEK,payloadContext,256,QV-v3 payload encryption key)`
- `ivKey`: `KMAC256(DEK,payloadContext,256,QV-v3 payload IV key)`
- `noncePrefix`: `KMAC256(Kiv,payloadDomain,64,QV-v3 payload nonce prefix)`
- `nonce`: `nonce-prefix-8-octets-concatenated-with-u32be-record-index`
- `aadPurpose`: `payload-chunk-aad/v1`
- `aadFields`
  1. `1:CANONICAL_JCS:exact-payload-header`
  2. `2:UINT64:record-index`
  3. `3:UINT64:current-record-plaintext-length-equal-to-current-record-ciphertext-length`
  4. `4:UINT64:ciphertext-length-excluding-tag`
  5. `5:UINT64:record-count`
- `gcmTagBits`: 128
- `providerRepresentation`: `detached-ciphertext-and-tag-normalized-to-ciphertext-then-tag`
- `plaintextRelease`: `only-after-all-record-tags-payload-id-representation-fixity-and-policy-checks-succeed`
<!-- /qv-block -->

### 4.9 QVEN: the envelope frame

The envelope is replaceable without changing the payload. It carries the slots, each wrapping the same data encryption key for one route.

<!-- qv-block id=qven-envelope-frame -->
- `magicHex`: `5156454e`
- `frameVersion`: 1
- `reserved`: 0
- `prefixBytes`: 12
- `numericFields`

  | name | offset | bytes | encoding |
  | --- | --- | --- | --- |
  | `magic` | 0 | 4 | `fixed-octets` |
  | `frameVersion` | 4 | 2 | `uint16-be` |
  | `reserved` | 6 | 2 | `uint16-be-zero` |
  | `envelopeLength` | 8 | 4 | `uint32-be` |

- `envelopeSchema`: `envelope.schema.json`
- `envelopeEncoding`: `strict-utf8-rfc8785-exact-bytes`
- `identity`: `qv-hash-frame-v1-purpose-envelope-id/v1`
- `identityFields`
  1. `1:ASCII_ID:QV-ENVELOPE-FRAME-v1`
  2. `2:OCTETS:exact-complete-envelope-frame`
- `trailingBytes`: `forbidden`
<!-- /qv-block -->

## 5. Constructions

### 5.1 Suites, the data encryption key, key wrap and slots

<!-- qv-block id=composition-suites -->
- `format`: `quantum-vault-v3-crypto-suite-composition/v1`
- `status`: `proposed-disabled`
- `ownerAdr`: `009`
- `standards`
  1. `NIST-FIPS-203-final-2024-08-13`
  2. `NIST-SP-800-38D-final-2007-11-28`
  3. `NIST-SP-800-38F-final-2012-12-13-KW`
  4. `NIST-SP-800-185-final-2016-12-22`
  5. `RFC-3394-2002-09`
  6. `RFC-8785-2020-06`
  7. `W3C-WebCrypto-REC-20170126-provider-surface-only`
- `resourceProfile`: `quantum-vault-v3-resource-limit-profile/v1`
- `suiteIds`
  - `archive`: `QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1`
  - `payload`: `QV-PAYLOAD-AES-256-GCM-CHUNKED-v1`
  - `envelope`: `QV-CRYPTO-AGILE-ENVELOPE-v1`
  - `slotSet`: `QV-SLOT-SET-KMAC256-v1`
  - `mlKemSlot`: `QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1`
  - `thresholdSlot`: `QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1`
<!-- /qv-block -->

<!-- qv-block id=composition-dek -->
- `bytes`: 32
- `generation`: `fresh-independent-qualified-random-bytes`
- `directPayloadCipherUse`: false
- `persistence`: `only-as-aes-256-kw-wrapped-slot-data`
- `release`: `never-outside-authorized-secret-work-transaction`
<!-- /qv-block -->

<!-- qv-block id=composition-key-wrap -->
- `algorithm`: `AES-256-KW`
- `kekBytes`: 32
- `dekBytes`: 32
- `wrappedDekBytes`: 40
- `defaultInitialValueHex`: `a6a6a6a6a6a6a6a6`
- `aesKwpAllowed`: false
- `alternativeInitialValueAllowed`: false
- `aadAllowed`: false
- `assuranceBoundary`: `early-key-data-confidentiality-and-integrity-not-context-authentication-or-authorization`
<!-- /qv-block -->

<!-- qv-block id=composition-slots -->
- `minimumCount`: 1
- `maximumCount`: 255
- `ordering`: `strict-unsigned-lexicographic-decoded-slot-id-octets`
- `duplicateSlotId`: `whole-envelope-format-invalid`
- `duplicateRecipientKeyRef`: `whole-envelope-format-invalid`
- `duplicateRecoveryRouteRef`: `whole-envelope-format-invalid`
- `mlKemCiphertextBytes`: 1568
- `recipientAcceptanceKey`: `mandatory-distinct-signature-capable-key-reference-precommitted-by-slot`
- `thresholdSecretBytes`: 32
- `kekDerivation`: `KMAC256(slotSecret,slot-kek-context/v1-frame,256,QV-v3 slot KEK)`
- `slotContextPurpose`: `slot-kek-context/v1`
- `slotContextCommonFields`
  1. `1:UINT64:format-generation-3`
  2. `2:ASCII_ID:archive-crypto-suite-id`
  3. `3:ASCII_ID:slot-suite-id`
  4. `4:ASCII_ID:slot-kind`
  5. `5:OCTETS:archive-id-32`
  6. `6:OCTETS:payload-id-sha3-512-64`
  7. `7:OCTETS:slot-id-32`
- `slotContextMlKemFields`
  1. `8:OCTETS:recipient-key-ref-sha3-512-64`
  2. `9:OCTETS:recipient-acceptance-key-ref-sha3-512-64`
  3. `10:OCTETS:ml-kem-ciphertext-1568`
  4. `11:ASCII_ID:wrap-dek`
- `slotContextThresholdFields`
  1. `8:OCTETS:recovery-route-id-sha3-512-64`
  2. `9:ASCII_ID:wrap-dek`
- `newOrReplacedSlot`: `fresh-slot-id-and-fresh-ml-kem-encapsulation-when-applicable`
<!-- /qv-block -->

<!-- qv-block id=composition-slot-set-authentication -->
- `manifestBytes`: `exact-rfc8785-envelope-manifest-with-complete-ordered-slot-array`
- `tagKeyContextPurpose`: `slot-set-tag-key-context/v1`
- `tagKeyContextFields`
  1. `1:UINT64:format-generation-3`
  2. `2:ASCII_ID:archive-crypto-suite-id`
  3. `3:ASCII_ID:slot-set-profile-id`
  4. `4:OCTETS:archive-id-32`
  5. `5:OCTETS:payload-id-sha3-512-64`
- `tagInputPurpose`: `slot-set-tag/v1`
- `tagInputFields`
  1. `1:UINT64:format-generation-3`
  2. `2:ASCII_ID:archive-crypto-suite-id`
  3. `3:ASCII_ID:slot-set-profile-id`
  4. `4:OCTETS:archive-id-32`
  5. `5:OCTETS:payload-id-sha3-512-64`
  6. `6:CANONICAL_JCS:exact-envelope-manifest`
- `tagKey`: `KMAC256(DEK,tag-key-context-frame,256,QV-v3 slot-set tag key)`
- `tag`: `KMAC256(KslotTag,tag-input-frame,256,QV-v3 slot-set tag)`
- `tagBytes`: 32
- `comparison`: `exact-length-then-qualified-constant-time-all-32-octets`
- `kwSuccessPolicy`: `candidate-dek-not-accepted-until-complete-slot-set-tag-authenticates`
- `conflictingDekPolicy`: `any-distinct-authenticated-candidate-deks-fail-the-whole-operation`
<!-- /qv-block -->

### 5.2 Opening and rewrap

<!-- qv-block id=composition-opening -->
- `order`
  1. `bounded-structural-parse`
  2. `offline-reference-and-context-resolution`
  3. `explicit-secret-work-authorization`
  4. `slot-secret-decapsulation-or-reconstruction`
  5. `slot-kek-derivation`
  6. `aes-kw-unwrap-candidate-dek`
  7. `complete-slot-set-tag-authentication`
  8. `authenticated-candidate-dek-agreement`
  9. `payload-key-and-nonce-derivation`
  10. `staged-aes-gcm-record-authentication`
  11. `payload-representation-closure-and-policy-verification`
  12. `atomic-plaintext-release`
- `normalizedErrors`
  1. `conflicting-dek`
  2. `context-mismatch`
  3. `fixity-failed`
  4. `format-invalid`
  5. `payload-authentication-failed`
  6. `policy-ineligible`
  7. `resource-limit`
  8. `slot-authentication-failed`
  9. `slot-not-opened`
  10. `unsupported-suite`
- `publicErrorCoarsening`: `permitted-only-if-no-distinct-partial-success-secret-or-plaintext-output`
- `fallback`: `none`
<!-- /qv-block -->

<!-- qv-block id=composition-rewrap -->
- `authorization`: `explicit-current-state-rewrap-authorization-required`
- `preserve`
  1. `archiveId`
  2. `exact-payload-frame-bytes`
  3. `payloadId`
- `replace`
  1. `slot-set-tag`
  2. `envelope-frame`
  3. `envelopeId`
  4. `archive-state`
  5. `stateId`
- `retainedSlots`: `only-exact-byte-identical-slots-may-be-retained`
- `continuity`: `new-predecessor-to-successor-continuity-object-required-for-state-changing-operation`
- `approvalInheritance`: `forbidden`
- `evidenceInheritance`: `predecessor-evidence-remains-evidence-about-predecessor-only`
- `failureAtomicity`: `no-successor-state-or-partial-envelope-release-before-complete-verification`
<!-- /qv-block -->

### 5.3 The recipient key object

An ML-KEM-1024 opening key crosses the provider boundary as the 64-byte seed `d || z`. For private import, validate the 86-byte DER wrapper before passing its seed to the provider. Seed expansion returns the 1,568-byte raw encapsulation key. Decapsulation takes the seed and the ciphertext and derives the private key inside the provider for that call. The reader checks the public key, its claimed reference and a fresh pairwise encapsulation and decapsulation before using the candidate key.

<!-- qv-block id=ml-kem-1024-key-profile -->
- `format`: `quantum-vault-v3-ml-kem-1024-key-profile/v1`
- `status`: `proposed-disabled`
- `ownerAdr`: `005`
- `standards`
  1. `NIST-FIPS-203-final-2024-08-13`
  2. `NIST-SP-800-227-final-2025-09-18`
  3. `RFC-5958-2010-08`
  4. `RFC-9935-2026-03`
- `registration`
  - `keyObjectGeneration`: `QV-KEY-OBJECT-GENERATION-1`
  - `publicKeySuiteId`: `ML-KEM-1024-FIPS203-v1`
  - `canonicalPublicKeyEncodingId`: `ML-KEM-1024-RAW-EK-v1`
  - `publicImportWrapperEncodingId`: `ML-KEM-1024-RFC9935-SPKI-DER-v1`
  - `portablePrivateInterchangeEncodingId`: `ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1`
- `algorithm`
  - `parameterSet`: `ML-KEM-1024`
  - `securityCategory`: 5
  - `oid`: `2.16.840.1.101.3.4.4.3`
  - `oidDerValueHex`: `608648016503040403`
  - `encapsulationKeyBytes`: 1568
  - `decapsulationKeyBytes`: 3168
  - `ciphertextBytes`: 1568
  - `sharedSecretBytes`: 32
  - `seedBytes`: 64
  - `seedParts`: `first-32-octets-d-then-last-32-octets-z`
- `canonicalPublicKey`
  - `identityBytes`: `exact-fips-203-raw-encapsulation-key`
  - `wrapperBytesAreIdentity`: false
  - `validation`
    1. `byte-array-exactly-1568-octets`
    2. `byteencode12-bytedecode12-first-1536-octets-round-trip-exactly`
  - `reference`: `qv-hash-frame-v1-public-key-reference/v1-fields-generation-suite-encoding-raw-ek`
- `publicImportWrapper`
  - `syntax`: `RFC-9935-SubjectPublicKeyInfo-DER`
  - `totalBytes`: 1590
  - `algorithmIdentifier`: `id-alg-ml-kem-1024-with-parameters-absent`
  - `subjectPublicKey`: `zero-unused-bits-followed-by-exact-1568-octet-ek`
  - `completeInputRequired`: true
  - `berOrNonMinimalDerAllowed`: false
  - `trailingDataAllowed`: false
  - `normalization`: `discard-wrapper-and-return-validated-raw-ek`
- `portablePrivateInterchange`
  - `syntax`: `RFC-5958-OneAsymmetricKey-DER-containing-RFC-9935-seed-choice`
  - `totalBytes`: 86
  - `version`: 0
  - `algorithmIdentifier`: `id-alg-ml-kem-1024-with-parameters-absent`
  - `privateKeyOctetStringContent`: `0x80-0x40-followed-by-exact-64-octet-seed`
  - `acceptedChoice`: `seed-context-specific-implicit-0-only`
  - `attributesAllowed`: false
  - `publicKeyFieldAllowed`: false
  - `expandedKeyAllowed`: false
  - `bothAllowed`: false
  - `unknownExtensionsAllowed`: false
  - `berOrNonMinimalDerAllowed`: false
  - `trailingDataAllowed`: false
  - `protectionClaim`: `unprotected-sensitive-interchange-not-an-at-rest-protected-key-container`
- `normalization`
  - `beforeProviderImport`
    1. `bounded-exact-DER-or-raw-parse`
    2. `reject-unknown-suite-encoding-parameters-choice-fields-or-trailing-data`
    3. `validate-raw-ek-geometry-and-modulus`
    4. `extract-exact-64-octet-seed-from-validated-private-wrapper`
  - `publicKeyInput`: `validated-raw-encapsulation-key`
  - `privateKeyInput`: `exact-64-byte-seed-d-concatenated-with-z`
  - `seedExpansionOutput`: `return-the-exact-validated-encapsulation-key-or-no-output`
  - `decapsulationKey`: `provider-internal-never-returned`
  - `decapsulation`: `derive-the-key-from-the-seed-inside-the-provider-for-each-ciphertext`
  - `providerSerializationAuthority`: false
  - `providerFallback`: `none-provider-or-conversion-failure-makes-that-candidate-unsupported`
  - `unknownProviderRepresentation`: `reject-no-key-output`
- `generation`
  - `productionEntropy`: `fresh-qualified-64-octet-seed-first-32-d-last-32-z-minimum-256-bit-rbg-strength`
  - `nativeProviderRequirement`: `portable-generation-requires-the-exact-original-64-octet-seed-and-validated-raw-ek`
  - `reservedOperation`: `ml-kem-1024-keygen-is-disabled-and-unused-by-the-seed-import-profile`
  - `bundledAdapterRequirement`: `adapter-obtains-d-and-z-only-from-qualified-random-bytes-and-invokes-seed-expansion-with-no-public-deterministic-hook`
  - `expandedKeyToSeedRecovery`: `impossible-and-prohibited`
  - `unsupportedProviderRule`: `provider-without-exact-original-seed-output-cannot-perform-portable-key-generation`
  - `portableRelease`: `atomic-explicitly-authorized-final-artifact-transaction-after-all-key-checks`
  - `failure`: `no-wrapper-no-key-object-no-provider-or-representation-fallback`
- `consistencyChecks`
  - `rawEncapsulationKey`: `exact-length-and-fips-203-section-7.2-modulus-check`
  - `expandedDecapsulationKey`: `fips-203-section-7.3-length-and-hash-checks-hold-by-construction-for-the-provider-derived-key`
  - `claimedPublicKeyReference`: `match-the-typed-public-key-reference-derived-from-the-validated-raw-ek`
  - `pairwise`: `fresh-provider-generated-32-octet-m-encapsulate-then-decapsulate-and-qualified-constant-time-compare-exact-32-octet-shared-secrets`
  - `pairwiseRandomness`: `fresh-qualified-randomness-not-artifact-caller-or-production-test-hook`
  - `checkOrder`
    1. `parse-and-bound`
    2. `regenerate-from-seed`
    3. `validate-ek`
    4. `match-claimed-public-key-reference`
    5. `fresh-pairwise-encapsulate-decapsulate`
    6. `release-key-object-to-authorized-operation`
- `failure`
  - `publicResult`: `normalized-key-object-invalid-or-provider-unsupported`
  - `partialKeyOutput`: false
  - `sharedSecretOutputOnCheckFailure`: false
  - `fallbackProviderOrRepresentation`: false
  - `cleanup`: `release-provider-key-object-and-best-effort-wipe-seed-pairwise-secrets-and-intermediates`
  - `implicitRejection`: `same-length-ciphertext-mismatch-may-return-a-secret-that-is-not-success-or-authentication-evidence`
- `fips203PotentialUpdateDisposition`
  - `planningNoteDate`: `2025-11-17`
  - `sourceUrl`: `https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx`
  - `sourceSha3_512`: `fa862a7b621f000fadee79f0eeaa80e2e3ea291b2629223016957f3410d4f78fe9a98800076ba55473b43e065a783b950319b12fc8f380a6d928c3d855a7c180`
  - `spreadsheetClaim`: `potential-corrections-are-not-official-and-do-not-introduce-new-technical-requirements`
  - `entries`

    | location | classification | effect | algorithmOrOutputChange |
    | --- | --- | --- | --- |
    | `Appendix A` | `editorial-index-clarification` | `clarify-that-included-value-1-is-zeta-to-bitrev7-of-index-0-while-algorithms-9-and-10-use-indices-1-through-127` | false |
    | `Section 5.3 Algorithm 15 line 7 comment` | `editorial-variable-name-correction` | `comment-variable-v-is-corrected-to-w` | false |

  - `qvDisposition`: `reviewed-no-normative-algorithm-key-geometry-or-output-change-incorporated-final-2024-edition-remains-authority`
  - `futureUpdateRule`: `no-silent-inheritance-review-new-publication-and-allocate-new-profile-id-for-any-semantic-or-byte-change`
- `providerSurfaces`

  | surface | role | requirements |
  | --- | --- | --- |
  | `OpenSSL-3.5+-EVP_PKEY-and-EVP_KEM` | `candidate-provider-only` | `accept-only-the-validated-seed-for-private-import-reject-legacy-alternate-inputs-return-only-the-validated-ek-from-seed-expansion-and-require-the-fresh-import-pairwise-check` |
  | `Node.js-24.7.0+-node-crypto-or-WebCrypto-ML-KEM` | `candidate-provider-only` | `exact-runtime-probe-import-export-and-failure-semantics-no-stability-or-version-inference` |
  | `reviewed-bundled-ML-KEM-adapter` | `candidate-provider-only` | `exact-imported-subpath-lockfile-source-audit-KAT-PCT-and-no-production-deterministic-hook` |

- `claimLimits`
  1. `candidate-semantics-only-no-provider-or-recipient-key-path-is-enabled`
  2. `the-seed-wrapper-is-portable-interchange-not-protected-storage-or-backup-evidence`
  3. `a-key-reference-is-not-identity-authority-possession-or-recipient-privacy-evidence`
  4. `provider-API-or-library-behavior-is-never-format-authority-or-a-trust-root`
  5. `no-vendor-server-directory-CA-live-policy-or-package-carried-key-is-required-or-trusted`
<!-- /qv-block -->

### 5.4 Claim limits of the composition

<!-- qv-block id=composition-claim-limits -->
1. `candidate semantics remain proposed-disabled and authorize no conforming-v3 creation or provider`
2. `AES-KW success is not final DEK authentication and conveys no authority`
3. `ML-KEM implicit rejection output is not match or authentication evidence`
4. `payload AEAD authenticates bytes and context but does not establish creator authority`
5. `rewrap never inherits predecessor approval or evidence claims`
6. `provider and API behavior is a qualified execution surface rather than format authority or trust root`
7. `all authority and secret-work permission is explicit deployment-local offline input`
8. `no package-carried key self-signature vendor server CA or live policy service bootstraps trust`
<!-- /qv-block -->

## 6. Recovery

### Local maintenance policy

The following is a closed list. A missing edge, including an unknown profile or
a cross-profile migration, is denied. A profile match alone grants no authority.

| Operation | From and to | Independent checks | Preserved subject |
| --- | --- | --- | --- |
| `rotate` | `QV-ARCHIVE-STATE-v1` | Exact cohort pin, authenticated old personal sealed carrier, distinct new recipient key | Inner bytes, suite 1, padded class, state and cohort pin |
| `reshare` | `QV-PERSONAL-TRANSPARENT-THRESHOLD-v1` | Verified old quorum at epoch 0, changed geometry, owner signing key and separate successor pin | State, recovery route, envelope and encrypted payload |

Resharing generates fresh shares at epoch 1. Rotation and resharing leave existing
copies recoverable. A leaked data key or a change of authenticated payload requires
fresh encryption. A pin identifies a cohort under an independent provenance
assumption. It cannot establish freshness, prevent rollback or resist coercion.

### Ordinary carrier admission and continuity

Ordinary recovery admits at most 17 MiB per capsule and 64 MiB in total.
Each opened regular file within the per-file limit counts once per supplied position,
including repeated paths, hard links and unrecognized headers. Unreadable files and
oversized files contribute no bytes and cannot supply a share. Large recovery uses
its own admission rules.

An ordinary QVCT selection may discard a duplicate or a directly observed public
framing or policy refusal. The standalone QVSH and QVFR collection erasure rules
apply before collection admission. They do not authorize ignoring a nested error
during QVIC verification. Once inside that verification, a digest mismatch,
unattributed failure, cancellation or changed snapshot stops the transaction.
A strict profile continues to require every selected input to pass its own rules.

The default `check-reshare` policy accepts QSIG only. For a previously retained JSON receipt,
set `"historicalReceiptProfile": "QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1"`
in the local check configuration. This read-only profile uses the exact ASCII profile ID as
the ML-DSA-87 native context and signs the canonical record. QSIG uses an empty native
context and signs the complete signature input. A format mismatch ends verification.
Never derive the policy or the expected owner key from the receipt. Verify both cohorts
separately. A valid statement alone cannot establish which successor is current.

### Deep Archive candidate recovery

The disabled `QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1` profile uses the existing
ArchiveState grammar. Its exact ID occupies `archiveStateProfileId` in the
state committed by the cohort. It requires the personal operating profile and
transparent-audit disclosure floor. An independently retained canonical JCS
RecoveryIntent contains exactly `expectedArchiveStateProfileId` (this ID) and
`expectedCohortRef` (the existing typed cohort reference). The 4,096-byte
limit applies before parsing. A legacy pin selects only the legacy state
profile. A mismatch in either direction refuses recovery.

Before opening carriers, a Deep Archive reader requires every selected input
to be a readable QVCT and the key list to be empty. The authenticated envelope
must contain exactly one threshold-recovery slot matching the committed route.
The share and fragment thresholds must agree at stage 9, join 12.3.
A sealed substitution, an additional route or a profile mismatch refuses the
attempt before output. No product creator emits this profile. Independent
physical custody, absence of retained copies and long-term public authentication
require separate evidence.

### 6.1 Inputs and the anchor

Recovery takes explicit capsule files, an opening key for each sealed capsule, and the **recovery intent**, a non-artifact local input holding exactly one expected cohort reference obtained independently of the capsules. No capsule can select, supply or override it. Without it, or with a mismatch, the result is `unanchored` and no capsule is counted.

<!-- qv-block id=schema-recovery-intent -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://quantum-vault.local/schema/v3/m2/recovery-intent.schema.json",
  "title": "Quantum Vault exploratory local RecoveryIntent",
  "description": "Non-artifact independent input. Canonical RFC 8785 UTF-8 JSON, at most 4096 complete bytes before parsing; duplicate/noncanonical encodings are rejected. The loader snapshots this value for the transaction. No origin history or recovery-kit completeness follows from parsing.",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "expectedCohortRef"
  ],
  "properties": {
    "expectedArchiveStateProfileId": {
      "enum": [
        "QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1",
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
        "QV-PERSONAL-MULTI-ENTRY-v1",
        "QV-PERSONAL-TRANSPARENT-INVENTORY-v1"
      ]
    },
    "expectedCohortRef": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "digestAlgorithm",
        "digestValue",
        "objectType"
      ],
      "properties": {
        "digestAlgorithm": {
          "const": "QV-DIGEST-SHA3-512-v1"
        },
        "digestValue": {
          "type": "string",
          "pattern": "^[0-9a-f]{128}$"
        },
        "objectType": {
          "const": "custody-cohort"
        }
      }
    }
  }
}
```
<!-- /qv-block -->

<!-- qv-block id=recovery-execution -->
- `providerPreflight`
  - `stage`: 5
  - `timing`: `after explicit local authorization and before candidate-private consistency carrier-dependent ML-KEM matrix reconstruction Shamir reconstruction KMAC AES-KW or AES-GCM secret work`
  - `inputs`: `carrier-and-candidate-independent public preflight material only; deterministic operations use fixed public known-answer tuples, while random-bytes and randomized ML-KEM encapsulation use fresh throwaway capability or self-consistency probes over fixed public nonsecret parameters; no archive carrier candidate key recovery secret share fragment KEK DEK or payload byte influences the result`
  - `deterministicKatRule`: `KMAC AES-KW AES-GCM decryption and deterministic ML-KEM seed-expansion checks use exact fixed public KAT inputs and exact expected outputs; a mismatch is provider-failure and no artifact-dependent work begins`
  - `randomizedProbeRule`: `random-bytes receives one exact 40-octet request and only the returned byte type and exact length are checked before immediate discard; randomized ML-KEM encapsulation uses the fixed public KAT encapsulation key, requires an exact 1568-octet ciphertext and 32-octet shared secret, decapsulates with the matching fixed public-test decapsulation key, and constant-time compares the two 32-octet values; neither randomized output is compared with a fixed expected value or retained`
  - `randomnessClaim`: `the throwaway probes establish only that the selected provider surface returns the required shapes and a self-consistent pairwise result in this invocation; they do not establish entropy quality unpredictability independence health or provider trust, which remain separate provider-qualification obligations`
  - `qvctCallCounts`
    - `random-bytes`: 1
    - `kmac256-l256`: 5
    - `kmac256-l64`: 1
    - `aes-256-kw-unwrap-32`: 1
    - `aes-256-gcm-encrypt`: 1
    - `aes-256-gcm-decrypt`: 2
  - `qvctCoverage`: `one complete threshold-and-payload deterministic tuple plus one local rollback-spool tuple and one throwaway randomness capability probe: one exact 40-octet random-bytes request with type and length validation but no fixed-value comparison; threshold KEK; AES-KW unwrap; slot-tag key and tag; payload encryption key IV key and nonce prefix; one detached-tag payload-record AES-GCM authentication; one spool-record AES-GCM encrypt/decrypt round trip`
  - `qvcsCallCounts`
    - `random-bytes`: 1
    - `ml-kem-1024-seed-expand`: 1
    - `ml-kem-1024-encapsulate`: 1
    - `ml-kem-1024-decapsulate`: 1
    - `kmac256-l256`: 9
    - `kmac256-l64`: 2
    - `aes-256-kw-unwrap-32`: 1
    - `aes-256-gcm-encrypt`: 1
    - `aes-256-gcm-decrypt`: 3
  - `qvcsCoverage`: `the QVCT deterministic and throwaway tuples plus one sealed-carrier tuple covering deterministic seed expansion, one fresh throwaway randomized ML-KEM pairwise encapsulation and decapsulation self-consistency check, keyCheck record-root IV-key nonce-prefix record-key, and one detached-tag sealed-record AES-GCM authentication`
  - `successRetention`: `retain only the fixed public nonsecret test constants seed ek ciphertext and shared secret from the ML-KEM KAT for sealed key-candidate dummy scheduling; their algorithmic private-key/shared-secret roles do not make these published test values secret and they can never qualify an artifact candidate; wipe all other preflight outputs before artifact-dependent work`
  - `failureResult`: `provider-failure`
  - `laterExceptionRule`: `no provider operation after this preflight may return provider-failure and no fallback provider retry or algorithm substitution is permitted; threshold KMAC or AES-KW exceptions normalize to slot-authentication-failed, payload KMAC or AES-GCM exceptions normalize to payload-authentication-failed, and rollback-spool CSPRNG AES-GCM filesystem I/O tag source-binding or cleanup exceptions normalize to staging-failed; QVCS publicly coarsens all three results to locked-or-corrupt`
- `ephemeralRollbackSpool`
  - `scope`: `transaction-local implementation mechanism only; never an archive object format identity trust root or portable dependency`
  - `keyAndNonce`: `for each spool request one fresh qualified CSPRNG 40-octet output, use octets 0..31 as the AES-256-GCM key and octets 32..39 as a unique nonce prefix, append UINT32_BE(recordIndex), never persist the key or reuse the key/prefix pair`
  - `records`: `split exact staged bytes into increasing records of at most 1048576 plaintext octets; each record stores UINT32_BE index UINT32_BE plaintextLength ciphertext of identical length and a detached 16-octet tag; exact recordCount and EOF are transaction metadata authenticated in every AAD`
  - `aadContext`
    - `contextId`: `localRollbackSpoolRecordAad`
    - `encoding`: `QVHF-v1`
    - `purposeId`: `local-spool-record-aad/v1`
    - `maximumFrameBytes`: 276
    - `fields`
      - [0]
        - `id`: 1
        - `type`: `ASCII_ID`
        - `source`: `spoolPurpose`
        - `allowedValues`
          1. `authenticated-qvfr-from-qvct-source`
          2. `authenticated-qvfr-from-qvcs-pass2`
          3. `validated-qvrp-before-stage12-release`
          4. `reconstructed-qvpl-before-payload-authentication`
      - [1]
        - `id`: 2
        - `type`: `OCTETS`
        - `source`: `sourceBindingSha3_512`
        - `exactBytes`: 64
      - [2]
        - `id`: 3
        - `type`: `UINT64`
        - `source`: `recordIndex`
        - `minimum`: 0
        - `maximum`: 16385
      - [3]
        - `id`: 4
        - `type`: `UINT64`
        - `source`: `recordCount`
        - `minimum`: 1
        - `maximum`: 16386
        - `greaterThanField`: 3
      - [4]
        - `id`: 5
        - `type`: `UINT64`
        - `source`: `currentRecordPlaintextLength`
        - `minimum`: 1
        - `maximum`: 1048576
      - [5]
        - `id`: 6
        - `type`: `UINT64`
        - `source`: `totalPlaintextLength`
        - `minimum`: 1
        - `maximum`: 17181311000
    - `geometry`: `recordCount=ceil(totalPlaintextLength/1048576); recordIndex<recordCount; currentRecordPlaintextLength=1048576 for every nonfinal record and totalPlaintextLength-recordIndex*1048576 for the final record`
    - `purposeLimits`

      | spoolPurpose | totalPlaintextMaximumBytes | recordCountMaximum | recordIndexMaximum |
      | --- | --- | --- | --- |
      | `authenticated-qvfr-from-qvct-source` | 8590659620 | 8193 | 8192 |
      | `authenticated-qvfr-from-qvcs-pass2` | 8590659620 | 8193 | 8192 |
      | `validated-qvrp-before-stage12-release` | 17179869184 | 16384 | 16383 |
      | `reconstructed-qvpl-before-payload-authentication` | 17181311000 | 16386 | 16385 |

    - `sourceIdentityBinding`: `field 2 is a purpose-specific source binding: for authenticated-qvfr-from-qvct-source use the complete raw FIPS-202 SHA3-512 identity of the exact outer QVCT source before streaming its public-but-sensitive QVFR into the spool and require the same complete source identity again before admitting the spool; for authenticated-qvfr-from-qvcs-pass2 use the complete raw FIPS-202 SHA3-512 identity of the exact pass-one QVCS carrier; for validated-qvrp-before-stage12-release use the complete raw FIPS-202 SHA3-512 identity of the exact pass-one QVPL frame; for reconstructed-qvpl-before-payload-authentication decode the already independently authenticated state.payloadRef and identical envelope.manifest.payloadRef QV-DIGEST-SHA3-512-v1 digestValue as exactly 64 octets before order 3 and later recompute payload-id/v1 from the exact complete QVPL at order 4`
    - `providerCompositionBindings`
      1. `docs/schema/v3/registry/provider-operations.json#aes-256-gcm-encrypt/local-rollback-spool-records-v1`
      2. `docs/schema/v3/registry/provider-operations.json#aes-256-gcm-decrypt/local-rollback-spool-records-v1`
  - `purposes`
    1. `authenticated-qvfr-from-qvct-source`
    2. `authenticated-qvfr-from-qvcs-pass2`
    3. `validated-qvrp-before-stage12-release`
    4. `reconstructed-qvpl-before-payload-authentication`
  - `filesystem`: `platform-neutral requirement: exclusive creation of a non-following regular storage object inside a private transaction-owned namespace with link alias replacement and source-change rejection, ciphertext-only contents, and no externally visible rename before policy release; POSIX maps this to an exclusively created mode-0600 no-follow regular file and a private directory, while a runtime without an equivalent ownership isolation replacement-detection and cleanup guarantee is unsupported`
  - `qvfrSchedule`: `during QVCS outer pass two authenticate QVIC and encrypt each exact authenticated QVFR into its own authenticated-qvfr-from-qvcs-pass2 spool with ceil(fragmentLength/1048576) AES-GCM encrypt calls; during the bounded QVCT source pass stream each exact parsed QVFR into its own authenticated-qvfr-from-qvct-source spool with the same call count, bind it to the first complete raw outer-QVCT SHA3-512, and admit it only after a second complete same-source identity is equal; at stage11 order 3 use zero-based spoolRecordIndex as the outer loop and increasing admitted fragmentIndex as the inner loop, where the lowest recoveryCount fragments are the basis and all later fragments are extras; for each batch decrypt and retain every basis record exactly once, reconstruct each exact tentative QVPL byte range and immediately encrypt it into one reconstructed-qvpl-before-payload-authentication spool in increasing output-record order, then decrypt each extra record exactly once and compare its expected re-encoding on the fly; wipe the complete batch before the next index; no raw reconstructed QVPL byte may be persisted`
  - `qvplSchedule`: `before order 3 obtain field-2 bytes only by strict decoding of the identical independently authenticated state.payloadRef and envelope.manifest.payloadRef digestValue; encrypt exactly ceil(originalLength/1048576) increasing reconstructed QVPL records at order 3 under one fresh spool key; decrypt those exact byte-identical nonce AAD ciphertext and tag tuples exactly once at order 4 for strict framing EOF identity and context validation, exactly once at order 8 while authenticating payload records, and for large payload only exactly once more at order 9 while reauthenticating and validating/staging QVRP; small order 9 uses the bounded authenticated memory from order 8 and performs zero QVPL-spool decryptions; replacement framing source-binding tag or cleanup failure rolls back all dependent state`
  - `qvplSourceChangeRule`: `after the final order-3 record close the writer and freeze the exact complete ciphertext-spool byte length EOF and raw SHA3-512; retain one already-open non-following handle when the platform permits, otherwise reopen only through the private transaction namespace with the filesystem identity checks; at orders 4 8 and large-only 9 require exact record framing order count lengths tags EOF and complete ciphertext-spool SHA3-512 equality with the frozen value; byte-identical replacement is semantically the same source, while any other change is staging-failed and invalidates every derived plaintext buffer QVRP spool and pending output before release`
  - `qvfrBoundedScratch`: `before the first stage11 order-3 source-spool provider call or reconstructed-QVPL spool encryption, checked arithmetic over exact per-record maxima must prove that the sum of all retained basis-record plaintext clones plus one output working record plus one retained extra-record plaintext clone when extras exist plus the recoveryCount*4096-byte block output plus one maximum-record transient-copy allowance is at most the ADR-008 9437184-byte tracked-live-secret ceiling; the transient-copy allowance covers the mutually exclusive source/provider result while its mandatory defensive clone is made or the tentative-spool pending-plaintext copy while a full output record is yielded; every individual allocation is at most 1048576 bytes; otherwise return resource-limit with zero order-3 source-spool decryptions and zero order-3 output-spool encryptions; no implementation may retain one maximum-size plaintext record for every admitted fragment; tentative QVPL storage is only the ciphertext of the reconstructed-qvpl-before-payload-authentication authenticated rollback spool, never raw QVPL QVRP or representation plaintext, and remains uncommittable until stage11 order 4 recomputes exact EOF payloadId and context`
  - `qvfrFailureSchedule`: `all same-context fragment spools have identical recordCount; if a local-spool pre-provider framing source-binding or replacement check first fails at batch r and ordered admitted-fragment position p, exactly r*admittedFragmentCount+p earlier source-spool decryptions completed; if the provider or tag check is attempted and fails there, exactly r*admittedFragmentCount+p+1 were attempted; immediately wipe the held batch, roll back the tentative QVPL source, schedule no later spool decrypt or matrix work, and return staging-failed internally with QVCS public coarsening; authenticated extra-fragment byte mismatches instead accumulate through every later batch and return one fixity-failed only after the complete fixed schedule`
  - `qvplFailureSchedule`: `order-3 reconstructed-QVPL spool records are encrypted only after the corresponding complete output record is reconstructed and all earlier source-spool calls and matrix work succeeded; failure before output provider entry leaves exactly the number of earlier complete output records encrypted, failure in output record r attempts exactly r+1 output encryptions, and either case destroys the output key and rolls back all ciphertext with no order-4-or-later call; at orders 4 8 and large-only 9, pre-provider replacement framing or AAD-source-binding failure before record r leaves exactly r earlier QVPL-spool decryptions completed in that order, while an attempted tag or provider failure makes r+1 attempts, then wipes plaintext and keys and performs no later record or stage; every repeated decryption is permitted only for the byte-identical nonce AAD ciphertext and tag tuple created at order 3`
  - `qvrpSchedule`: `for payload plaintext above 8388608 bytes stage11 order 9 QVPL pass two tees each authenticated plaintext byte simultaneously into the streaming QVRP validator and a distinct AES-GCM rollback spool with ceil(qvrpLength/1048576) encrypt calls; the spool remains ineligible and uncommittable until complete QVRP validation and pass-one/pass-two source SHA3-512 equality succeed, otherwise discard it; stage12 decrypts records exactly once directly into the exclusive no-follow final-output transaction with the same number of calls and reparses framing before commit`
  - `failureResult`: `any post-preflight spool randomness AES-GCM I/O tag source-binding or cleanup failure is staging-failed internally and also publicly for QVCT, but locked-or-corrupt for QVCS; cancellation and checked resource limits retain their global classes`
  - `cleanup`: `on failure cancellation or startup crash recovery best-effort wipe every in-memory key nonce and plaintext buffer, close handles, and delete or quarantine the ciphertext spool; on a successful release path first validate every final byte and exact EOF while the final-output transaction remains uncommitted, then close and delete the source spool and wipe its key, and only after that required cleanup succeeds atomically commit final output; cleanup failure keeps final output uncommitted, rolls it back, returns the mapped staging failure, wipes the key, and leaves any undeletable orphan encrypted and quarantined for later deletion`
  - `plaintextPolicy`: `no raw QVCS outer plaintext or QVCT public-but-sensitive QVFR reconstructed QVPL QVRP entry or representation metadata is written to a temporary file; QVFR staging is ciphertext-only and purpose-separated, and no external consumer callback occurs before stage12`
- `originAnchorPolicy`
  - `evaluationStage`: 10
  - `personalLocalInput`: `RecoveryIntent is non-artifact deployment-local input with exactly one expectedCohortRef typed custody-cohort reference independently obtained before this recovery attempt; compare it to the stage-9 identity-checked cohort before any counting or secret work; derive the state binding transitively`
  - `portableInput`
    - `schema`: `docs/schema/v3/m2/recovery-intent.schema.json`
    - `encoding`: `RFC8785-canonical-UTF8-JSON`
    - `maximumBytes`: 4096
    - `invalidResult`: `unanchored`
    - `snapshot`: `validate-and-copy-once-per-transaction`
    - `forbidden`
      1. `expectedStateRef`
      2. `extra-fields`
      3. `duplicate-fields`
      4. `noncanonical-encoding`
      5. `artifact-carried-bootstrap`
  - `localResult`
    - `anchoredCohortRef`: `independently-retained-exact-cohort`
    - `anchoredStateRef`: `derived-from-identity-checked-cohort-stateRef`
    - `stateOrigin`: `bound-transitively-through-pinned-cohort`
    - `distributionOrigin`: `bound-to-independent-creation-record`
    - `publicSealedDiagnostics`: `scalar-allowlist-without-either-reference-or-capsule-inventory`
    - `recoveryKitCompleteness`: `not-established-external-protected-key-adapter-and-cold-loss-drill-remain-M3-00`
  - `governedAlternative`: `an explicitly adopted portable deployment-local governance root may anchor a later governed profile; package-carried self-assertion alone is unanchored and the M2 personal profile defines no governance bootstrap`
  - `missingOrMismatchResult`: `unanchored`
  - `effect`: `an unanchored cold import may be structurally inspected or quarantined but is not counted for reconstruction and cannot enter stage 11 perform Shamir secret work auto-extract or release plaintext`
  - `trustBoundary`: `no vendor CA server network directory live policy service or package-carried key can supply this anchor implicitly`
- `stage11Order`
  - [0]
    - `order`: 1
    - `name`: `same-context-aggregation-and-deduplication`
    - `secretWork`: false
    - `providerCallCounts`
      - (empty)
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `context-mismatch` | `sort stage-10 eligible capsules by capsuleIndex and require closureRef packageSnapshotRef archive state cohort shareEpoch payloadRef recoveryRouteRef share profile fragment profile and complete threshold fragment originalLength blockCount and source geometry equality across the collection` |
      | 2 | `context-mismatch` | `for one capsuleIndex coordinate or fragmentIndex accept an exact byte-identical duplicate only once and reject any different authenticated QVIC QVSH or QVFR bytes at that index; fail the complete attempt without subset search` |

    - `successEffect`: `freeze one immutable deduplicated collection in increasing capsuleIndex coordinate and fragmentIndex order`
  - [1]
    - `order`: 2
    - `name`: `coverage-counts-before-secret-work`
    - `secretWork`: false
    - `providerCallCounts`
      - (empty)
    - `subchecks`

      | suborder | counter | failureResult | rule |
      | --- | --- | --- | --- |
      | 1 | `eligibleDistinctFragmentCount` | `insufficient-fragment-coverage` | `finalize eligibleDistinctFragmentCount and require it to be at least cohort.fragmentRecoveryCount` |
      | 2 | `eligibleDistinctShareCount` | `insufficient-share-coverage` | `only after fragment coverage succeeds finalize eligibleDistinctShareCount and require it to be at least cohort.shareThreshold` |

    - `simultaneousFailureRule`: `if both counts are short the terminal first failure is insufficient-fragment-coverage; both checks are count and context work only and occur before every stage11 order-3-or-later matrix operation Shamir interpolation KMAC AES-KW payload AES-GCM or local-spool provider call; provider-preflight and carrier-authentication calls completed at earlier global stages remain counted separately`
  - [2]
    - `order`: 3
    - `name`: `fragment-reconstruction`
    - `secretWork`: false
    - `providerCallCounts`
      - `qvcs-local-spool-aes-256-gcm-decrypt`: `sourceSpoolRecordCount*admittedFragmentCount where sourceSpoolRecordCount=ceil(fragmentLength/1048576)`
      - `qvct-local-spool-aes-256-gcm-decrypt`: `sourceSpoolRecordCount*admittedFragmentCount where sourceSpoolRecordCount=ceil(fragmentLength/1048576)`
      - `local-spool-aes-256-gcm-encrypt-reconstructed-qvpl`: `qvplSpoolRecordCount where qvplSpoolRecordCount=ceil(originalLength/1048576)`
    - `action`: `select the lowest cohort.fragmentRecoveryCount distinct authenticated fragment indices and reconstruct the exact padded QVPL source with the frozen GF(0x11d) matrix using recoveryExecution.ephemeralRollbackSpool.qvfrSchedule, qvfrBoundedScratch, and qvfrFailureSchedule`
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `fixity-failed` | `before truncation require every reconstructed virtual tail byte from originalLength through paddedSourceLength-1 to be zero` |
      | 2 | `fixity-failed` | `re-encode and full-byte constant-time compare every authenticated extra fragment in increasing fragmentIndex without early exit, OR all byte differences into one irreversible mismatch bit, traverse exactly extraFragmentCount complete bodies and return one fixity-failed only after all extras; expose no index and perform no subset search` |

    - `successEffect`: `retain the exact reconstructed QVPL frame only as the immutable authenticated reconstructed-qvpl-before-payload-authentication ciphertext spool bound to the independently authenticated expected payloadRef digest; QVCS and QVCT source QVFR bytes came only through purpose-separated authenticated local-spool decryptions after their carrier-specific source identity checks; no raw QVPL persistence and no payload plaintext exists`
  - [3]
    - `order`: 4
    - `name`: `payload-frame-preflight-identity-and-context`
    - `secretWork`: false
    - `providerCallCounts`
      - `local-spool-aes-256-gcm-decrypt-reconstructed-qvpl`: `qvplSpoolRecordCount`
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `resource-limit` | `with checked wide arithmetic require the reconstructed QVPL complete frame control region record count ciphertext aggregate and per-record lengths to fit ADR-008 and ADR-009 exact bounds before allocation narrowing identity calculation or secret work` |
      | 2 | `format-invalid` | `strictly parse QVPL magic frameVersion=1 reserved=0 exact prefix and record geometry contiguous indices strict canonical closed payload header member types and non-suite values and exact EOF; framing or canonicality failure precedes suite selection and identity` |
      | 3 | `unsupported-suite` | `require payload header cryptoSuiteId and payloadSuiteId to be the registered proposed-disabled ADR-009 values; selector mismatch is unsupported-suite rather than a generic schema failure` |
      | 4 | `context-mismatch` | `require the exact parsed QVPL frame byte length through exact EOF to equal the identical authenticated QVFR originalLength fixed at stage11 order 1` |
      | 5 | `fixity-failed` | `recompute payload-id/v1 from the exact complete QVPL frame and require equality with both state.payloadRef and envelope.manifest.payloadRef` |
      | 6 | `context-mismatch` | `require payloadHeader.archiveId = closure.archiveId = state.archiveId = envelope.manifest.archiveId` |
      | 7 | `context-mismatch` | `require payloadHeader.representationRootRef = the identity-authenticated state.representationManifestRef deferred terminal` |

    - `successEffect`: `payload framing identity archive and representation context are fixed before recovery-secret reconstruction or payload decryption; retain only the same encrypted QVPL spool and validated nonsecret framing metadata`
  - [4]
    - `order`: 5
    - `name`: `share-reconstruction`
    - `secretWork`: true
    - `providerCallCounts`
      - (empty)
    - `action`: `select the lowest cohort.shareThreshold distinct authenticated coordinates and interpolate the exact 32-byte recovery secret at zero with the frozen GF(0x11b) formula`
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `fixity-failed` | `evaluate the unique degree-less-than-threshold interpolant at every authenticated extra coordinate in increasing order without early exit, full-byte constant-time compare all 32 bytes, OR all differences into one irreversible mismatch bit, execute exactly extraShareCount evaluations and 32*extraShareCount byte comparisons and return one fixity-failed only after all extras; expose no coordinate and perform no subset search` |

    - `failureCleanup`: `best-effort wipe the recovery secret interpolant coefficients basis and extra-share work buffers`
  - [5]
    - `order`: 6
    - `name`: `threshold-slot-open`
    - `secretWork`: true
    - `providerCallCounts`
      - `kmac256-l256`: 1
      - `aes-256-kw-unwrap-32`: 1
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `slot-authentication-failed` | `derive the exact route-bound KEK with one KMAC256-L256 call and AES-KW unwrap the unique already selected 40-byte threshold-slot wrapped DEK with one call; provider exception invalid output length or RFC-3394 integrity failure accepts no DEK and permits no fallback retry` |

    - `successEffect`: `retain one transaction-scoped 32-byte candidate DEK that remains unaccepted until stage11 order 7`
  - [6]
    - `order`: 7
    - `name`: `complete-slot-set-authentication`
    - `secretWork`: true
    - `providerCallCounts`
      - `kmac256-l256`: 2
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `slot-authentication-failed` | `derive KslotTag and recompute the tag over the exact complete canonical envelope manifest using two KMAC256-L256 calls then require exact 32-byte outputs and constant-time compare all 32 tag bytes; exception length or mismatch accepts no DEK and permits no fallback retry` |

    - `successEffect`: `only now mark the candidate DEK authenticated for this exact archive payload and complete slot set`
  - [7]
    - `order`: 8
    - `name`: `payload-record-authentication`
    - `secretWork`: true
    - `providerCallCounts`
      - `local-spool-aes-256-gcm-decrypt-reconstructed-qvpl`: `qvplSpoolRecordCount`
      - `kmac256-l256`: 2
      - `kmac256-l64`: 1
      - `aes-256-gcm-decrypt`: `recordCount`
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `payload-authentication-failed` | `derive payload Kenc Kiv and nonce prefix with the exact three KMAC calls then authenticate every QVPL record in increasing recordIndex using exact ADR-009 nonce AAD ciphertext and detached tag; stop after first failure f with f+1 GCM attempts wipe and rollback, no fallback retry and no externally observable plaintext callback` |

    - `stagingRule`: `at most 8388608 plaintext bytes retain bounded non-release memory; above that limit authenticate and discard pass one while retaining the immutable encrypted source and keys inside the rollback transaction`
    - `sourceBinding`: `for every payload decrypt the authenticated reconstructed-QVPL spool byte-identically; for a large payload compute raw FIPS-202 SHA3-512 over the exact QVPL source during pass one and require a byte-for-byte third spool read plus equal raw SHA3-512 during pass two before any QVRP staging transaction may commit`
    - `successEffect`: `all QVPL records are authenticated but no representation byte is externally released`
  - [8]
    - `order`: 9
    - `name`: `representation-validation-and-staging`
    - `secretWork`: true
    - `providerCallCounts`
      - `small`
        - `local-spool-aes-256-gcm-decrypt-reconstructed-qvpl`: 0
      - `large`
        - `local-spool-aes-256-gcm-decrypt-reconstructed-qvpl`: `qvplSpoolRecordCount`
        - `aes-256-gcm-decrypt`: `recordCount`
        - `local-spool-aes-256-gcm-encrypt-validated-qvrp`: `ceil(qvrpLength/1048576)`
    - `subchecks`

      | suborder | failureResult | rule |
      | --- | --- | --- |
      | 1 | `payload-authentication-failed` | `for a large payload decrypt every reconstructed-QVPL spool record for the third and final time using the byte-identical nonce AAD ciphertext and tag tuple, reauthenticate every payload record in increasing order, and tee each authenticated plaintext byte simultaneously into the streaming QVRP validator and an ineligible validated-QVRP rollback spool; first payload failure f has recordCount+f+1 payload GCM calls and releases nothing; require complete raw QVPL SHA3-512 equality with pass one before the QVRP spool can become eligible; small payload uses the already authenticated bounded staging bytes and performs zero QVPL-spool calls at order 9` |
      | 2 | `resource-limit` | `preflight QVRP total control entry count per-entry and aggregate bounds with checked arithmetic before allocation narrowing path materialization or consumer work` |
      | 3 | `format-invalid` | `strictly parse exact QVRP header canonical closed manifest path and media rules entry framing lengths order and exact EOF including exact and ASCII-fold ancestor-descendant rejection` |
      | 4 | `fixity-failed` | `recompute every representation-entry-id/v1 from each exact streamed entry byte string and require equality with the corresponding canonical manifest entry reference` |
      | 5 | `fixity-failed` | `recompute representation-manifest-commitment/v1 from the exact canonical QVRP manifest and require equality with both the authenticated payloadHeader.representationRootRef and the independently bound state.representationManifestRef; the sole manifest and its fresh secret salt exist only inside QVRP` |
      | 6 | `staging-failed` | `for QVRP above 8388608 bytes require the simultaneous tee to have produced exactly ceil(qvrpLength/1048576) authenticated spool records and mark that spool eligible only after subchecks 1 through 6 and source SHA3-512 equality succeed; any spool error discards it rolls back and invokes no external consumer` |

    - `successEffect`: `at most 8388608 validated QVRP bytes remain in non-release memory; larger validated QVRP exists only in the authenticated ciphertext spool; only stage 12 restore policy may decrypt directly into and commit exclusive no-follow final files`
- `postPreflightProviderFailures`
  - `thresholdKmacOrAesKw`: `slot-authentication-failed`
  - `payloadKmacOrAesGcm`: `payload-authentication-failed`
  - `localRollbackSpool`: `staging-failed`
  - `sealedPublicCoarsening`: `locked-or-corrupt`
  - `providerFailureAfterStage5`: `forbidden`
  - `fallbackOrRetry`: `forbidden`
- `observableWorkPolicy`
  - `claim`: `equal public error codes do not establish timing work-count power memory or progress indistinguishability between no-match late-tag-failure and other failures`
  - `suppression`: `emit no externally observable per-candidate per-record share fragment or stage progress logs telemetry callbacks notifications or remote responses during secret work; expose only the terminal normalized local result after wipe and rollback`
  - `remoteOracleUse`: `forbidden; recovery is local offline client operation`
  - `dummyWorkLimit`: `candidate dummy continuation closes the small bounded normalization schedule only; fixed dummy payload-scale or gigabyte AES-GCM work is neither required nor permitted`
<!-- /qv-block -->

### 6.2 Stage order

<!-- qv-block id=recovery-failure-order -->

| stage | name | rule |
| --- | --- | --- |
| 1 | `aggregate-preflight` | `checked total/count/control-region bounds before narrowing allocation read or provider call` |
| 2 | `outer-structure` | `fixed magic generation suite class flags reserved lengths record geometry and exact EOF` |
| 3 | `locked-observation` | `report only allowed clear generation suite and padded class with all inner results not-evaluated` |
| 4 | `authorization` | `require explicit local authorization before private-key work` |
| 5 | `candidate-normalization-and-provider-preflight` | `after authorization QVCS first snapshots the complete candidate array and exact tuples checks count closed members constants DER reference shape and duplicates then sorts; zero invalid or over-limit input terminates with exactly zero preflight calls; QVCT has no candidate tuple; next run exactly one carrier-independent recoveryExecution.providerPreflight using the QVCT threshold/payload or QVCS sealed-plus-full-recovery operation/count table and only this call batch may return provider-failure; after preflight QVCS completes the fixed all-candidate ADR-005 dummy-continuation schedule before carrier-dependent private-key work` |
| 6 | `key-trials` | `schedule one ML-KEM attempt and one KMAC attempt per candidate without early success, mask failed trials, require no provider-operation failure and exactly one match, and otherwise return locked-or-corrupt` |
| 7 | `carrier-authentication` | `use the frozen small-open or two-pass schedule; pass one authenticates all records without parsing hidden fields, pass two is rollback-only until exact source identity and all joins validate; fail on the first record error with the specified call counts, wipe, and release nothing` |
| 8 | `sealed-plaintext` | `for QVCS validate prelude equality true inner length exact padding class streamed zero padding and QVSP binding grammar; QVCT has no QVSP and skips this stage without synthetic bytes` |
| 9 | `capsule-closure-membership` | `for each capsule execute innerCapsule.stage9FailurePrecedence then every stage9JoinOrder subcheck in exact order; stage 9 uses only authenticated per-capsule records references semantic fields QVSH QVFR commitments and Merkle proof and never reconstructs QVPL authenticates payload records or parses QVRP` |
| 10 | `origin-and-disclosure-policy` | `first apply recoveryExecution.originAnchorPolicy to the identity-checked cohort and return unanchored without counting any capsule on absence or mismatch; only after origin is anchored apply the state-bound disclosure floor before counting the capsule or allowing reconstruction` |
| 11 | `reconstruction` | `execute recoveryExecution.stage11Order exactly from 1 through 9 including fragment-before-share coverage lowest-k QVFR reconstruction QVPL preflight/identity/context before Shamir lowest-t QVSH reconstruction unique threshold-slot open complete slot-set authentication all-record payload authentication and sole internal QVRP manifest commitment to payload-header/state joins` |
| 12 | `release` | `after every prior result succeeds apply restore policy; for bounded memory write validated bytes only through an explicit exclusive no-follow atomic no-overwrite consumer, and for a QVRP spool decrypt exactly ceil(qvrpLength/1048576) authenticated local records directly into that still-uncommitted transaction while reparsing framing; after exact EOF and every output validates close and delete the source spool and wipe its key before atomically committing final output; any validation or required cleanup failure leaves output uncommitted, wipes, rolls back, and deletes or quarantines the encrypted spool` |

<!-- /qv-block -->

### 6.3 Results and error classes

<!-- qv-block id=recovery-result-taxonomy -->
- `registeredResults`
  1. `cancelled`
  2. `context-mismatch`
  3. `fixity-failed`
  4. `format-invalid`
  5. `insufficient-fragment-coverage`
  6. `insufficient-share-coverage`
  7. `locked`
  8. `locked-or-corrupt`
  9. `payload-authentication-failed`
  10. `policy-ineligible`
  11. `provider-failure`
  12. `resource-limit`
  13. `slot-authentication-failed`
  14. `staging-failed`
  15. `unanchored`
  16. `unsupported-generation`
  17. `unsupported-suite`
- `globalRules`

  | condition | result | effect |
  | --- | --- | --- |
  | `explicit cancellation observed at any stage` | `cancelled` | `terminal wipe rollback no new work no plaintext` |
  | `checked resource count length arithmetic allocation recursion or work bound exceeded before semantic use` | `resource-limit` | `terminal no narrowing allocation or provider call beyond the checked bound` |
  | `unsupported outer format generation: a QVCS or QVCT formatGeneration other than 3 after exact magic and zero flags` | `unsupported-generation` | `terminal before private work` |
  | `unsupported clear outer suite or codec code` | `unsupported-suite` | `terminal before private work` |

- `familyRules`

  | family | condition | result |
  | --- | --- | --- |
  | `QVCT-QVEN-QVRP-QVSH-QVFR-QVCL-QVIC` | `magic inner-object version flags reserved field canonical-JCS schema semantic-validation count length order duplicate slot or route arithmetic truncation extension or exact-EOF failure when parsed as an explicit standalone object` | `format-invalid before typed-identity recomputation or relationship joins` |
  | `QVCL` | `missing extra duplicate aliased identity-mismatched or root-unreachable inventory record or unresolved required terminal` | `fixity-failed` |
  | `QVCL` | `unlisted object type unlisted typed-reference path forbidden control-object dependency cycle mutable/latest/network resolution or cross-profile reference type` | `context-mismatch` |
  | `QVIC` | `stage9FailurePrecedence phase 1 2 or 3 failure` | `the exact phase failureResult; standalone framing is format-invalid identity/cardinality is fixity-failed and closed-graph misuse is context-mismatch` |
  | `QVIC` | `stage9JoinOrder relationship profile cohort state route archive roster ceremony index geometry or carrier-conditional QVSP equality mismatch` | `the exact first subcheck failureResult which is context-mismatch for authenticated semantic/reference equality` |
  | `QVIC` | `stage9JoinOrder closure or snapshot identity share or fragment commitment or Merkle-proof recomputation mismatch` | `the exact first subcheck failureResult which is fixity-failed` |
  | `QVIC` | `state-rebind ceremony or nonzero personal/genesis share epoch in the M2 closure profile` | `context-mismatch and capsule is not counted; state-rebind remains reserved for ADR-110/M4` |
  | `QVSH-collection` | `a candidate has invalid standalone framing before cohort admission` | `item-level format-invalid; quarantine as one erasure and do not pass its coordinate to interpolation` |
  | `QVSH-collection` | `a candidate fails its authenticated share commitment before cohort admission` | `item-level fixity-failed; quarantine as one erasure and do not pass its coordinate to interpolation` |
  | `QVFR-collection` | `a candidate has invalid standalone framing before cohort admission` | `item-level format-invalid; quarantine as one erasure and do not pass its index to matrix decoding` |
  | `QVFR-collection` | `a candidate fails its authenticated fragment commitment before cohort admission` | `item-level fixity-failed; quarantine as one erasure and do not pass its index to matrix decoding` |
  | `QVSH-collection` | `fewer than threshold distinct authenticated same-context coordinates remain` | `insufficient-share-coverage` |
  | `QVFR-collection` | `fewer than recoveryCount distinct authenticated same-context indices remain` | `insufficient-fragment-coverage` |
  | `QVSH-QVFR-collection` | `authenticated inputs mix state cohort epoch payload profile geometry or duplicate coordinates/indices with different bytes` | `context-mismatch and fail the complete attempt rather than subset search` |
  | `QVSH-QVFR-collection` | `an authenticated extra share or fragment disagrees with the unique lowest-index basis reconstruction` | `fixity-failed and fail the complete attempt rather than subset search` |
  | `QVSH-QVFR-collection` | `both fragment and share coverage are insufficient at stage11 order 2` | `insufficient-fragment-coverage because fragment count is tested first; no secret work or provider call` |
  | `QVPL` | `stage11 order 4 checked bound structural suite identity or authenticated header-context failure` | `resource-limit then format-invalid then unsupported-suite then fixity-failed then context-mismatch in exact suborder` |
  | `threshold-slot-and-slot-set` | `post-preflight KMAC or AES-KW exception invalid output integrity failure or slot-set tag mismatch` | `slot-authentication-failed with no fallback retry or accepted DEK` |
  | `QVPL-payload-records` | `post-preflight payload KMAC or AES-GCM exception invalid output or tag mismatch` | `payload-authentication-failed with fail-fast record counts no fallback and no plaintext release` |
  | `QVRP-authenticated-plaintext` | `resource format entry-identity manifest-identity or payload-header/state commitment failure in stage11 order 9` | `resource-limit then format-invalid then fixity-failed in exact suborder` |
  | `local-rollback-staging` | `post-preflight local CSPRNG AES-GCM filesystem I/O tag source-binding or cleanup failure while creating reading validating or deleting an ephemeralRollbackSpool` | `staging-failed internally and publicly for QVCT with no fallback or release; QVCS publicly coarsens this internal class to locked-or-corrupt; explicit cancellation and checked resource limits retain their global classes` |
  | `QVCT` | `otherwise valid transparent capsule is below the state-bound disclosure floor` | `policy-ineligible and capsule is not counted` |
  | `QVCT-QVCS-origin` | `no independent local RecoveryIntent expectedCohortRef pin matches the identity-checked cohort or a later adopted deployment-local governance root anchors its governed scope` | `origin lane unanchored; inspect or quarantine only and do not enter stage 11 or release plaintext` |
  | `QVCS` | `before explicit authorization` | `locked with every inner result not-evaluated` |
  | `QVCS` | `zero candidates zero or multiple keyCheck matches carrier-dependent KEM KMAC AES-KW or GCM failure QVSP padding hidden QVIC closure identity join source-change slot/payload authentication or authenticated-inner failure` | `locked-or-corrupt` |
  | `QVCS` | `invalid local candidate set or user denial` | `policy-ineligible` |
  | `QVCT-QVCS` | `carrier-independent recoveryExecution.providerPreflight failure after authorization and before secret work` | `provider-failure; this result is forbidden for every later provider exception` |

- `sealedInnerCoarsening`: `when QVSH QVFR QVCL QVIC QVRP or payload details came from QVCS plaintext, all stage 7 through 11 failures are publicly locked-or-corrupt until a separately authenticated diagnostic export is explicitly authorized; internal deterministic classes remain test-only and release no hidden values`
- `negativeVectorRule`: `every immutable negative vector records family first failure stage internal deterministic class public result quarantine-or-terminal treatment provider and GCM call counts allocation high-water mark cancellation injection point and zero plaintext-callback count`
<!-- /qv-block -->

The registered error codes of the digest and decoder layers:

<!-- qv-block id=registry-error-codes -->
- `format`: `quantum-vault-v3-error-code-registry/v1`
- `status`: `proposed`
- `errorCodes`

  | id | ownerAdr | plaintextRelease |
  | --- | --- | --- |
  | `cancelled` | `008` | false |
  | `conflicting-dek` | `009` | false |
  | `context-mismatch` | `009` | false |
  | `fixity-failed` | `009` | false |
  | `format-invalid` | `009` | false |
  | `insufficient-fragment-coverage` | `011` | false |
  | `insufficient-share-coverage` | `011` | false |
  | `locked` | `004` | false |
  | `locked-or-corrupt` | `004` | false |
  | `payload-authentication-failed` | `009` | false |
  | `policy-ineligible` | `009` | false |
  | `provider-failure` | `014` | false |
  | `purpose-context-invalid` | `010` | false |
  | `resource-limit` | `008` | false |
  | `slot-authentication-failed` | `009` | false |
  | `slot-not-opened` | `009` | false |
  | `staging-failed` | `012` | false |
  | `unanchored` | `000` | false |
  | `unsupported-generation` | `001` | false |
  | `unsupported-suite` | `009` | false |

<!-- /qv-block -->

### 6.4 What a successful recovery has established

Before any plaintext is released a conforming reader has: authenticated each counted capsule's descriptor, closure and Merkle proof against the cohort; matched the cohort to the independent pin; reconstructed the recovery secret from at least the threshold of distinct, mutually consistent shares and rejected any conflicting share rather than searching subsets; rebuilt the QVPL frame from at least `k` authenticated fragments and re-encoded every extra fragment for comparison; opened the unique threshold slot, authenticated the complete slot set and every payload record; and parsed the whole QVRP, recomputing every entry identity and the manifest commitment bound in the payload header and the archive state. Capsules that do not open are never counted, and no step has a fallback path.

## 7. The recovery kit

A kit is the set of files an owner retains. The threshold covers only the capsules; everything else is needed once and is outside it.

| Item | Form | Notes |
| --- | --- | --- |
| Capsules | `n` files, each a QVCS or a QVCT | any `max(t, k)` intact capsules recover; one share and one fragment per capsule |
| Pin | the recovery intent, canonical JSON, at most 4,096 bytes | at least two separately held copies; loss of every copy blocks the anchored route |
| Public key reference | a typed reference of object type `public-key`, canonical JSON | needed to bind the opening key; recomputable only from the key it names |
| Protected key backup | 198 bytes, standard container, below | one per opening key |
| Backup secret | 64 lowercase hexadecimal characters from a CSPRNG | kept away from the backup; the format cannot check its entropy |
| Reader | software that implements this document | a binary is evidence for one build, not a long-term guarantee; keep this document, the schemas and the vectors |

### 7.1 The protected key backup

The 198-byte RFC 5958 `EncryptedPrivateKeyInfo` uses RFC 8018 PBES2 to protect the 86-byte RFC 9935 seed wrapper. A generated 256-bit secret is encoded as 64 lowercase hexadecimal characters and used as the passphrase. A reader validates the closed container profile before decrypting. After decryption it checks the seed wrapper, the derived public-key reference and the fresh pairwise result. These checks are necessary because AES-CBC alone provides no authentication.

<!-- qv-block id=kit-key-backup-profile -->
- `container`: `RFC 5958 EncryptedPrivateKeyInfo with RFC 8018 PBES2: PBKDF2-HMAC-SHA256, AES-256-CBC`
- `totalBytes`: 198
- `plaintext`: `the 86-byte seed-only RFC 9935 ML-KEM-1024 private key (22-byte fixed prefix, 64-byte seed)`
- `secret`: `exactly 64 lowercase hexadecimal characters, generated by a CSPRNG`
- `regions`

  | name | offset | bytes | content |
  | --- | --- | --- | --- |
  | `prefix` | 0 | 35 | `fixed: 3081c3305f06092a864886f70d01050d3052303106092a864886f70d01050c30240410` |
  | `salt` | 35 | 16 | `free` |
  | `pbkdf2-prf-iteration-and-cipher` | 51 | 33 | `fixed: 02020800300c06082a864886f70d02090500301d060960864801650304012a0410` |
  | `iv` | 84 | 16 | `free` |
  | `ciphertext-tag` | 100 | 2 | `fixed: 0460` |
  | `ciphertext` | 102 | 96 | `free` |

- `everyFixedOctetFlippedIsRefusedAndEveryFreeOctetFlippedIsAccepted`: true
<!-- /qv-block -->

### 7.2 Dependencies the threshold does not cover

Recovery always requires an independently retained pin and a compatible reader. Each sealed capsule counted towards the threshold also needs its opening key, which can be restored from its backup and separately retained secret. In owner-key mode a single key opens every capsule. In custodian-key mode each capsule uses a distinct key, so losing one key prevents that capsule from counting. Transparent capsules expose their inner capsule to each holder and require no opening key.

## 8. What a single algorithm failure does

Transparent recovery uses Shamir sharing, AES-256-GCM, AES-256 key wrap, KMAC256 and SHA3-512. Sealing adds ML-KEM-1024 around individual capsules. A failure that allows decryption of those carriers exposes each affected inner capsule, including its share, fragment and closure. The personal profile still requires enough distinct shares to reconstruct the recovery secret and enough fragments to rebuild the encrypted payload. This assumes that the other primitives and their composition continue to hold. The independent pin authenticates the expected cohort subject to its provenance, preservation and the collision resistance of SHA3-512. The personal profile has no signature-based origin claim.

### 8.1 Proposed lattice-independent Deep Archive

The [Deep Archive ADR](adr/2026-12-01-lattice-failure-readiness.md) proposes a separate, **proposed-disabled** profile for symmetric-only confidentiality and recovery under the stress-test assumption that lattice cryptography fails. This is not a registered wire suite, permission to create conforming archives, provider qualification, or a production security claim. Its proposed access graph has one threshold slot and no ML-KEM recipient slot, QVCS carrier, raw DEK escrow, password bypass, or fallback access path. A new archive uses a fresh independent random 256-bit DEK and a separate fresh independent random 256-bit recovery secret. AES-256-GCM protects the payload, KMAC256 derives purpose-bound keys and authenticates the complete slot set, and AES-256-KW wraps the DEK under the recovery-secret-derived KEK. All existing canonical parsing, context binding, staged authentication, cohort pinning, and resource limits still apply. This profile must run when every lattice provider is disabled; an unavailable lattice provider must not be preflighted or substituted.

QVCT discloses its complete QVIC, including the QVSH share and QVFR fragment. **Any `t` distinct valid, authenticated QVCT shares disclose the recovery secret**, regardless of whether `k` fragments have been gathered. `max(t, k)` intact QVCT files suffice for recovery when the other kit inputs are available; `t` such shares can suffice if a complete QVPL is available separately. The proposed profile therefore requires a documented, tested separation of physical and administrative custody, including copies and backups: no one compromise domain may collect `t` shares, and the `k`-fragment boundary must also be accounted for. Neither the independent pin nor software authorization preserves confidentiality after an adversary has the threshold material. The pin, retained reader and exact format evidence remain necessary for anchored offline recovery.

### Personal multi-entry creation

The proposed-disabled `QV-PERSONAL-MULTI-ENTRY-v1` state uses the unchanged
QVRP private manifest and entry digest grammar. The personal-backup state
declares sealed metadata-minimized or transparent audit disclosure. Authenticate
the independently retained cohort and exact profile. Stage 9 requires one
matching threshold slot, equal share/fragment thresholds and exactly the
declared carrier kind. A missing or substituted profile fails the pin join.
Each new state carries fresh keys, domains and randomness. Never infer names
from filesystem metadata; only the explicitly selected logical names and media
types enter the encrypted manifest. Timestamps, ownership, ACLs and xattrs
are omitted. Private names use the existing portable ASCII path profile.

The experimental product creator accepts 2–16 source entries totalling at
most 2,000,000 bytes. Take an independent, held regular-file snapshot of every
input. Validate all names, the aggregate length and each path before reading
source data. Compare all input hashes and bindings again before publishing
and verify entry order, boundaries, private metadata and exact content during
creator recovery. The reader uses existing authenticated QVRP limits; always
select a new private output directory for multi-entry restoration.

### Personal transparent thresholds

The proposed-disabled `QV-PERSONAL-TRANSPARENT-THRESHOLD-v1` archive state
uses the existing personal backup, transparent disclosure and single threshold
slot. All selected carriers must be QVCT. The independently retained intent
names this exact state profile and the cohort. Reject a missing, foreign or
substituted profile. The stage-9 join requires the share and fragment
thresholds to agree. A duplicate in the selected inputs is a refusal, even
with a complete quorum. The existing ordinary state's recovery policy remains
available for its own pins.

### Personal transparent inventory

The proposed-disabled `QV-PERSONAL-TRANSPARENT-INVENTORY-v1` archive state
takes the personal transparent threshold rules, share epoch zero and at most
sixteen capsules. Its capsules, and only its capsules, carry the descriptor
profile `QV-INNER-CAPSULE-INVENTORY-v1`, whose `cohortLeafHashesHex` lists
every leaf hash of the cohort in capsule-index order. Rebuild the tree from that
list and require it to equal `cohort.rootDescriptor`, then require the entry at
`capsuleIndex` to equal the capsule's own leaf hash (subcheck 20.4). The
member is outside the leaf's own proof, so only the root rebuild, anchored by
the pinned cohort, authenticates it. A holder can then classify other
transparent files and list the missing coordinates without reconstructing
anything. The list does not show that a missing capsule exists or is intact.
See `docs/adr/2026-12-09-personal-transparent-inventory.md`.

The experimental creator accepts an explicit profile option and writes one
transparent share per distinct selected output directory. Any threshold of
shares reveals the recovery secret. The operator must also separate copies
and backups. Directory identity detects two paths to the same directory;
physical and administrative custody needs independent evidence. Each output
uses the existing no-replace, per-file publication. An interruption can leave
complete, individually published files. This local personal mode makes no
Deep Archive custody or atomic multi-volume delivery claim.

### 8.2 Authentication and algorithm lifecycle

The proposed lattice-independent public-authentication profile uses pure, hedged FIPS 205 SLH-DSA-SHA2-256s at Category 5, with the native context fixed to the empty octet string, purpose bound into the canonical SignatureInput, typed signer identity and independently pinned trust policy. A nonempty native context requires a distinct reviewed suite. Its 64-byte public key and 29,792-byte signature require explicit encoding and resource ceilings. The candidate QSIG readers recognize this exact disabled suite under explicit length limits; authoritative selection, signing and authorization remain disabled. A 32-byte SHA-256 digest used as a pre-hash would not preserve Category 5 collision strength. Signature verification must report mathematical validity separately from algorithm eligibility, historical time evidence, signer trust and authorization for the exact action. A mathematically valid signature under an algorithm now deemed compromised may remain historical evidence, but it must not authorize creation, recipient acceptance, governance, migration or retirement. Neither a package-selected policy nor an old timestamp asserted by the package can restore that eligibility.

The development-only SLH-DSA suite is specified in `docs/schema/v3/auth/experimental-signature-suites.json`. It is not part of the transition-pinned authoritative algorithm registry and is ineligible for authorization or production use.

### 8.3 Migration and salvage

Under the stress-test scenario, a slot rewrap retains the old DEK and payload bytes and therefore cannot remove a compromised confidentiality path. Migration must preserve the exact source and its evidence, authorize controlled historical decoding, then transactionally re-encrypt authenticated plaintext into a successor with fresh DEK, recovery secret, payload-domain/nonce material, shares, fragments, envelope, state identities and independently eligible signatures. An independent offline reader must verify complete successor recovery with lattice providers disabled before activation or source retirement. A successor continuity record binds the transition but does not inherit predecessor approvals. If the source's authorship was already uncertain, a new signature or timestamp attests only to the later observation and cannot recreate the missing historical provenance.

## 9. Vectors and how to use them

The committed vectors make the statements above executable. An independent reader should be built against them in this order: the typed digest frames (21 vectors, parsed and closed by the checker), the mathematics vectors (every Shamir and Reed-Solomon subset), the structural readers for each carrier, the sealed-carrier context vectors, the inner-capsule joins, the recovery pipeline and the sealed recovery corpus, and finally a kit-level restore with the key backup. A reader is conforming only to the extent that its bytes and its rejection classes equal the vectors'; passing them is evidence about the reader, not proof of the construction.

<!-- qv-block id=vector-index -->
- `inventoryCorpus`
  - `format`: `quantum-vault-v31-inventory-corpus/v1`
  - `path`: `docs/schema/corpus/v3/m2/inventory/index.json`
  - `sha3_512`: `1007953872f744c9c6a72380cfce438768039225beaffb564b8ad6bfbf8246ab9b0bf47643707ff1b1d9a20f8896d22e763f61572cc596cdcc6c6060b4f67497`
  - `status`: `exploratory-disabled`
- `personalReshareCorpus`
  - `format`: `quantum-vault-v31-personal-reshare-corpus/v1`
  - `path`: `docs/schema/corpus/v3/m2/personal-reshare/index.json`
  - `sha3_512`: `82bd9ff6bf96554ee06f9fd437a59e69d7cf63ad3532d480dc3f6214a88bd45cf46877111ed6b863eb8111e8a64f8ff15da8c6e07eeb8f19913bb1847950006c`
  - `status`: `exploratory-disabled`
- `multiEntryCorpus`
  - `format`: `quantum-vault-v31-multi-entry-corpus/v1`
  - `path`: `docs/schema/corpus/v3/m2/multi-entry/index.json`
  - `sha3_512`: `48968fc36318b7d59e8dd062810d719318b0a81629ef4cb98656dc8cd5f126787d8bbc9ee1b127816c60c330e319921a0378130445102d4fb0457748dfce5ef3`
  - `status`: `exploratory-disabled`
- `personalThresholdCorpus`
  - `format`: `quantum-vault-v31-personal-threshold-corpus/v1`
  - `path`: `docs/schema/corpus/v3/m2/personal-threshold/index.json`
  - `sha3_512`: `24b80ae5ac0b4b4f83409091a76ef05a1f18618263a6f50ba762988af1c2a5ea5bcaeee326b782010b941dc79fac3baa8bd3ebd1db3fc6e1f09f10005064aa74`
  - `status`: `exploratory-disabled`
- `deepArchiveCorpus`
  - `format`: `quantum-vault-v31-deep-archive-corpus/v1`
  - `path`: `docs/schema/corpus/v3/m2/deep-archive/index.json`
  - `sha3_512`: `9106fee2016c34328223a0600b2e10a78828546399ff2e156315017231a97efc1d8a75b04019cfca277ef92852629355d868fb3145c80b0f5fb4b571c3115b01`
  - `status`: `exploratory-disabled`
- `m2RecoveryIntentCorpus`
  - `format`: `quantum-vault-v3-m2-recovery-intent/v1`
  - `path`: `docs/schema/corpus/v3/m2/recovery-intent/index.json`
  - `sha3_512`: `eefad070a7f77312fbf7861d5030b13f5d179a5182d107e9bf9ca1766eb4af7a317bd5ba42a75428bab0b38a0d20f8cde2b8bb9de4495ae38359c679badfa1a2`
  - `status`: `exploratory-disabled`
- `format`: `quantum-vault-v3-corpus-index/v1`
- `status`: `partial-proposed-disabled-vectors`
- `preimageVectorIndexPath`: `docs/schema/corpus/v3/preimages/index.json`
- `compositionKat`
  - `format`: `quantum-vault-v3-crypto-suite-composition-kat/v1`
  - `path`: `docs/schema/corpus/v3/crypto-suite/composition.kat.json`
  - `sha3_512`: `d3c1b550dc95103fb6f2be460607e1f9f5f1f14ce0c0768a68f1dee1bb3b1becad70f3e56534e178ce819ca6b1850707dc3eee68279d59c24b01932d21ef7e05`
  - `status`: `proposed-disabled-public-test-data`
- `keyObjectKat`
  - `format`: `quantum-vault-v3-ml-kem-1024-key-kat/v1`
  - `path`: `docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json`
  - `sha3_512`: `8804ae32ff50a4ab459aca10da225977f4229403fa215240fcc135bdf5cd7961b466311abd022ecd6955419cdf0ebdc1cc9856972c2acc2d02ed31758a6f59d7`
  - `status`: `proposed-disabled-public-test-data`
- `providerKat`
  - `format`: `quantum-vault-v3-provider-public-kat-corpus/v1`
  - `path`: `docs/schema/corpus/v3/providers/public-kats.json`
  - `sha3_512`: `cc3aa503b342eff990cccfface6d44e85383b0274d331b64290737265bb28eb38e4a1835ad512c056674e08962f107b850716cea2e366c808a526afab281560f`
  - `status`: `proposed-disabled-public-test-data`
- `qsigCorpus`
  - `format`: `quantum-vault-v3-qsig-vector/v1`
  - `path`: `docs/schema/corpus/v3/vectors/qsig/ml-dsa-87-node-24.20.0.json`
  - `sha3_512`: `e0a60330f853803e3518bbe4b60280116db5a928c11d3ceda10d99e240070deee3d2672ec1b93dae26226a11abc315f89ff5d2ad9aabc2143abc113b9b54dbab`
  - `status`: `proposed-disabled-public-verification-vector`
- `qsigSlhDsaCorpus`
  - `format`: `quantum-vault-v3-qsig-vector/v1`
  - `path`: `docs/schema/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json`
  - `sha3_512`: `ebd2e3a985f45e1374df1aad8f684bd4adb47a564b8f773672af03b3198610e4ed126ff27e24d88a2dd8b0437efb8a582507974c44031c8a2226e15b73883f17`
  - `status`: `proposed-disabled-public-verification-vector`
- `formatDecoderCorpus`
  - `format`: `quantum-vault-v3-format-decoder-corpus/v1`
  - `path`: `docs/schema/corpus/v3/vectors/format-decoder.json`
  - `sha3_512`: `91954fc7e119b88dffbd5a385184f3f34cf52b5243aaaf6288690197bc51b35e99be1a96ef6b067b04e7440308553cf5bf48feb2dc3d26c3c6167ec57069ab57`
  - `status`: `proposed-disabled-public-test-data`
- `merkleCorpus`
  - `format`: `quantum-vault-v3-cohort-merkle-corpus/v1`
  - `path`: `docs/schema/corpus/v3/vectors/merkle/cohort-merkle.json`
  - `sha3_512`: `900e38ee30d035e411f42b90ef88eeac69ca4a9e729727651cc071620b768378371dc153a45ccfe9d7c10d12fc811b57f22e811f6896012d904747f854baa66f`
  - `status`: `proposed-disabled-public-test-data`
- `m2CreationKat`
  - `format`: `quantum-vault-v31-creation-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/creation/kits.kat.json`
  - `sha3_512`: `74be01ca077e6240cabc93fea65aabdd4de6c2cc3cfe363704958f03cf072f8a99736d52a9b7a627a7ac72729bf95e7717cece85a9df49301565f49a87619936`
  - `status`: `exploratory-disabled`
- `m2MathematicsKat`
  - `format`: `quantum-vault-v3-m2-mathematics-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/mathematics.kat.json`
  - `sha3_512`: `34db047000d2a2581edb08e6560cfa73c1651c271339f36d88f220799b3937a41f7c1f81adb2b5367271d710e1cf3115d9d9234dee80804f52a5869301363ef1`
  - `status`: `proposed-disabled-reference-vectors-not-independent-evidence`
- `m2LocalSpoolContextKat`
  - `format`: `quantum-vault-v3-m2-local-spool-context-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/local-spool-contexts.kat.json`
  - `sha3_512`: `0b33f3d4f24992a22473b9068c9964a7a10cc7e0a1f9e91866f0a7023312f1f3f8607684512574bde74b06d9ceacb4683ce6e84d1affa9e6c1b7d597131100a2`
  - `status`: `proposed-disabled-public-test-constants-not-independent-evidence`
- `m2ProviderPreflightKat`
  - `format`: `quantum-vault-v3-m2-provider-preflight-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/provider-preflight.kat.json`
  - `sha3_512`: `4a72e04b105954f91451d2b8b6a345a9243a5b491abc4d6c86b1b6c07ce1a4fbce32c15a5f4dae3813580d934f57e64fead0fdec8398c79bae2ca181fd07504e`
  - `status`: `exploratory-disabled-public-test-data`
- `m2SealedCarrierContextKat`
  - `format`: `quantum-vault-v3-m2-sealed-carrier-context-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json`
  - `sha3_512`: `263bebbf8922a387c79e3f7a27779258610f897bfbd50723321ec31e15cf13834be33b80862ccdc3c7747b3292a5c2e699101e288974f8d344b066e78d9dbdd8`
  - `status`: `proposed-disabled-reference-vectors-not-independent-evidence`
- `m2QencRecordCorpus`
  - `format`: `quantum-vault-v3-qenc-record-kat/v1`
  - `path`: `docs/schema/corpus/v3/m2/qenc-records/index.json`
  - `sha3_512`: `e5aac91df5292e5e0bdcb58d382acc451fdc917647b1a78bbee728d3d072128bd848f549edea70958964b54be5c5c16daa059ce203ebfbd971b0fc288df5a366`
  - `status`: `proposed-disabled-reference-vectors-not-independent-evidence`
- `m2StructuralReaderCorpus`
  - `format`: `quantum-vault-v3-m2-structural-readers/v1`
  - `path`: `docs/schema/corpus/v3/m2/structural-readers/index.json`
  - `sha3_512`: `7c011ec8608877a7478073402088bf289c833c5ea2c1651968dbc40809b392eed0b70f0bf83786ffd3bab24519d00204627d31eb9876a21f4ddbda8f7bc08f69`
  - `status`: `exploratory-disabled`
- `m2QvclGraphCorpus`
  - `format`: `quantum-vault-v3-m2-qvcl-graph/v1`
  - `path`: `docs/schema/corpus/v3/m2/qvcl-graph/index.json`
  - `sha3_512`: `008d3c040e7ca1ea5e17e2a7e24f01df37d1dfd61e9a49d4022a7c906ad09de81d9abd7861fae219081e9189e241a35db16f5041661a631b8048ad9fe3be4c83`
  - `status`: `exploratory-disabled`
- `m2QvicJoinCorpus`
  - `format`: `quantum-vault-v3-m2-qvic-ordered-joins/v1`
  - `path`: `docs/schema/corpus/v3/m2/qvic-joins/index.json`
  - `sha3_512`: `ded4b4ce64876f5070e5047472b3ee77f0ac700edba7d25b5c5c99de2252c721a38aba480c637617238c4414e9b19af871519f36d73a567d67ae3c7443e03ca1`
  - `status`: `exploratory-disabled`
- `m2QvcsOpenCorpus`
  - `format`: `quantum-vault-v3-m2-qvcs-open/v1`
  - `path`: `docs/schema/corpus/v3/m2/qvcs-open/index.json`
  - `sha3_512`: `1b9d2b793f99891fec3167a337623015c5999a595444fd7f9b85589b609e82fba023e2dbf875037981218b9fe3b0f1f20a87544215af5860cce8c078a3f99d3c`
  - `status`: `exploratory-disabled`
- `m2SealedRecoveryCorpus`
  - `format`: `quantum-vault-v3-m2-sealed-recovery/v1`
  - `path`: `docs/schema/corpus/v3/m2/sealed-recovery/index.json`
  - `sha3_512`: `ef8110ee8953cb5e2120499d6c5b0e0c8292c392aa44f8f04a2273e412e2f4bfce818f33c553f59e2e288bfac25bf6370bd3769ff5fbd872c9010bd064aa0837`
  - `status`: `exploratory-disabled`
- `m2RecoveryPipelineCorpus`
  - `format`: `quantum-vault-v3-m2-recovery-pipeline/v1`
  - `path`: `docs/schema/corpus/v3/m2/recovery-pipeline/index.json`
  - `sha3_512`: `6b3c0ab6f0756d6ae536d360bb222f6225f37ea09af435b4ba5695e29a2fce20fb661f50932b4a821727c1fa6916118cfa20abaa8976df4b67cb4d6b93305180`
  - `status`: `exploratory-disabled`
- `releaseEvidenceInstances`
  - `carrierPath`: `docs/schema/corpus/v3/release-evidence/positive.qvre`
  - `carrierSha3_512`: `fb4f01a6ea938e2d003d5b2a251e705cae150762393481a48b4f17c21de360c9924f84ce5a8c51198bae9f50898ca015946aa176c30114e0dbd86296d2e2fedd`
  - `format`: `quantum-vault-v3-release-evidence-instance-index/v1`
  - `indexPath`: `docs/schema/corpus/v3/release-evidence/index.json`
  - `indexSha3_512`: `55d26b2ae8f8fb5145b1ef4847bebe1c74f8353d676d8e8badac685a69498271a0923ff770824feea840408b458d656466b58f18337d40d4699ab000b9a0fbf5`
  - `status`: `proposed-disabled-synthetic-test-data-not-release-evidence`
<!-- /qv-block -->

### Candidate suite admission and successor objects

A reader selects a suite by the exact registered code within its wire family, or by the complete registered identifier in a JSON object. Each operation checks the lifecycle before using candidate keys or cryptographic providers. Unknown values, experimental-range codes and reserved suites have separate diagnostic details. A candidate provider cannot turn a reserved suite into an available one. The generated tables in both languages derive from the [closed suite registry](schema/v3/suites/registry.json).

| Boundary | Implemented behavior |
| --- | --- |
| QVCS 1 | Both codecs create and open the ML-KEM-1024 suite. |
| QVCS 2 | The reserved ML-KEM-1024 + HQC-5 v5.1 layout has a 16,089-byte header. Either reader refuses it before secret work, and creators refuse it before drawing randomness. |
| QSIG 1 / 2 | Suite 1 is the ordinary ML-DSA-87 continuity receipt. Pure SLH-DSA suite 2 retains its separate exploratory verifier. |
| QSIG 3 | The named receipt policy requires ML-DSA-87 and SLH-DSA-SHA2-256s signatures over the same canonical input, both component public-key references, and independent retained public keys. |
| ArchiveState | The explicit successor codec binds the sealed-suite floor into the complete canonical state. Selecting this codec requires the field. Historical readers continue to verify historical state identities. |

The proposed suite-2 combiner is the SP 800-56C Rev. 2 one-step KMAC256 construction. It concatenates the fixed-length ML-KEM and HQC secrets in that order, uses the default 132-byte zero salt, customization `KDF` and a 256-bit output. Its fixed information commits to the exact suite, both ciphertexts, both component public-key references and the carrier context. Its executable vectors and byte grammar are in the [combiner contract](../tests/experiments/composite-kem/contract.json). The three named v2 sealed context frames commit to the corresponding outer core or full header. Per-record bounds, nonce construction and KMAC roles are in the [suite-2 layout](schema/v3/suites/sealed-suite-2.json).

Suite codes and header lengths are clear fields. An observer can distinguish suite 1 from the reserved suite-2 layout and compare padding classes. A sealed cohort uses one admitted suite for all members. The successor codec requires exact suite-1 equality for its current floor. It checks the candidate state against an independently retained pin on reseal. These checks, KATs and supplier interoperation do not establish cryptographic robustness, anonymity across suites, production suitability or authorization of archive approvals.

## 10. Maintaining this document

1. The registries, schemas and vectors own every constant; this document never becomes a second source of truth.
2. After changing an owning source, run `node scripts/verify-format-specification.mjs --spec=docs/format-specification.md`. Use `--render` to regenerate the affected blocks, then review their accompanying prose.
3. A new block needs a definition in the checker and a marker here; the checker fails on a missing, unknown, duplicated or edited block.
