# Security model

Status: Release Candidate
Type: Normative
Audience: implementers, security auditors, reviewers, maintainers
Scope: current-state normative baseline for security boundaries, adversary assumptions, hard invariants, security claims, and failure semantics
Out of scope: byte-level field definitions, archive-class policy, evidence-renewal architecture, whitepaper rationale
Primary implementation sources: `src/core/crypto/index.js`, `src/core/crypto/qcont/restore.js`, `src/core/crypto/qcont/lifecycle-shard.js`, `src/core/crypto/lifecycle/artifacts.js`

## Role

This document is the normative home for security boundaries, assumptions, hard invariants, and claim limits.
It turns the repository's current behavior into explicit security statements for implementers and auditors.

Division of labor:

- [`format-spec.md`](format-spec.md) defines byte-level format, canonicalization, and verifier flow
- [`trust-and-policy.md`](trust-and-policy.md) defines the meaning of signatures, pinning, and archive policy outcomes
- `security-model.md` defines what the system is trying to protect, what it assumes, what it does not claim, and which invariants must not be violated

## Scope

This document covers the current security boundaries, assets, adversary assumptions, hard invariants, security claims, and failure semantics for the Quantum Vault artifact family and restore flow.
It does not define byte-level field layouts, archive-class policy, evidence-renewal architecture, or whitepaper rationale.

## Normative status

This document is normative for current security boundaries, assumptions, hard invariants, claim limits, and failure semantics.
Use it to understand which guarantees the repository is actually claiming today and which claims remain intentionally out of scope.

Conformance:

- this document defines the security model and claim boundary for conforming implementations of the current Quantum Vault artifact family
- an implementation is conformant to this version if and only if it satisfies all MUST-level requirements defined in the current normative sections of this document
- if an implementation deviates from this security model, it MUST explicitly document the deviation and MUST declare itself non-conformant to this version
- statements explicitly labeled as future or recommended direction are non-normative until they are promoted into the current sections of this file
- in case of ambiguity, this document MUST be interpreted conservatively and in favor of narrower claims and fail-closed behavior

## Sources and references

Internal current-state grounding:

- `src/app/session-wipe.js` and `src/app/browser-entropy-collector.js` for browser-session secret handling and entropy collection posture
- `src/core/crypto/index.js`, `src/core/crypto/aead.js`, `src/core/crypto/qenc/format.js`, and `src/core/crypto/policy.js` for encryption, AAD boundaries, nonce-policy enforcement, and key-commitment behavior
- `src/core/crypto/qcont/lifecycle-shard.js` and `src/core/crypto/qcont/restore.js` for reconstruction, shard parsing, same-state resharing, and restore selection behavior
- `src/core/crypto/lifecycle/artifacts.js` for archive-state, cohort-binding, lifecycle-bundle, transition-record, source-evidence, and detached-signature target semantics
- `src/core/crypto/auth/qsig.js`, `src/core/crypto/auth/stellar-sig.js`, and `src/core/crypto/auth/opentimestamps.js` for authenticity and evidence handling
- [`format-spec.md`](format-spec.md), [`trust-and-policy.md`](trust-and-policy.md), [`long-term-archive.md`](long-term-archive.md), and [`glossary.md`](glossary.md) for cross-document constraints

External references already used elsewhere in the repository:

- FIPS 203 for ML-KEM-1024 context
- FIPS 202 for SHA-3 hashing context
- SP 800-185 for KMAC256 derivation context and domain-separation discipline
- SP 800-38D for AES-256-GCM AEAD assumptions and IV uniqueness requirements
- RFC 5116 for AEAD interface discipline, unambiguous AAD construction, and prohibition on parsing plaintext or ciphertext using unauthenticated data
- FIPS 204 for ML-DSA detached-signature context
- FIPS 205 for SLH-DSA detached-signature context
- RFC 8032 for Ed25519 signature context
- NIST IR 8547 (initial public draft, 2024) for HNDL and PQ migration framing
- SP 800-90B for entropy-source assessment boundaries
- SP 800-90C for full entropy-source-plus-DRBG construction boundaries
- Bernstein *et al.*, "KyberSlash" (*IACR TCHES* 2025(2)), https://doi.org/10.46586/tches.v2025.i2.209-234 and https://kyberslash.cr.yp.to/ — implementation timing side channels in some Kyber/ML-KEM code paths (secret-dependent division by a public modulus); distinct from HNDL against stored ciphertext and from asymptotic breaks of the ML-KEM target problem

## Current implementation surface

Implemented now:

- one supported shard wire family: `QVqcont-7`
- one archive-approval payload: canonical `quantum-vault-archive-state-descriptor/v1` bytes
- one mutable authenticity bundle: `QV-Lifecycle-Bundle` v1
- detached authenticity artifacts accepted by the shipped implementation: `.qsig`, `.sig`, `.pqpk`, and `.ots`
- client-only browser execution with no runtime cryptographic network service
- detached-signature and policy-gated authenticity evaluation layered on top of archive integrity checks
- fail-closed parsing and deterministic restore behavior, with explicit operator selection only as a warned override when successor ambiguity is intentionally resolved
- best-effort in-memory secret wiping and no intended persistent secret storage
- explicit separation among integrity, signature validity, pinning, maintenance evidence, source-evidence provenance, OTS evidence, and policy satisfaction
- `QVqcont-7` shards with archive-state-centric approval and fail-closed restore selection rules

Deferred roadmap:

- resistance to a fully compromised host or browser environment
- hardware-backed key isolation or strong side-channel resistance
- a complete renewable evidence-record architecture
- institutional governance, repository certification, or mandatory signer pinning by default
- state-changing continuity records for future rewrap or reencryption

## Future work and non-normative notes

Statements explicitly labeled as future or recommended direction are non-normative.
Likely future security-document expansion areas include:

- more explicit time-shifted adversary phases and long-horizon claim language
- deeper treatment of verifier-oracle exposure and chosen-ciphertext surfaces
- security requirements for migration, rewrap, reencryption, and renewal events

## 1. Status, scope, and claim boundaries

This document applies to the current Quantum Vault artifact family and restore flow:

- `.qenc` encrypted containers
- `QVqcont-7` threshold shards
- archive-state descriptors, cohort bindings, lifecycle bundles, transition records, and source-evidence objects
- detached `.qsig`, `.sig`, `.pqpk`, and `.ots` inputs as currently supported

It also assumes the current supporting tool ecosystem:

- Quantum Vault for encrypt, split, attach, restore, decrypt, and same-state resharing
- Quantum Signer for detached PQ signatures and `.pqpk`
- Stellar WebSigner for detached Ed25519/Stellar proofs
- OpenTimestamps tooling for optional evidence files

Current claim boundaries:

- this document defines current security properties only for the presently documented implementation model
- this document distinguishes current guarantees, current assumptions, and future recommendations
- this document does not claim that the current repository already provides a full long-term evidence-record architecture or a final multi-decade archival system

Terminology used here follows [`glossary.md`](glossary.md) and [`format-spec.md`](format-spec.md):

- `privateKey` means asymmetric secret material
- `secretKey` means symmetric secret material

## 2. Assets and trust boundaries

### 2.1 Assets

| Asset | Primary security concern | Current notes |
| --- | --- | --- |
| Plaintext payload | Confidentiality, integrity | Exists before encrypt and after decrypt in browser memory |
| ML-KEM private key file (`privateKey.qkey`) | Confidentiality, recoverability | Asymmetric private-key material |
| ML-KEM public key file (`publicKey.qkey`) | Integrity, correct binding | Used to encapsulate the shared secret for `.qenc` creation |
| Shared secret and derived symmetric secrets (`Kraw`, `Kenc`, `Kiv`) | Confidentiality | Ephemeral runtime-only symmetric `secretKey` material |
| `.qenc` container | Confidentiality, fixity, parse safety | Public metadata plus authenticated ciphertext |
| `.qcont` shards | Threshold secrecy, recoverability, integrity | Carry one Shamir share, Reed-Solomon fragments, and embedded archive-state descriptor, cohort-binding, and lifecycle-bundle bytes |
| Archive-state descriptor | Fixity, signature-target integrity | Immutable archive-approval payload |
| Cohort binding | Cohort integrity, shard-commitment integrity | State-bound shard cohort description |
| Lifecycle bundle | Policy transport, authenticity metadata integrity | Mutable object carrying policy and attachments |
| Transition records and source-evidence objects | Lineage integrity, provenance integrity | Detached-signature targets for maintenance and source-evidence families |
| Detached signatures and public-key attachments | Provenance, signer binding | Current external authenticity material |
| OTS evidence | Evidence linkage | Supplementary only; not a policy-satisfying signature substitute |

### 2.2 Trust boundaries

Current major trust boundaries are:

- the browser/runtime boundary, where secret material exists only as best-effort ephemeral memory
- the delivery/build boundary, where users must trust or verify the static application they loaded
- the storage/custodian boundary, where shards and detached artifacts may be stored by untrusted third parties
- the external signer and evidence boundary, where Quantum Vault consumes signatures and timestamps produced by separate tools
- there is intentionally no required always-online QV attestation service, "official operator", or project-wide trust root in the current design; any deployment that introduces one is adding an external trust assumption rather than exercising a built-in QV requirement (current role model in [`trust-and-policy.md#3-current-role-model-and-authority-boundary`](trust-and-policy.md#3-current-role-model-and-authority-boundary))

## 3. Adversary model

Quantum Vault's current security model assumes an adversary may:

- capture and store ciphertexts, shards, signatures, lifecycle bundles, and related artifacts indefinitely, including for harvest-now-decrypt-later scenarios
- tamper with stored artifacts, substitute artifacts, replay stale artifacts, or mix conflicting shard cohorts
- inject malformed inputs to exploit parser differences or unsafe error handling
- compromise one or more shard custodians or storage providers
- observe verifier success or failure behavior
- compromise the host environment, browser runtime, or browser extensions
- compromise dependencies or the application delivery path
- gain stronger future cryptanalytic capability, including post-quantum capability against classical public-key systems

Current model distinctions:

- passive capture is in scope
- active tampering is in scope
- post-quantum adversaries are in scope for long-lived archives
- a fully compromised local runtime is acknowledged as a serious residual risk, not a threat the current browser implementation can defeat

### 3.1 Harvest-now-decrypt-later timeline model

For long-lived archives, the adversary model uses an explicit time-horizon framework:

- `t0` = time of archive creation
- `tQ` = "Q-Day": the time when a cryptographically relevant quantum computer exists for practical attacks against classical public-key cryptography (integer factoring, elliptic-curve discrete logarithm)
- `tV` = time of verification or restore, which may be decades after both `t0` and `tQ`

The HNDL risk is the primary time-horizon driver: an adversary captures encrypted artifacts at `t0` and waits until `tQ` or later to attempt decryption using quantum computational capability. NIST IR 8547 explicitly identifies HNDL as a pressing driver for post-quantum migration.

Under this timeline, three long-term objectives must remain distinct:

1. Long-term confidentiality
   Prevent retrospective decryption of captured ciphertexts across the full `t0` → `tQ` → `tV` horizon. Quantum Vault addresses this by using ML-KEM-1024 (FIPS 203) for key encapsulation and AES-256-GCM (SP 800-38D) for symmetric encryption, where the 256-bit key size mitigates Grover-style quadratic speedup. SHA3-512 provides conservative fixity headroom; the practical fault-tolerant quantum resource cost of generic preimage attacks on SHA-3 is substantially higher than the naïve Grover intuition of "halving the bit-security" suggests. The explicit `cryptoProfileId` in every artifact ensures algorithm agility without parser ambiguity. KyberSlash-class timing attacks on ML-KEM **implementations** are a separate axis from this ciphertext-at-rest story; see Section 3.3.

2. Long-term authenticity and verifiability
   Permit a verifier at `tV` to validate integrity and signer identity even if some algorithms used at `t0` are obsolete at `tV`. After a broad classical-signature collapse at `tQ`, Ed25519 and other classical detached signatures cannot independently establish provenance; PQ detached signatures (ML-DSA / FIPS 204, SLH-DSA / FIPS 205) remain the viable path. Quantum Vault's `strong-pq-signature` policy level enforces at least one PQ archive-approval signature at restore time.

3. Long-term time verifiability
   Provide evidence that an artifact existed before a given time boundary in a way that survives algorithm transitions. This requires evidence-record renewal chains. The current implementation carries `.ots` evidence as supplementary material linked to detached signature bytes; it does not yet provide a first-class renewable time-proof architecture. See [`long-term-archive.md`](long-term-archive.md) for the current evidence posture and renewal direction.

The third objective is explicitly acknowledged as incomplete in the current implementation. The current OTS linkage is evidence-in-progress, not a full long-horizon time-proof.

### 3.2 Chosen-ciphertext feedback surface

An adversary who can observe verifier success or failure responses may gain information relevant to AEAD misuse and key-commitment attacks.

Current mitigations:

- mandatory key commitment verified before decryption
- fail-closed parsing before the AEAD layer
- AAD binding that prevents silent reinterpretation of security-relevant metadata; AAD fields are concatenated using fixed-width or length-prefixed encodings so that the AEAD additional-data input is unambiguously parseable (RFC 5116 §3.3)

Together, these rules reduce the chance that an attacker can smuggle security-relevant interpretation through unauthenticated metadata or turn wrong-key acceptance and parsing ambiguity into a more useful verification oracle.

This surface is not fully eliminated and remains a residual consideration for any system that exposes verification outcomes.

### 3.3 KyberSlash-class implementation timing (ML-KEM)

KyberSlash documents **implementation** defects in which Kyber/ML-KEM code divides a **secret** numerator by a **public** denominator using operations whose latency can depend on secret data, enabling timing attacks in some environments when an adversary can observe encapsulation or decapsulation on the same device (see Sources and references: KyberSlash).

This threat class does **not** replace the HNDL argument for using a PQ KEM for long-lived ciphertext: a passive archivist who only stores `.qenc` bytes still cannot read timings of a victim’s future decapsulation. It **does** mean that ML-KEM security in deployment is only as strong as the **concrete library** (and runtime): maintainers should track upstream `@noble/post-quantum` releases and public KyberSlash remediation guidance. It also reinforces why this document already treats **side-channel resistance in JavaScript** as out of scope (Section 5): browser execution is not a high-assurance timing-isolated environment.

## 4. Security goals

The current system keeps the following goals separate:

1. Confidentiality
   Plaintext should remain unavailable to an adversary who only captures archive artifacts without the required decryption material.

2. Integrity and fixity
   Modified `.qenc`, `QVqcont-7` shards, archive-state descriptors, cohort bindings, lifecycle bundles, transition records, and source-evidence objects should be detected rather than silently accepted.

3. Authenticity and provenance
   Detached signatures should allow the verifier to determine whether a signer key signed the canonical archive-state descriptor bytes for archive approval, or the canonical bytes of another declared lifecycle target (transition record or source-evidence object) for maintenance and source-evidence families respectively.

4. Threshold secrecy
   Fewer than the required number of shards should not reconstruct the ML-KEM private key.

5. Threshold recoverability
   A sufficient and internally consistent shard cohort should permit reconstruction of the archive state.

6. Policy-gated restoration
   Restore should be explicitly allowed or blocked according to archive authenticity policy, not by ad hoc UI interpretation.

7. Evidence linkage
   Timestamp evidence should be attachable and linkable to detached signatures without being mistaken for signature policy satisfaction.

8. Long-term interpretability
   Artifacts should remain self-describing enough that future tools can determine what algorithms, formats, and identities were used.

Archive approval provenance in the current implementation means:

- a verifier can determine whether a signer key signed the canonical archive-state descriptor bytes
- maintenance and source-evidence signatures are tracked separately from archive approval

These goals are intentionally non-substitutable:

- ML-KEM, KMAC, and AES-GCM protect confidentiality and authenticated ciphertext processing; they do not establish signer-authenticated provenance or restore authorization
- SHA-3 digests and commitments provide fixity and binding over canonical bytes; they do not prove who approved an archive or when a witness existed
- detached signatures provide evidence that a signer key signed a declared canonical target; they do not by themselves prove organizational authority, custody legitimacy, or policy satisfaction
- OTS evidence provides supplementary time-evidence linkage; it does not replace detached signatures or satisfy archive policy

## 5. Non-goals and non-claims

The current implementation does not claim:

- resistance to a fully compromised host, browser, or malicious browser extension
- protection against side-channel extraction in JavaScript runtimes
- sender authentication from ML-KEM encryption alone
- mandatory signer pinning by default
- third-party-verifiable proof that an archive existed before a claimed time
- a complete evidence-renewal or long-term witness architecture
- institutional repository certification or external governance approval
- perfect future-proofing of current PQ or symmetric primitives
- recoverability if too many custodians lose shards or if threshold assumptions fail operationally

## 6. Trust assumptions

Current security claims depend on the following assumptions:

- cryptographic operations are performed locally in the client and are not routed through runtime network services
- the user trusts or verifies the delivered application build
- the browser or OS RNG exposed via `crypto.getRandomValues()`, together with any best-effort user-event mixing the implementation performs, provides sufficient entropy for key generation and random values; this is treated as an implementation assumption, not as a claim of conformance to any formal entropy-source standard (SP 800-90B or SP 800-90C)
- enough independent custodians remain uncompromised and available to satisfy threshold recovery
- the supported canonicalization implementation is applied consistently
- detached signatures are verified using the correct wrapper semantics, context, and normalized suite identifiers
- archive authenticity policy is evaluated exactly as defined in [`trust-and-policy.md`](trust-and-policy.md) and is not silently weakened
- users preserve enough required artifacts for the selected recovery path

Current randomness posture is intentionally narrow. The browser build relies on the host CSPRNG exposed via `crypto.getRandomValues()` and optional event-derived mixing from `src/core/crypto/entropy.js` and `src/app/browser-entropy-collector.js`. This should be read as an implementation assumption about the host platform, not as a claim that Quantum Vault itself instantiates a standalone SP 800-90B-evaluated entropy source or an SP 800-90C-conformant random-bit generator architecture inside the browser.

## 7. Hard invariants

This is the most important section of the document.
Violating these invariants risks silent catastrophic failure.

### 7.1 Runtime and secret-handling invariants

Current runtime invariants:

- secret material MUST remain in runtime memory only and MUST NOT be stored in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies
- zeroization is best-effort but MUST still be attempted for secret buffers as soon as practical
- session-level wiping on unload or `pagehide` remains part of the current security posture
- Pro encryption and decryption MUST wipe application-owned plaintext, decrypted
  plaintext, and imported ML-KEM key byte arrays in `finally` paths; browser-owned
  `File`, `Blob`, and already-requested download storage remain outside that guarantee
- supplemental browser entropy collection MUST cancel listeners and scheduled work
  on session wipe, erase queued summaries and hash/KMAC intermediates, and reject any
  completion whose session epoch is no longer current
- each Lite archive creation MUST generate a fresh operation-local ML-KEM pair;
  failure, cancellation, a late key-generation result after cancellation,
  and session wipe MUST attempt to erase the owned arrays; attempted supersession
  MUST be rejected before another operation starts and MUST leave the pending pair
  unchanged
- cryptographic operations MUST stay in the core or service layer rather than the UI layer
- restore results, selection events, inspector state, logs, and DOM MUST NOT carry
  expected or recovered private-key digest values; the authenticated QENC key
  commitment remains the correctness root, while current QCONT fingerprint
  metadata may contribute only a boolean diagnostic

Lite Create MUST default to threshold-only custody and MUST NOT request any
download automatically. Before key generation or plaintext reads, it accepts
only exact integer `n=5..25`, an exact requested threshold percentage of
`50..90`, and `1..256` plaintext inputs totalling at most 8 MiB. These are
non-raiseable operational browser bounds, not wire-format limits. The complete
bound `n`, threshold, and authenticity-policy controls MUST be present and
supported; missing or same-ID replacements MUST NOT change custody geometry or
fall back to `integrity-only`. The raw-key bypass checkbox MUST be the exact
initialized node, MUST be reset default-off at initialization, and grants a
single create attempt only after a trusted user change event. Restored form state,
programmatic `.checked`, and same-ID replacements are not authorization. The complete
primary plan is the `n` shards plus archive-state and lifecycle-bundle artifacts.
Every row MUST receive an individual request and MUST return through exact-name,
exact-size, and SHA3-512-digest re-import verification before the operation may
settle. Re-import verification proves equality to the bytes held by that browser
session; it does not prove durable storage, independent custody, or deletion of
other copies.

The raw-key acknowledgement is default-off, captured and reset for one create
attempt, and disabled while preparation or either export session is active. Only
an acknowledged operation may retain its fresh pair after primary verification.
The optional private/public raw-key transfer is a separate two-artifact verified
session and remains a unilateral 1-of-1 threshold bypass. While an acknowledged
pair is pending, the browser MUST block another Lite Create and a mode switch
until the operator either completes that transfer or explicitly discards the
pair. A later operation MUST NOT silently supersede pending recovery material.
Failure before the optional key-export controller is handed off MUST return the
pair to pending lifecycle ownership; merely starting export is not a discard
decision.
The export and discard buttons MUST be the exact initialized, connected controls.
If they are unavailable or not visibly reachable, optional retention MUST be
suppressed or the retained pair discarded rather than stranded in memory.
Any active Lite preparation or export MUST also block a mode switch until
completion or explicit cancellation so that external-copy warnings and custody
state cannot be suppressed by navigation. Create custody state MUST disable Lite
Restore, and an active or cancellation-settling Lite Restore token MUST disable
Create and block tab/mode navigation. Restore MUST revalidate that token after
every asynchronous boundary, faultable logging, native download click, and URL
cleanup, and immediately before plaintext publication; a
session wipe cancels the token but keeps the lock until the restore `finally`
boundary has attempted to wipe parsed shards, reconstructed results, and
plaintext buffers. Restore MUST require the exact connected signer-constraint
input and preflight root wired at initialization, snapshot the optional external
signer constraint at token acquisition, and carry that immutable value through
preflight and core verification. Missing/replaced controls or a null/stale
preflight decision MUST block rather than weaken the constraint. Restore MUST
also accept only the exact initialized file input and MUST clear that bound input
even if it is detached and replaced by a same-ID node.
Default completion, error, cancellation, explicit discard, and session wipe MUST
attempt best-effort release of owned buffers and capabilities. If a private-key
request was attempted
before cancellation, the warning that an external copy may exist is monotonic;
the browser cannot delete that copy. Cancellation after any archive-artifact
request likewise warns that requested shards or descriptors may remain outside
the page and that a threshold set is a complete recovery root. These nonsecret
hazard facts MUST remain monotonic for the live document across explicit cleanup,
mode changes, and persisted `pagehide`/back-forward-cache transitions; memory
wiping is not evidence of external deletion. The warning surface remains outside
Lite tab and mode-specific subtrees. Session wipe synchronously invalidates the
outer refresh and inner subsystem generations, clears the exact bound Restore
FileList, resets File-backed selection state, and independently hides/scrubs the
intake, preflight, selection options, inspector, result/error DOM, and review
disclosure. Stale classifier/parser/inspector/preflight promises cannot repopulate
the invalidated state or archive metadata.
Restore plaintext publication MUST use the fixed object-URL count/byte profile,
track a created capability before click, and preserve a monotonic plaintext-copy
warning. Failed revocation or accounting poisons later Lite publication in that
document and MUST NOT be reported as Restore success.

The shared browser-export state machine accepts at most 64 artifacts, 64 MiB per
artifact, and 128 MiB aggregate. It exposes only row index, role, and state;
exact output names, lengths, source bytes, and digests remain in session-private
memory. Re-import intake applies the same aggregate bound and permits only one
hashing flight at a time. Cancellation aborts its Blob reader, invalidates the
controller, and blocks a new Lite workflow until the aborted task releases its
File references. Stream hashing MUST consume exactly the validated declared Blob
length and reject overrun, underrun, wrong chunk types, and non-EOF empty chunks;
the latter makes pull count a bounded function of declared bytes. Lite output
names use a random 128-bit per-operation basename.
The download adapter tracks at most one live object URL per row and accounts all
live URL Blob bytes against the same 128 MiB aggregate; a retry fails closed when
the prior row URL cannot be revoked. Before archive operation ownership or an
optional key-custody transfer, every critical export node MUST be the exact
connected instance wired during initialization and remain inside the exact
panel. An active publication surface and its cancellation path MUST be reachable.
Missing, moved, hidden, inert, or same-ID replacement controls fail before
handoff/publication. The exact connected monotonic external-copy warning panel
and summary are a publication precondition: both must visibly render the
conservative hazard state before any archive/private-key object URL or download
click. Outstanding bounded object-URL capabilities remain reported after failed
revocation, and controller or key settlement MUST NOT be described as proof that
they were revoked.
Exact request/re-import verification currently applies only to Lite Create and
its optional key export, not to Pro publication or Lite Restore output. Restore's
tracked adapter still lacks verified, atomic, and durable publication. Raw
`.qkey` bytes also remain a legacy unversioned representation rather than a
crypto-agile key envelope.

Multi-file QVPACK assembly copies the completed payload and then attempts to wipe
every per-file plaintext view in a `finally` boundary, including partial-read or
builder failures. The returned bundle remains caller-owned and JavaScript
zeroization remains best-effort rather than a memory-forensics guarantee.

Migration note: no cryptographic artifact format changed and previously created
archives remain readable. The Lite browser workflow now uses opaque output names,
explicit per-artifact requests and re-imports, and fixed operational input caps;
automation coupled to the former names or fire-and-forget download burst must be
updated. Archives made with a reused Lite key remain linkable and share one
failure domain. Resharing the old private key does not isolate them. Isolation
requires authorized decryption followed by full fresh-key re-encryption and new
shards; preservation copies must not be silently deleted.

`QVqcont-7` itself still stores a clear `privateKeyHash`, so suppressing that value
at presentation boundaries does not make existing shard sets unlinkable. A new
shard format and dual-language migration are required to remove the wire-level
identifier. JavaScript callers that previously consumed raw fingerprint fields
from `restoreFromShards()` must migrate to `qkeyOk` and
`privateKeyHashMatchesMetadata`.

### 7.2 Encryption invariants for `.qenc`

Current confidentiality and AEAD invariants:

- parsers and decryptors MUST use explicit algorithm and profile identifiers, not heuristic inference
- the current `.qenc` public metadata object and its `domainStrings` child are closed schemas; missing, unknown, or false-label fields MUST be rejected before decapsulation
- the current ML-KEM-1024 encapsulated key is exactly 1568 bytes and current public metadata is capped at 4096 bytes by both writer and reader; caller options may only lower that cap
- AES-GCM nonce size MUST remain 96 bits in the current format family
- a `(key, nonce)` pair MUST NOT be reused
- security-relevant header fields MUST remain inside the authenticated boundary
- single-container AAD is the full header through `keyCommitment`
- per-chunk AAD is `header || uint32_be(chunkIndex) || uint32_be(plainLen_i)`, where `header` includes `keyCommitment`; the use of fixed-width `uint32_be` fields ensures this concatenation is injective (no two distinct inputs produce the same AAD byte string), satisfying RFC 5116 §3.3
- key commitment is mandatory and MUST be verified before decryption
- KMAC domain strings for KDF and IV derivation MUST remain explicit, non-colliding, and stable for the artifact instance
- parsers MUST NOT interpret ciphertext or plaintext content based on unauthenticated metadata fields
- authenticated ciphertext geometry MUST use checked safe-integer arithmetic and reject truncation and trailing bytes exactly

These are hard invariants because AES-GCM authenticates only what the implementation actually binds. If a future variant moved security-relevant interpretation fields outside the authenticated boundary or allowed heuristic algorithm dispatch, a ciphertext could be structurally accepted under the wrong security interpretation.

### 7.3 Successor lifecycle authenticity and restore invariants

Current successor invariants:

- archive-approval signatures MUST verify over canonical archive-state descriptor bytes, not mutable lifecycle-bundle bytes
- lifecycle-bundle mutation MUST NOT mutate canonical archive-state or canonical cohort-binding bytes
- archive policy MUST count only `archiveApprovalSignatures`
- maintenance and source-evidence signatures MUST remain separate from archive policy satisfaction
- OTS evidence MUST target detached signature bytes and MUST NOT satisfy archive policy by itself
- restore MUST group successor candidates by `archiveId`, `stateId`, `cohortId`, and exact archive-state/cohort-binding bytes
- restore MUST fail closed when archive, state, cohort, or lifecycle-bundle selection remains ambiguous
- restore MUST NOT auto-select a same-state fork winner or lifecycle-bundle variant by timestamp, attachment count, lexical order, or similar heuristic
- if an operator explicitly selects a cohort or lifecycle-bundle variant in an otherwise ambiguous case, the result MUST be reported as an explicit operator choice with warning rather than as an automatic winner
- signer material carried inside a `.qsig` or the mutable lifecycle bundle MUST NOT count toward archive policy by itself; a counted signature MUST also match independently supplied signer material (counting rationale in [`trust-and-policy.md#64-counting-rules`](trust-and-policy.md#64-counting-rules))
- same-state resharing is maintenance, not archive re-approval

The key design boundary is that archive approval attaches to one canonical, byte-stable object. Restore may collect additional evidence over time, but it MUST NOT reinterpret mutable lifecycle material as though it were part of the original archive-approval payload.

### 7.4 Shard and reconstruction invariants

Current threshold and shard invariants:

- shard cohort selection MUST be deterministic and MUST NOT use a "largest cohort wins" rule
- threshold semantics MUST remain deterministic, with current threshold derived as `t = k + (n-k)/2`
- Shamir share commitments MUST bind raw share bytes
- the final byte of each current Shamir share MUST be a distinct coordinate in
  `1..255`; coordinate `0` MUST be rejected before interpolation
- fragment integrity validation MUST remain mandatory
- allocation and RS geometry MUST come from a closed QENC header whose exact
  bytes match the archive-state `containerId`, never from redundant outer shard
  metadata
- copied QENC-header validity, Shamir-share validity, and fragment-body validity
  are independent facets; a malformed extra facet is quarantined within the
  committed threshold/erasure budget rather than poisoning an otherwise valid
  quorum
- current fragment records MUST have their exact authenticated-derived lengths;
  restore MUST NOT pad short fragments, truncate long fragments, or accept
  trailing records
- conflicting archive-state bytes, cohort-binding bytes, lifecycle-bundle digests, or incompatible cohorts MUST fail closed
- fewer than threshold shards MUST NOT reconstruct the ML-KEM private key

### 7.5 Parsing and verifier invariants

Current parser and verifier invariants:

- unknown major versions, unknown magic values, and unsupported schema identifiers MUST be rejected
- lengths, counters, and allocation-driving integer fields MUST be validated before use
- parsers MUST reject duplicate JSON object keys and other strict-JSON violations where canonical artifact parsing requires them
- parsers MUST NOT infer cryptographic meaning from filenames, file extensions, or key lengths
- cryptographic meaning MUST NOT depend on mutable filesystem metadata
- unresolved or incompatible `publicKeyRef` bindings MUST be rejected rather than silently downgraded
- malformed or ambiguously linked OTS evidence MUST be rejected rather than silently trusted

This is especially important for external authenticity artifacts. Filenames and storage context are user-controlled and mutable; only explicit magic values, schema identifiers, canonical bytes, and declared linkage fields are treated as trustworthy dispatch inputs.

### 7.6 Same-state resharing and future state-change claim boundaries

Current same-state resharing preserves archive-state bytes and archive-approval signatures while producing a new cohort plus a required transition record.
The implementation does not claim to:

- revoke or repair compromise of previously leaked predecessor quorum material
- perform implicit archive re-approval or plaintext decryption as part of resharing
- provide first-class continuity across future rewrap or reencryption events

Operational warnings emitted by resharing flows are advisory; they are not a substitute for external custody policy or future continuity records.

## 8. Security claims and their conditions

| Claim | Holds if | Does not imply |
| --- | --- | --- |
| `.qenc` confidentiality against passive capture | ML-KEM, KMAC256, and AES-256-GCM remain secure enough for the threat horizon; nonce and key-commitment invariants hold; private key material is not exposed | Sender authentication, protection against host compromise, or future-proofing against all algorithm breaks |
| `.qenc` / `.qcont` integrity and fixity | AEAD checks, hashes, commitments, archive-state and cohort-binding checks, and shard checks all verify | Provenance or signer identity |
| Threshold secrecy | Fewer than the required shards are available and Shamir invariants hold | Availability or recoverability |
| Threshold recoverability | A sufficient consistent shard cohort is available and policy permits restore | That every shard source was honest or that provenance is strong |
| A verified archive-approval signature | The signature cryptographically verifies over canonical archive-state bytes under a supported suite or wrapper | That the signer audited plaintext, approved archive class, or authorized migration |
| Archive policy satisfied | The required externally pinned, valid archive-approval signature set exists under the current policy semantics | Organizational authority beyond the supplied pins, timestamp evidence, maintenance approval, source-review approval, or broader institutional approval |
| OTS evidence linked | The evidence object targets detached signature bytes under the supported linkage checks | A full independent third-party time proof or policy satisfaction by itself |

Current long-horizon qualification:

- confidentiality against harvest-now-decrypt-later risk depends on the continued strength of the current PQ and symmetric profile
- authenticity after broad classical-signature collapse depends on PQ detached signatures or on future evidence-renewal architecture not yet fully implemented here
- the current implementation carries timestamp evidence, but it does not yet provide a full renewable time-proof model

## 9. Failure semantics

| Failure category | Current effect | What may still remain knowable |
| --- | --- | --- |
| Structural parse failure, unknown version, bad magic, bad length, or mismatched digest | Reject the artifact or cohort; do not continue as if compatible | Some unrelated external artifacts may still be inspectable, but the failed object is not trusted |
| Inconsistent shard cohort or insufficient threshold | Do not reconstruct `.qenc` or the private key | Detached signatures or bundles may still be separately inspectable if available |
| Invalid detached signature | Do not count it toward policy; do not upgrade provenance status | Structural integrity may still be known |
| Signature verified only by embedded or bundled signer material | Do not count it toward policy or external signer authorization | The detached proof may still be cryptographically valid and `bundledKeyVerified` may report internal consistency |
| Unsatisfied `any-signature` or `strong-pq-signature` policy | Block restore after integrity and reconstruction evaluation | Integrity may still be knowable even though restore is not authorized |
| Missing external signer pin | Block `any-signature` and `strong-pq-signature`; remain non-blocking for `integrity-only` | Cryptographic signature validity and structural integrity may still be reported separately |
| Absent OTS evidence | Do not fail solely for absence | Integrity and signature validity may still be known |
| Malformed or ambiguously linked OTS evidence | Reject the evidence path rather than silently trusting it | Other valid signatures or structural checks may still remain knowable |
| Invalid authenticated `wrapped-v1` private metadata, or a private length/hash mismatch | Reject before returning or publishing plaintext; do not reflect private field values in the error | Public authenticated format metadata may still remain knowable |

## 10. CLI operator responsibilities

The Node.js CLI keeps the same cryptographic trust boundaries as the browser core, but it exposes filesystem and shell risks that are outside the artifact format.

Operator responsibilities:

- run the CLI only on hosts where local administrators, debuggers, shell history, tracing tools, crash reporters, and swap behavior are acceptable for the sensitivity of the archive
- keep private key files, recovered private keys, plaintext, and shard files on storage with appropriate OS permissions and backups
- prefer explicit file or stdin secret sources; environment variables are accepted only as file-path indirection and should not contain raw secret bytes
- treat best-effort `Uint8Array.fill(0)` zeroization as cleanup, not as protection against memory forensics
- treat CLI file modes as requested modes subject to the operating system and umask: private keys, recovered keys, plaintext, and `.qcont` shards are requested as `0600`; public keys, `.qenc`, archive-state descriptors, cohort bindings, lifecycle bundles, transition records, source-evidence, signatures, signer pins, and timestamp evidence are requested as `0644`
- keep small detached, lifecycle, source-evidence, and key artifacts below the CLI's 32 MiB pre-read cap; large `.qenc` and `.qcont` artifacts remain on the core in-memory path and are not covered by that small-artifact cap
- leave `QV_ALLOW_DETERMINISTIC` unset outside reproducible test fixtures; deterministic split flags are non-secret fixture controls, but when used their values are still visible through normal command-line argument inspection
- understand that `--json` output is safe for automation but may contain file paths, archive identifiers, state identifiers, digests, and policy status
- avoid following symlinks by default; the CLI rejects direct symlink inputs unless `--allow-symlink` is supplied before the command
- treat `--force` as permission to replace existing regular output files only;
  output symlinks, directories, and other non-files remain rejected, and a
  multi-artifact plan with duplicate or ancestor/descendant destinations is
  rejected before staging
- preserve archive-state descriptors, cohort-binding sidecars, lifecycle bundles, detached signatures, signer pins, timestamps, and source-evidence objects alongside shards so future restore policy can be evaluated explicitly

CLI network and policy boundaries:

- the CLI performs no hidden network use; timestamp evidence is read from disk and is not fetched or upgraded by the CLI
- `qv verify` and `qv restore --dry-run` are the preferred automation gates before write-mode restore
- `qv restore` blocks writes when `policy.satisfied !== true`; `--accept-policy-warnings` can acknowledge warnings but cannot override an unsatisfied policy
- `qv verify --required-policy-level <level>` and `qv restore --required-policy-level <level>` only tighten the bundle-declared policy requirement; a restore floor is checked before output creation

These responsibilities do not weaken the browser model. They make explicit that the CLI host and filesystem become part of the operator's local security perimeter.

## 11. Residual risks

Current residual risks include:

- host compromise, malicious extensions, and browser-side memory inspection
- side-channel leakage inherent to JavaScript runtimes
- user error in shard custody, backup discipline, or artifact preservation
- dependency or delivery-path compromise before the app is loaded
- the main module has an HTML SRI attribute, while on-demand same-origin ESM
  chunks (including the self-test) are covered by `BUILD.manifest.json` rather
  than a per-import browser SRI attribute; deployments must publish and verify
  the complete build as one artifact set
- future cryptographic weakening of current PQ or symmetric primitives
- incomplete long-term time-proof and evidence-renewal architecture
- future ambiguity in trust roots, governance, or migration authority
- per-chunk AEAD key reuse within one container: the current `per-chunk-aead` mode derives distinct IVs but uses a single `Kenc` across chunks, which is acceptable for the current size regime but may warrant future hardening for much larger payloads
- QVPACK parsing and writing now share immutable count, name, per-entry,
  aggregate, and encoded-size limits with checked framing, but browser and CLI
  adapters still read whole source files before core rejection and the 1 GiB
  boundary is not a streaming-memory guarantee
- Lite Create and its optional raw-key export avoid automatic multi-download
  bursts through one explicit request per artifact plus exact re-import, with
  same-page two-archive and fault-injection coverage in Chromium. Pro and Lite
  publication now share bounded, session-cleaned object-URL accounting; Lite
  Restore remains late-cancel guarded, but output is still unverified and non-atomic. Browser
  quota behavior and other browser engines remain unproved
- Lite Restore excludes concurrent Create/Pro work, gates late plaintext output,
  and poisons publication after URL cleanup/accounting failure, but it still
  performs whole-buffer reads and may issue multiple downloads without verified
  publication, atomicity, or a user-visible cancellation control
- Lite preparation and RS work still use whole buffers on the main thread. Blob
  and File hashing streams, but the complete plan remains resident as whole Blob
  or byte-array sources. Input and publication profiles bound accepted work, but
  worst-case peak memory has not been measured, preparation cancellation is
  cooperative, and already-running cryptographic work may finish before cleanup
- during Lite verification the browser temporarily holds a complete recovery set;
  exact re-import proves neither durable/independent custody nor secure deletion,
  object-URL revocation is best-effort, and requested downloads remain outside
  page control
- optional raw `.qkey` files have no magic, version, algorithm, role, or length
  envelope. A crypto-agile successor requires a new explicitly versioned format
  and JS/CLI/Rust interoperability vectors rather than silent reinterpretation
- chosen-ciphertext feedback from verifier success or failure responses
- correlated custodian failure: if multiple shard custodians share underlying infrastructure, network providers, organizational ownership, or physical co-location, the effective independent threshold may be lower than the formal Shamir parameter assumes; the model's threshold guarantees require genuinely independent custody rather than independence only in name
- multi-file publication is not yet a crash-atomic transaction: `.qvpack`
  extraction now validates, hashes, stages, and preflights the complete set before
  publication, but process termination and failures during rename/link, rollback,
  backup cleanup, or directory `fsync` can still leave partial or residual files;
  case-insensitive or Unicode-normalizing paths, hard links, and symlinked-parent
  races also remain outside the exact lexical alias checks

## 12. Future coverage retained for this document

This document carries the current security baseline, but it still needs future expansion in the following areas:

- time-shifted adversary phases and explicit pre-Q / transitional / post-Q treatment
- stronger formal claim language for long-term provenance and evidence renewal
- deeper treatment of verifier-oracle and chosen-ciphertext exposure
- institution-level trust-root and governance models
- security requirements for archive migration, rewrap, reencryption, and renewal operations
