# Sign an independently identified governed archive state

Status: disabled engineering signer. The existing QSIG and canonical SignatureInput carry the detached response. This boundary adds no wire suite and selects no product signing authority.

A signer must obtain the canonical ArchiveState, its expected typed state reference, the expected archive approval policy and governance root, and its eligible suite-specific public key reference through a trusted local process. Parse the state, recompute its typed identity, and compare all four pins, including a public key derived from the provided native private key. Personal states have null governance and approval references and cannot be relabelled as governed. Bind the existing governed archive-state-approval purpose, null action context, state reference, both governance references, and the pinned signer reference into the canonical SignatureInput. Sign those exact bytes. Omit the embedded public key; the verifier supplies its independently pinned public key. Verify the result before returning the detached response.

Select the engineering signer with `openGovernedStateSigner("QV-GOVERNED-STATE-SIGNER-EXPERIMENT-v1")` from `scripts/lib/v31-governed-state-signer.mjs`. Its result is a signing function that requires the independently pinned inputs above on every call. Accept a native private key for pure ML-DSA-87 or pure SLH-DSA-SHA2-256s on the pinned Node/OpenSSL tuple. Pass no digest and an empty native context, and use the provider's randomized signing mode. OpenSSL 3.5.9 enables pure message encoding and fresh DRBG randomness by default for SLH. Never export the private key, accept test-entropy options, downgrade a suite or try another provider. The included ACVP verification case contains only public bytes from a published randomized sigGen case. [OpenSSL signing semantics](https://github.com/openssl/openssl/blob/openssl-3.5.9/doc/man7/EVP_SIGNATURE-SLH-DSA.pod) · [NIST ACVP vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205)

The resulting bytes can be mathematically verified by existing readers. The caller must independently establish signer trust, eligibility at the relevant policy epoch, authority for the action, key protection, and recoverability. A production restore gate additionally needs an authenticated, rollback-resistant policy checkpoint and a release decision bound to the actual recovered state before any plaintext sink. Existing personal kits and the integrity-only release path cannot satisfy a governed policy by adding a sidecar. Changing that contract requires a separately pinned creator/reader profile.

## Audit an independently pinned checkpoint

The disabled `QV-LOCAL-GOVERNED-APPROVAL-EXPERIMENT-v1` auditor accepts a
canonical ArchiveState, its independently obtained typed identity digest,
a private local checkpoint, its separately retained current digest and epoch,
and up to two detached QSIG responses. The checkpoint selects the governance
root, mode, required families and local signer roster. A roster record binds
one supported family to its exact raw public key, current algorithm eligibility
and authority for archive-state approval. At most one key per family is allowed
in this experiment. The ordered family labels are `ML-DSA`, `SLH-DSA`.
Every caller must independently authenticate the current checkpoint and prevent
epoch rollback. All fields of both canonical objects are fixed before the
first signature verification.

Within this named experiment, the candidate approval policy reference contains
SHA3-512 of the ASCII profile name, one zero octet and the exact canonical
checkpoint bytes. The signed state and each signed request must reference that
same digest and governance root. Changing a key, epoch, rule or eligibility
therefore requires new responses over the new state. This local engineering
profile supplies no authority for other V3 policy objects.

Integrity-only checks canonical state identity and returns no archive approval.
Any-eligible requires a valid signature from a pinned, eligible and authorized
key. Required-families requires that condition for each named family, once.
The reporter keeps signature math, signer trust, algorithm eligibility and
authority separate. Every supplied response must be a well-formed, detached,
nonduplicate response to its exact expected request. An invalid signature or
provider error fails the submitted selection. A detached claim by an unpinned
key yields unknown signature math, untrusted signer and a failed rule. An embedded key cannot enter the
roster. No mode opens a plaintext sink, treats a set of signatures as proof
of historical time, or writes an authorization decision into the archive.

The current personal closure parser and stage-9 join 19.2 require null
governance and approval references. A product gate must bind these audit
inputs to the actual authenticated state in a newly specified governed closure
profile before any plaintext callback, with a rollback-resistant current
checkpoint supplied outside that archive.
