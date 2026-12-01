# ADR: lattice-failure readiness and Deep Archive

Status: **proposed-disabled**. This is a candidate V3/V3.1 design, not an accepted wire profile, a qualified provider, permission to create conforming bytes, or a production security claim.

Date: 2026-12-01

## Context and threat model

This ADR stress-tests the loss of confidentiality and signature unforgeability in ML-KEM, ML-DSA, Falcon/FN-DSA, and potentially every lattice-based primitive. That loss is an adversarial assumption, **not a finding about deployed algorithms**. Anthropic's November 2026 work is asymptotic and its published artifact says its algorithm is impractical for the specified ML-KEM and ML-DSA parameters; the independent CIRG assessment agrees that the current NIST standards are not compromised. IACR ePrint 2026/2386 similarly does not establish a reduction in their concrete security. The scenario is still useful because an archive must survive a long period during which algorithm eligibility can change.

The existing candidate has a random 32-byte DEK, AES-256-GCM payload records, AES-256-KW wrapped DEK slots, a KMAC256-authenticated slot set, a Shamir-shared 32-byte recovery secret, and Reed-Solomon payload fragments. QVCS additionally encrypts each inner capsule to an ML-KEM-1024 key. QVCT publishes the complete inner capsule, including its share and fragment. An ML-KEM recipient slot is another independent route to the same DEK. Signatures and recipient acceptance can depend on ML-DSA. A lattice failure can therefore expose a sealed carrier, a recipient slot, or a purported authorization without breaking the symmetric payload cipher.

## Decision

Develop a separate **Deep Archive** profile for symmetric-only *confidentiality and recovery*, with independent hash-based public authentication. Until its exact registry, schemas, corpus, provider contracts, and independent reader are accepted, it remains proposed-disabled. Existing V3 bytes retain their historical decoding rules. This ADR does not reinterpret them, introduce implicit algorithm substitution, or change current production eligibility.

### Confidentiality and recovery construction

1. Generate a fresh, independent, uniformly random 256-bit DEK and a separate fresh, independent, uniformly random 256-bit recovery secret for each new archive. Neither may be derived from an ML-KEM result, a signature key, a password, the other secret, or a previous archive. Generate fresh payload-domain and IV material under the selected bounded AES-256-GCM record construction; never reuse a key/nonce pair. A failure of an approved random source aborts creation.
2. Use the existing candidate's authenticated AES-256-GCM payload construction and its exact context-bound KMAC256 derivations. Wrap the DEK only in an AES-256-KW threshold slot whose KEK is derived from the recovery secret with the existing domain-separated KMAC256 slot context. The complete slot set must authenticate with its DEK-derived KMAC256 tag before any candidate DEK is accepted. AES-KW unwrap alone does not authenticate the archive or authorize release.
3. A Deep Archive envelope has exactly one threshold access route. It must have no ML-KEM recipient slot, alternative opening slot, raw DEK escrow, password-derived bypass, or legacy fallback. The selected profile and its minimum requirements must be bound to the authenticated state and checked against independently pinned local policy; removing the threshold route or inserting a weaker route is a refusal, not negotiation.
4. Use QVCT only under an explicit **separated custody** plan. QVCT is transparent: each holder and anyone obtaining the file can read its QVSH share and QVFR fragment. Any `t` distinct valid, authenticated QVCT shares reveal the recovery secret, even when fewer than `k` fragments are present; `max(t, k)` intact QVCTs suffice to reconstruct and decrypt the archive if the other kit inputs are available. If an adversary already has a complete QVPL from another copy, `t` such shares may suffice even without `k` QVCT fragments. Neither the pin nor software authorization is a secrecy barrier against an adversary holding threshold material. Place capsules and their backups so that no single physical, administrative, cloud, or operator failure domain can collect `t` shares; also account for the `k`-fragment threshold and duplicate copies. The owner must retain the independent pin for anchored recovery and an offline reader. The plan must state the adversary/failure domains and be tested against them.
5. QVCS is excluded from the Deep Archive creation and recovery route while its only sealed-carrier suite depends on ML-KEM. The protected ML-KEM private-key backup used by sealed kits is not part of this route. A future non-lattice sealed carrier would need a distinct reviewed suite and cannot silently replace QVCT.
6. Provider preflight and offline recovery for this profile must enumerate only the required symmetric, hash, sharing, fragment, and permitted signature operations. Disabling all lattice providers must not change the result or induce fallback. Parser limits, complete authentication before plaintext release, independent cohort pinning, normalized failure classes, and stage ordering remain mandatory.

This is a confidentiality and recoverability design, not proof that a custodian is honest, a share was delivered, a signature is trusted, or an archive existed at an earlier time. Shamir is not verifiable secret sharing; Reed-Solomon is not authentication. The threshold does not protect against compromise of the creator while it holds the plaintext or all secrets, or against a custody arrangement that concentrates enough transparent capsules.

### Independent authentication and authorization

Use **pure, hedged FIPS 205 SLH-DSA-SHA2-256s** as the proposed Category 5 lattice-independent signature profile. Its raw public key is 64 bytes and its signature is 29,792 bytes; these sizes must be reflected in exact encodings and resource ceilings. Fix the native FIPS 205 context to the empty octet string and bind purpose, algorithm identifier, signer key reference, signed object, and authorization context into the canonical SignatureInput preimage; a nonempty native context requires a distinct reviewed suite. Reject ambiguous or unknown encodings. A package-supplied public key or signature must not bootstrap its own trust. Signer identity and authority come from independently pinned deployment-local policy, not mathematical verification alone.

Suite code 2 is recorded in the development-only `docs/schema/v3/auth/experimental-signature-suites.json`. The transition-pinned `docs/schema/v3/registry/algorithms.json` remains unchanged. Promoting this experimental suite into the authoritative registry requires its own reviewed contract transition; successful parsing or KATs do not perform that transition.

Pure SLH-DSA is preferred to signing a precomputed 32-byte digest. If a pre-hash profile is later proposed, FIPS 205 requires collision and second-preimage strength commensurate with Category 5; SHA-256 as an application pre-hash does not meet that requirement. The pre-hash identifier, digest algorithm and output length would require their own unambiguous registry entry and vectors. SLH-DSA availability in an API does not qualify a provider: exact FIPS 205 semantics, key generation, hedged randomness, verification, KATs, resource behavior, and independent interoperability must be checked.

FIPS 205's Category 5 claim is for signature unforgeability, not the stronger message-bound-signature property. Section 11 warns that the same SLH-DSA signature may be valid for two messages chosen by the key holder at a lower work factor. Archival attribution must therefore retain the exact signed bytes and independently preserved fixity/time evidence; any claim of Category 5 message binding needs a separately reviewed construction and vectors.

Recipient acceptance, archive creation, governance transitions, and source retirement must each require the independently eligible signature set and the precise local authorization context for that action. A valid ML-DSA or Falcon signature remains decodable as historical evidence, but is not a current authorization if that algorithm has become ineligible. Replacing an authorized signer or changing the required signature set needs an explicit authorized successor state. A missing or failed eligible signature cannot trigger a weaker algorithm or unsigned route.

### Algorithm lifecycle

Evaluate these questions separately and record the result of each:

| Question | Meaning |
| --- | --- |
| Mathematical validity | Does the preserved signature verify under its exact historical algorithm, parameters, context and bytes? |
| Algorithm eligibility | Was that algorithm eligible for the claimed operation at the relevant time, and is it eligible for a new operation now? |
| Historical evidence | Is there independently preserved, time-relevant evidence that supports the claimed creation and validation time? |
| Signer trust | Was the key independently bound to the claimed signer under the applicable trust root? |
| Authorization | Did that trusted signer have authority for this exact action and predecessor state? |

The proposed policy for new creation and authorization must be fail-closed and monotonic: a package cannot lower its own minimum suite, choose a past policy epoch, or make a compromised signature eligible by asserting an old timestamp. Historical verification can report mathematical validity with an explicit compromised/unknown eligibility and provenance status. Recovery of old bytes may be permitted by a separately authorized salvage policy, but recovery is not retroactive approval. Timestamp and hash-tree renewal can preserve evidence created while its primitives were sound; a new timestamp or SLH-DSA signature after compromise proves only the new observation/attestation and cannot restore lost historical authorship.

### Transactional migration and salvage

1. Preserve an immutable copy of the source payload, envelope, capsules, pin, signatures, policy snapshot, and available independent time evidence. Record exact source identities and a compromise/provenance assessment before secret work. Treat invalid, unknown, and historically valid signatures as different states.
2. Require an independent local authorization for salvage and a complete source read under the historical decoder and resource limits. If source authenticity cannot be established, label the output as recovered content with unresolved provenance. Do not silently certify it as the original author's act.
3. In an isolated staging transaction, decrypt and fully authenticate the source, then create a **new** Deep Archive: new archive/state identities, new random DEK, new random recovery secret, new payload-domain/nonce material, new threshold shares, new fragments, new envelope and slot-set tag, and independently eligible signatures. Merely rewrapping the old DEK, adding a QVCT to an old archive, or retaining an old alternative slot does not remove the lattice-dependent confidentiality path.
4. Verify the exact successor bytes and restored content offline with an independent implementation and separated custody inputs, with lattice providers disabled. Compare recovered content/fixity against the authenticated source content; exercise the required threshold subsets and refusal cases. Do not publish the successor, retire the source, or release partial plaintext on an interrupted or failed transaction.
5. Activate the successor through an explicit authorized predecessor-to-successor continuity record. Previous approval and evidence apply only to the predecessor. Retain the source and its evidence until the successor has passed independent recovery and an explicit retention/retirement decision; deletion is a separate operation and cannot repair provenance.

### Qualification gates

The proposal may advance only with accepted exact wire and registry semantics; JS and Rust agreement on the canonical corpus; FIPS 205 KATs and negative encodings; AES-GCM, AES-KW and KMAC256 known-answer and cross-implementation tests; every required offline create/verify/restore path with all lattice providers disabled; tamper, downgrade, duplicate-share, conflicting-DEK, unavailable-custodian and fault-injection tests; and an independent cold recovery from a retained kit. Provider qualification, formal acceptance, and a release decision are separate gates. Passing local tests leaves the profile **experimental/proposed-disabled** until those gates close.

## Alternatives and open risks

- A code-based KEM such as HQC could later add public-key distribution without lattice assumptions, but HQC is selected for NIST standardization and is not yet a published FIPS-approved replacement. It requires a separate carrier/slot design, concrete parameter review, and provider qualification. ML-KEM plus X25519 does not survive the combined lattice-failure and quantum-capable adversary considered here.
- Stateful hash-based signatures under SP 800-208 are a possible separate Category 5 path, but their state synchronization and rollback risks make them unsuitable as an implicit substitute for stateless SLH-DSA.
- Deep Archive availability depends on long-lived independent custody, media renewal, preservation of the pin/reader/specification/corpus, and periodic recovery drills. Transparency exposes metadata and shares. A KMAC or AEAD tag proves possession of symmetric key material, not public authorship. No design can restore historical authenticity after all pre-compromise independent evidence is lost.
- Signature size, signing time, provider availability, browser support, and independent Rust parity remain unqualified. No claim of FIPS 140 validation, production readiness, multi-decade durability, or complete mitigation is made.

## Primary references

- [FIPS 205, Stateless Hash-Based Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf)
- [NIST SP 800-38D, GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST SP 800-38F, Key Wrapping](https://csrc.nist.gov/pubs/sp/800/38/f/final)
- [NIST SP 800-185, KMAC and SHA-3 derived functions](https://csrc.nist.gov/pubs/sp/800/185/final)
- [NIST SP 800-227, Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST CSWP 39upd1, Crypto Agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [RFC 4998, Evidence Record Syntax](https://www.rfc-editor.org/rfc/rfc4998.html) and [RFC 6283, XML Evidence Record Syntax](https://www.rfc-editor.org/rfc/rfc6283.html)
- [Anthropic, Four papers on lattices](https://github.com/anthropics/formal-math/blob/main/lattices/README.md) and [CIRG's initial independent assessment](https://cirg.org/statements/1/), both 2026-11-30
- [IACR ePrint 2026/2386, Provable Subexponential Algorithms for NIST Third-Round Lattice Families](https://eprint.iacr.org/2026/2386)
