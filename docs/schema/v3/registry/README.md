# Quantum Vault v3 registries and review state

Status: exploratory implementation permitted; **NO-GO for conforming v3 creation, production enablement, or release**

These registries preserve candidate identifiers, immutable review findings, mutable dispositions, decision dependencies, provider/construction blockers, and ownership boundaries for committed checks. Registry presence never changes an ADR status, authenticates a reviewer, qualifies a provider, or enables an operation.

`proposed-disabled` means a candidate may be parsed and reviewed but is not accepted for implementation or operation. At G0, an applicable registry/entry may become `accepted` or `accepted-disabled`: its exact semantics are accepted as later implementation input while operational eligibility, artifact creation, provider/runtime qualification, product support, and release claims remain disabled. `accepted-disabled` is not the ADR `frozen` state.

`ObjectBag` is intentionally not an object type. It is an unidentified transport map and cannot receive a package-snapshot identity or satisfy a receipt, evidence, closure, or operating-profile claim.

Each private ADR 000–015 owns an explicit `Grammar/preimage applicability` header. `adr-completeness.json.grammarPreimageApplicable` is a mechanically derived boolean mirror, never the source of that decision. An applicable ADR uses exact `applicable`; a non-applicable ADR uses `not-applicable — <specific rationale>` identifying why it owns no grammar/preimage and, where relevant, the owning ADR. Missing, generic, duplicate, or mismatched metadata fails source/ledger validation.

## Phase-aware review checks

`docs/schema/v3/registry/review-phase.json` is the machine phase record:

- `g0-groundwork` requires the honest initial blocked snapshot and the exact protected-code baseline;
- `g0-review` permits truthful incremental ownership/review/disposition progress while M1 roots remain absent and the protected-code baseline remains unchanged;
- `m1-exploratory` permits nonconforming implementation and test work without an authority policy, approval receipts, authenticated review transition, or G0 checkpoint, while retaining the proposed/disabled registry state and every no-bytes/no-release boundary; and
- `m1-implementation` invokes the complete G0 readiness predicate before M1 is permitted.

Run `npm run v3:review-state` to select the predicate for the recorded phase. Phase format v3 uses `groundworkBaselineRef` to name one immutable SHA3-512/path-level baseline record; the record binds file modes, byte lengths, per-file SHA3-512 digests, the fixed protected roots, and clean Git source provenance. G0 phases require exact current-tree equality. The exploratory phase instead verifies the committed phase control, baseline source ancestry, and the baseline's exact source-tree manifest while treating later implementation changes as unapproved successors. Git object IDs are provenance locators, not the cryptographic integrity primitive. Earlier phase formats are rejected.

`npm run v3:development-readiness` is the exploratory predicate. It requires the committed `m1-exploratory` phase, historical baseline fixity, proposed/disabled registries, zero construction byte paths, zero qualified or release-supported providers, zero enabled browser modes, blocked review sign-offs, and proposed-disabled release profiles. It deliberately does not require authority inputs or report G0 acceptance.

The baseline record `digestValue` is SHA3-512 over RFC 8785 serialization of `subject`. New record files and `--emit-record` use RFC 8785 serialization of the complete record, while a separately pinned whole-file digest binds those exact transport bytes.

The baseline proves reproducibility and historical fixity; it does not authorize a change, accept an ADR, or convert exploratory code into conforming implementation. A reviewed baseline update creates new evidence and must not rewrite its predecessor.

`npm run v3:g0-readiness` is the intentionally fail-closed final predicate. It requires, among other things, accepted/accepted-disabled G0 registry state; accepted ADRs 000–015; exact private-source and canonical-principal agreement; accountable principals; independent semantic review; complete active-core preimages; immutable G0 finding dispositions with exact bundle-bound evidence; ADR 015's complete ten-role release-evidence graph; an accepted G0 sign-off; and offline cryptographic verification of signed approvals from the exact owner/reviewer principals. Human, automated, and mixed deployment-local principals are permitted, but names, booleans, populated digest fields, self-signatures, or artifact-carried keys cannot establish authority. A nonzero result before final acceptance is expected and must not be suppressed.

The release-evidence validator is phase-aware. During G0 and exploratory development it validates the honestly incomplete/disabled candidate. In the authenticated M1 transition it must validate the complete accepted-disabled graph and G0 readiness. Satisfying one phase by lying about the other is a failure.

## Immutable findings and mutable outcomes

`review-findings.json` is immutable review input and is included in the private subject bundle. It owns each finding's ID, gate, severity, invariant/ADR scope, risk-acceptance rule, and required evidence.

`review-dispositions.json` is the mutable outcome ledger. Its duplicated definition fields must equal the immutable registry exactly. A disposition cannot delete a finding, lower severity, change gates, enable forbidden risk acceptance, or use G0 to close a later qualification finding. The current G0 predicate accepts only `verified-fixed` with every exact bundle-bound evidence requirement satisfied; other nominally closed statuses remain disabled until a separately accepted discriminated evidence contract makes their rationale and claim consequences machine-checkable. Owner assignments, reviewer identities, dispositions, review revisions, and gate sign-offs are authenticated authority facts. Human or automated tooling may produce them only under an independently pinned deployment-local policy; no principal may invent authority or self-review.

## Private review digest chain

`npm run v3:review-bundle` builds the candidate private subject manifest, and `npm run v3:review-packet` emits its deterministic non-extracting offline packet representation. The mutable `review-dispositions.json` and post-subject approval envelopes are excluded to avoid a digest cycle; the immutable finding registry, finding evidence, phase schema, and exact phase-referenced groundwork baseline remain included. The collector and packet parser enforce a closed security-critical script inventory, bounded traversal and representation sizes, root containment, regular-file/no-symlink rules, portable paths, alias rejection, strict JSON, RFC 8785 packet-manifest bytes, per-file SHA3-512, and whole-packet identity. Authoritative readiness also requires the packet's verifier sources to equal the executing local verifier sources; a packet is not self-authenticating and still needs an independently supplied whole-packet digest or review revision.

`digest-boundaries.json` is the proposed-disabled ADR 001 architecture registry. It lists concrete implementation paths and purposes for the V3 core SHA3-512 provider, keyed KMAC, standardized primitive internals, OTS and Stellar protocol hashes, separately typed build/supply-chain/SRI digests, and nonsecurity checksums. `npm run v3:digest-boundary` scans the bounded V3 creation root and every registered exception file; a new executable digest surface, wildcard rule, dynamic crypto import, changed occurrence count, insecure filesystem entry, or unregistered WebCrypto/native/library digest fails closed. Reserved RFC 3161 and evidence-renewal classes remain empty and disabled.

The exact review revision shape is:

```json
{
  "sourceKind": "private-content-addressed-review-bundle",
  "digestAlgorithm": "SHA3-512",
  "preimageProfile": "QV-PRIVATE-REVIEW-BUNDLE-JCS-v1",
  "digestValue": "128 lowercase hexadecimal characters"
}
```

G0 then computes a separate SHA3-512 disposition digest over the canonical G0 decision/finding outcomes and that exact review revision. The projection binds each ADR's canonical implementation principal separately from its descriptive implementation scope. Each independent reviewer must differ from both the decision owner and implementation principal. Each exact decision owner and independent reviewer must sign decision `accept-g0-disabled` over both digests; designation as an implementation principal does not silently confer a sign-off role. The G0 sign-off must bind both digests, name the same signing principals, reference exactly one unique guarded approval envelope and SHA3-512 envelope digest per required signing principal, close the findings, and retain `conformingBytesEnabled: false`. A production offline verifier must validate those envelopes against independently supplied local authorized-principal key inputs and return one closed record per canonical receipt path/digest, principal, role, authorized key, decision, and signed digest pair; the gate must compare that exact mapping, not only a sorted digest list. `npm run v3:review-bundle:verify` checks only the recorded subject revision. A digest detects change, and a verified signature proves control of a selected key; neither establishes authority, competence, or trusted time without the explicit local authorization input.

The approved private subject remains in `g0-review`. Its approval claims separately bind the verifier-owned successor phase, acceptance snapshot, protected baseline, M1 delta-policy digest, preauthorization report, and private-packet digest. The resulting initial G0 checkpoint is a no-mutation acceptance root; it does not silently turn a phase edit into authorization. A later phase transition or M1 delta requires its own exact, task-scoped before/after authorization. The mutable outcome/sign-off and approval-envelope files are layered after the subject digest specifically to avoid self-reference. Approval envelopes are excluded from the private subject bundle, but their exact file digests are bound by the sign-off and approval-verification result.

## Private-packet checkout blocker

The private ADR packet under `docs/internal/` is currently Git-ignored, while `g0-review`, bundle creation, and final readiness consume it. Therefore a normal clean checkout cannot reproduce the transition. G0 cannot close until the project chooses either an explicitly private reproducible checkout lane containing the exact packet or a portable non-secret, content-addressed acceptance receipt verifiable by ordinary CI without retrieving private content. The lane must also supply local authorized-principal public-key inputs and verify approval receipts offline without exposing private keys or depending on network key discovery. Neither design may introduce a mandatory live vendor review/identity system or publish the packet accidentally.

## Other registry checks

- `npm run v3:registries` validates closed shapes, uniqueness, references, ordering, and the phase-appropriate preimage DAG.
- `npm run v3:dependencies` checks the public dependency graph; `npm run v3:dependencies:internal` also checks private ADR headers.
- `npm run v3:adr-completeness` checks the current public mechanical snapshot; `npm run v3:adr-completeness:internal` checks private-source drift. Mechanical completeness is not semantic acceptance.
- `npm run v3:review-dispositions` validates the current phase's immutable-finding/mutable-outcome relationship and blocked or progress state.
- `npm run v3:construction-gates` checks non-shipping AES-KW, signature, erasure, recipient-key, and later control-closure prototype gates. Partial public evidence never promotes a construction.
- `npm run v3:provider-matrix` checks per-operation candidates and hard audit-scope blockers. Missing security-critical bundled-browser audit/delta evidence cannot be replaced by KATs, self-review, popularity, reproducibility, or risk acceptance.
- Opt-in public-data probes are `npm run --silent v3:provider-probe:node`, `npm run --silent v3:provider-probe:browser -- --browser=chromium`, and `npm run --silent v3:provider-probe:openssl`. Their ephemeral results are not a G0-accepted `LocalCapabilityReport`, production qualification, or implementation authorization.
- `npm run v3:corpus-manifest` validates the public corpus plan; the internal form checks private invariant mappings. Planned vectors are not two-reader evidence.

The exploratory phase permits `R3-M1-00` development without representing that work as G0-accepted. Conforming-v3 output, production provider enablement, release claims, and the authenticated `m1-implementation` phase remain prohibited until the strict acceptance sequence passes. Quantum Vault supplies no mandatory CA, server, vendor key, or artifact-carried trust bootstrap.
