# Inspect a V3 candidate for G0 review

The private intake manifest identifies the exact JS and Rust commits, the whole
private review packet, a freshly captured exploratory JS protected tree, and the
blocker codes reported by the packet-backed G0 diagnostic. Its SHA3-512 covers
the exact RFC 8785 JSON bytes. Each checkout must have a clean Git status and
descend from its specified V3 base. The packet's review revision must match a
fresh collection from the owner's local handoff and the JS checkout. The
verifier compares the public packet files, protected files, and the exact
review-disposition bytes used by the diagnostic with Git blobs at the pinned
JS tree. The disposition registry stays outside the packet. Collection requires
the pinned Node and OpenSSL runtime.

Intake requires identical, valid exploratory phase bytes in the packet and
live checkout, and the baseline record named by the phase in the packet.

Intake leaves the phase, authorities, findings, approvals and production
controls untouched. The packet-backed diagnostic takes no approval credentials
or groundwork baseline. The protected-tree digest identifies the exploratory
candidate. Formal G0 requires a separate protected groundwork tree with the M1
implementation roots absent, a bound review phase, and independently
authenticated approval envelopes from distinct principals.

Keep the handoff under its assigned ignored directory. From the JS checkout,
select an unused directory under `docs/internal/` outside `rework-v3`.
Run the following in a private shell with `rust_root` set to the Rust checkout.

```sh
umask 077
set -Ce
intake=docs/internal/v31-candidate-intake
mkdir "$intake"
node scripts/build-v3-private-review-packet.mjs --output "$intake/review.qv3" > "$intake/packet-summary.json"
node scripts/verify-v3-candidate-intake.mjs describe "$rust_root" "$intake/review.qv3" > "$intake/intake.json"
```

The owner can compute a single SHA3-512 digest of their independently retained
`intake.json` using the pinned Node runtime. To verify a delivered copy, use
that digest, the owner's handoff and the two clean checkouts:

```sh
node -e 'const fs=require("node:fs"),c=require("node:crypto"); console.log(c.createHash("sha3-512").update(fs.readFileSync(process.argv[1])).digest("hex"))' "$intake/intake.json"
node scripts/verify-v3-candidate-intake.mjs verify "$rust_root" "$intake/review.qv3" "$intake/intake.json" "$owner_digest"
```

A successful verification establishes reproducible intake of that pair and
packet. The resulting blocker codes still require the evidence named by the
ordinary G0 gate. Keep the manifest, packet and detailed gate output private.

### Local G0 authority commands

Run the pinned Node runtime in a private local directory under the operator's control. Set the shell's core dump limit to zero. The generator creates a mode-0600 standard encrypted PKCS#8 PEM with exclusive creation. On a write or sync error inspect and retire any incomplete output before starting again. The encrypted key never goes to stdout. Keep the standard output, which contains the ciphertext digest and public policy key record. Both key generation and signing read exactly 64 lowercase hexadecimal characters followed by LF from a private pipe on fd 3. Supply a freshly generated 256-bit secret from a secure local source. Never put that value in a command, environment variable, request or report.

Run `node scripts/v3-g0-authority.mjs` with the following arguments. Public JSON output is canonical, with no trailing newline. Paths here designate local files.

| Arguments | Inputs and result |
| --- | --- |
| `keygen UNUSED.pem` | Generate one owner-held ML-DSA-87 key. Each principal needs its own key. |
| `policy ROSTER.json` | Supply policySequence, quorum and sorted principals including roles and public key records. Retain the canonical policy digest separately. |
| `request POLICY.json POLICY_DIGEST SUBJECT.json PRINCIPAL ROLE` | Subject contains subjectReviewRevisionDigest, dispositionDigest and the complete transitionContext. Derive these from independent review of the exact predecessor inputs. Review the canonical claims and transfer their digest independently to the signer. |
| `sign CLAIMS.json CLAIMS_DIGEST KEY.pem ENCRYPTED_KEY_DIGEST` | Run only on the key custodian's machine following a decision on the exact claims. Both pins precede private-key use. |
| `verify INPUTS.json POLICY_DIGEST` | Supply the policy, envelopes, expectedTransitionContext, dispositionDigest and subjectReviewRevisionDigest. The original verifier checks applicability, independent principal roles, quorum and signatures. |
| `checkpoint-build READINESS.json POLICY_DIGEST` | Supply rootDir and all pinned packet, baseline, policy and envelope inputs required by the historical G0 verifier. Every readiness requirement applies. |
| `checkpoint-verify READINESS.json POLICY_DIGEST CHECKPOINT.json` | Recompute the historical checkpoint twice from raw sources. |

The automated CLI dry run generates disposable synthetic principals and deletes its temporary directory. Its self-generated subject has no release authority. The policy format records principal roles and keys. Document actual custody and reviewer provenance separately.

### Successor evidence

Use `node scripts/lib/v3-m1-change-set.mjs describe ROOT REPOSITORY TASK BEFORE AFTER` to generate an unsigned proposal. Replace `describe` with `verify` and append the saved proposal path to independently recompute its bytes. Keep a copy of the immutable predecessor and use its original G0 evidence. The successor chain starts with the Git source commit inside the authenticated groundwork baseline, so all changes since that commit, including the baseline receipt itself, are covered.

For a later authorized phase, an operator supplies a private JSON bundle with `checkpointInputs` (the original G0 verifier's raw options), `policy` (the distinct successor authority roster), and ordered `decisions`. Each decision has `taskId`, `successor`, and its independently collected `envelopes`. Point `QV_M1_EVIDENCE` to the bundle. Supply the externally retained `QV_M1_CHECKPOINT_DIGEST`, `QV_M1_POLICY_DIGEST`, and `QV_M1_TIP_DIGEST` through a trusted deployment configuration. These are public digests. The acceptance path recomputes historical approval, milestone ancestry and contents, signatures, and the current checkout. A missing pin or quorum refuses. An unsigned exploratory branch remains in its original phase. The author of the implementation cannot approve it.

The first proposal starts at the exact repository commit and tree captured in the signed G0 acceptance snapshot. If its paperwork was committed after the groundwork baseline, the first proposal starts from the reviewed paperwork commit. Every successor must descend from that commit.

For each successor proposal, the signer independently verifies the described Git pair and computes the canonical proposal SHA3-512. The successor claims file contains `checkpointDigest`, `previousDigest` (the checkpoint digest for the first step), `proposalDigest`, `policyDigest`, the one-based `step`, and the signer's `principal`, `role`, `keyId`. Review the claims and supply their independent canonical digest to `successor-sign CLAIMS.json CLAIMS_DIGEST KEY.pem ENCRYPTED_KEY_DIGEST` using the same descriptor-3 procedure. Run `successor-receipt INPUTS.json POLICY_DIGEST` on the proposal, policy, checkpoint and previous digests, step and collected envelopes. Independently retain the returned decision digest. Successor authorization is scoped to exactly this history and task. Validate the complete chain again in review-state.
