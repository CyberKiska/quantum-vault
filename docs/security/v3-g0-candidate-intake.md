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
