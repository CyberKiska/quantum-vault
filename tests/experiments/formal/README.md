# Offline models of recovery boundaries

Run `npm run formal-experiments` offline with Python 3.9+ and absolute
paths in `QV_RUST_ROOT` (companion checkout), `QV_Z3`, `QV_PROVERIF`,
`QV_JAVA` and `QV_TLC_JAR`. The runner checks the SHA-256 digests in
`run.py` for the reference arm64 macOS build (Java 21.0.1 launcher,
TLC 1.8.0, Z3 5.5.0 and locally compiled ProVerif). These checks do
not authenticate the OS, JVM libraries or build environment. Other builds
can run the individual scripts below. Missing inputs, changed tools,
unknown answers and failed checks prevent a successful aggregate result.

`Publication.tla` models a three-capsule kit with two separately read-back
pin copies or one authenticated plaintext output. The intended writer
syncs the staged file before linking, syncs the directory before readback
and requires delivery checks before publishing pins. A stop releases
the writer lock. Two cleaners can compete for an orphan. The abstract
claim is atomic, and a cold restart is permitted only after cleanup and
before any visible link. A linked file remains visible after process death.
A successful delivery event abstracts the required checks for that custody
mode. The model does not track missing keys or custodian confirmation.

`python3 check_models.py /path/to/java /path/to/tla2tools.jar` explores both
jobs with TLC, checks that each can finish, then requires seven mutants
to violate their specific invariants. The mutants allow unauthenticated
staging, premature completion, deletion of a published link, premature pin
publication, skipped file or directory sync and cleanup during writing.
This finite model assumes exclusive links, atomic steps and successful
syncs. Persistent storage after power loss, OS race freedom, actual process
traces and conformance of native code require separate evidence.

`python3 check_admission.py /path/to/z3` checks 19 named queries, removes
three guards separately and checks detection of a missing query. Header
recognition, operation permission and private-key availability precede
opening. Only a successfully opened, authenticated inner object with
the required joins, policy, disclosure floor and unique coordinate may
count. Quorum, strict inputs and payload authentication gate release.
These are abstract checks for a basis containing one candidate. They
do not model provider behavior, reconstruction or the exclusion algorithm.
The last five queries assume an ideal two-input combiner and an exact
successor suite pin. They establish neither assumption for the product.

The local verification used [TLC 1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0) (jar SHA-256 `28db9aefb82351b746c3d87cfab58a9c82ae704ebcc9ee7544b79e68462d6f1b`) and [Z3 5.5.0](https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0) (arm64 macOS archive SHA-256 `ee0afc8a316653cf3b81a6aeb715d69fe910b761465d2e9f0d8d42de2e6bc44b`).

`python3 check_recovery.py /path/to/proverif` checks a symbolic authenticated recovery basis. The attacker can see the transparent ciphertext, its reference and one threshold share, replay packets and construct independent archives using known keys. Each honest creator chooses fresh key and session values. One honest basis can reach the reader locally. The retained pin reaches the reader on a private channel. ProVerif checks payload secrecy, correspondence of every release to a creator event and reachability of honest recovery. Deliberately exposing the second share loses secrecy. Omitting the pin check loses origin correspondence.

This is an idealized two-share basis and a transitive cohort commitment. It abstracts away erasure encoding, provider side channels, filesystem effects and actual wire parsing. It does not address secrecy against a threshold of compromised custodians. Source: [ProVerif v2.05](https://gitlab.inria.fr/bblanche/proverif/-/tree/v2.05), commit `98ebbaa10b66360f9529d2f441cc5fe6ab5abfe4`, local Git archive SHA-256 `69841714f2ea6c07f787a270959993df7f219aa9244c4be3d073dc87f877d61a`. Build its CLI with OCaml 4.14.2 and `./build -nointeract`.

From this directory run `python3 context_table.py /path/to/qv-rs` to print the eleven KMAC customizations and their registered contexts. The check compares both languages and the JS provider preflight against the contracts, decodes every registered identity preimage KAT with a separate parser, checks its digest and tests truncation, trailing octets and an incorrect magic. The two reserved identity purposes lack vectors. The drift stamp covers domain mappings and KAT frames. A lexical match of labels cannot prove dynamic control flow or the origin of a runtime value.

`check_composite.py /path/to/proverif` explores a hypothetical two-family encapsulation. Revealing the secret key of either ideal KEM models complete compromise of that family for this recipient. Both public keys, ciphertexts, secrets and the suite label enter an ideal public combiner. Five runs cover no compromise, each family, both families, and a one-input mutant. Honest opening must be reachable in every case. The model assumes independent randomness, correct binding, and an ideal combiner. It does not prove one-step KMAC security, timing behaviour, key commitment, or the safety of enabling a supplier.
