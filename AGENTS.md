# Repository instructions

Finish the user's bounded task autonomously. Preserve unrelated edits and state
any assumptions. Work on one security boundary at a time; do not broaden a change
into publication, a format migration, or deletion unless the task includes it.

The owner's private notes under `docs/internal/` are optional background; that
directory is ignored by Git and absent from ordinary worktrees. Never force-add
private documents, packets, keys or reports, upload them, or quote their
contents in public issues, PRs or build logs.

Inspect the actual revision, dirty files, runtime and task dependencies first.
Use the toolchain declared by `.nvmrc` and `package.json`; verify the selected
Node/OpenSSL tuple before cryptographic validation. Do not install or download
dependencies when a task requires offline validation.

Prefer standard, in-process Node/OpenSSL/WebCrypto operations with exact checked
semantics. Reuse existing parsers, primitives and boundaries. Do not hand-roll
cryptographic primitives, invent a password container, add fallback after
provider failure, or relax authentication, resource or publication checks.

Releases need no independent review, sign-off or human verification; the owner
decides what ships. Never claim a review, audit or qualification that did not
happen, and never fabricate evidence or weaken a technical check to make it pass.

Validate the changed boundary with relevant positive and failure cases. Coordinate
contract changes with schemas, generators, vectors and the companion Rust reader;
record unavailable companion work without claiming parity. Treat tests and older
reviews as evidence, not proof. Report the outcome, exact validation, remaining
limitations and next bounded task. Avoid unrelated cleanup or duplicate tooling.
