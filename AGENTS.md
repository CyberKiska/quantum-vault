# Repository instructions

Finish the user's bounded task autonomously. Preserve unrelated edits and state
any assumptions. Work on one security boundary at a time; do not broaden a change
into publication, a format migration, or deletion unless the task includes it.

For V3 work, read the locally supplied private handoff beginning at
`docs/internal/rework-v3/README.md`. That directory is intentionally ignored by
Git and absent from ordinary worktrees. If it is missing, obtain the owner's
local handoff; finish independent permitted work while its dependent decisions
remain unresolved. Never force-add private documents, packets, keys or reports,
upload them, or quote their contents in public issues, PRs or build logs.

Inspect the actual revision, dirty files, runtime and task dependencies first.
Use the toolchain declared by `.nvmrc` and `package.json`; verify the selected
Node/OpenSSL tuple before cryptographic validation. Do not install or download
dependencies when a task requires offline validation.

Prefer standard, in-process Node/OpenSSL/WebCrypto operations with exact checked
semantics. Reuse existing parsers, primitives and boundaries. Do not hand-roll
cryptographic primitives, invent a password container, add fallback after
provider failure, or relax authentication, resource or publication checks.

Authorized candidate-contract changes and disabled implementation need no human
or external audit prerequisite. Keep development, technical validation, formal
acceptance, provider qualification and release claims distinct. Do not fabricate
authority or evidence, change approval controls merely to pass a check, or enable
production as a side effect of implementation. An expected blocked acceptance
check does not prevent independent exploratory work.

Validate the changed boundary with relevant positive and failure cases. Coordinate
contract changes with schemas, generators, vectors and the companion Rust reader;
record unavailable companion work without claiming parity. Treat tests and older
reviews as evidence, not proof. Report the outcome, exact validation, remaining
limitations and next bounded task. Avoid unrelated cleanup or duplicate tooling.
