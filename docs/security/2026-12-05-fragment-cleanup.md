# QVFR writer cleanup

The set writer owns its in-progress encoded body, the frame assembled for
parsing and the parsed fragment snapshots until ownership transfers to its
caller. Success transfers only completed fragment objects. Cancellation or
failure must best-effort overwrite all retained fragment chunks, including the
fragment whose commitment failed. Caller-owned input must remain intact.

The existing error handler wiped defensive copies exposed by the public
`frameChunks` accessor. A digest-consumer regression test retains the actual
frame views for the first two synthetic fragments and checks both on abort
and on a provider failure during the second commitment.

The CLI also owns the snapshots read from capsule files. A transparent snapshot
contains a share. Wipe each successfully read buffer when selection, key input
or recovery ends, including refusals before a recovery batch starts. Retain
only position and status for the command's diagnostic output.
