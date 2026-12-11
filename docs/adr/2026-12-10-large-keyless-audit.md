# Opt-in large-file keyless audit

The packaged JS `audit` accepts `resourceProfile: "large"`. Packaged Rust
accepts `v3 audit --resource-profile large`. The ordinary command keeps its
existing file ceiling and input statuses. Both modes take an optional
independently retained creation pin. The report identifies inputs by position
and cohorts by ordinal of first appearance.

Before reading carrier content, check 1 through 16 positions, hold each
readable regular file, and check the lengths of those same handles. Reject
the request if any file exceeds 1,073,768,068 bytes or if their sum exceeds
17,180,289,088 bytes. A file that cannot be opened or read is reported as
unreadable at its position. A short readable file or unrecognised magic is
invalid. QVCS magic is reported as sealed; audit never needs an opening key.
For QVCT, verify outer framing, complete QVIC closure, share and fragment
commitments, cohort membership and the inventory leaf when present. A
well-formed foreign cohort remains authentic and has its own ordinal.
A supplied pin matches only the expected cohort reference and state profile.
Check the entire fragment using bounded reads and bind the result to the
same file contents throughout verification. Corrupt content is invalid.
Cancel without returning a partial report.

The public result contains membership coordinates, counts, repeated/missing
positions and the optional pin comparison. The command takes no passphrase,
private key, recovery or publication argument. It uses no reconstruction,
temporary spool or output stage. Its storage use is independent of entry
size apart from bounded in-memory verification metadata.

A held regular file of one to three bytes cannot contain a supported magic.
JS can report it as invalid from its length. Rust can report unreadable if
a read of that short file fails after open. Both outcomes reject the input.
After a QVCT magic, JS may read and hash the full admitted file before
rejecting an invalid inner header. Rust checks the complete header earlier.
The work remains bounded by the explicit per-input and batch limits. Callers
can cancel the JS operation while it is reading; cancellation yields one
error, with no partial input list, cohort result or pin comparison.
