# Atomic extraction of an authenticated private entry tree

An explicit directory output mode names a new destination beneath an existing
private, locally mounted APFS parent. The default single-file output remains
available. The writer receives authenticated manifest names only after the
usual stage-12 release decision. Reject paths outside the existing portable
ASCII grammar, aliases differing anywhere in case, file/directory collisions,
and unordered or duplicate names before opening a stage. Bound this candidate
to 128 regular entries, 512 directories including the root and the existing
8 MiB representation limit. A pathname can have up to 32 portable segments.

Use a random, locked 0700 namespace held by directory descriptor and a private
cleanup plan bound to the parent, namespace and staged tree inode. The plan
contains the intended entry names and lengths. Before moving each empty file or
directory into its planned name, fully sync a fixed-size inode receipt. Cleanup
therefore refuses a same-name replacement even if its mode and length match. The completed output contains
only fresh 0700 directories and 0600 regular files. Never copy source
timestamps, xattrs, ownership or ACLs. Verify the type, identity, length and
readback digest of every staged file; reject hard-linked regular files,
symlinks, devices, unknown nodes or directory aliases. Fully sync files and
directories and recheck the named parent and stage before one descriptor-bound
no-replace directory rename. Report commitment even when the subsequent parent
flush or path confirmation fails. Never fall back to an overwrite or file loop.

During authorized extraction, an uncatchable process kill can leave private
entry names and plaintext in the uncommitted namespace. A cleaner locks that
namespace, validates the plan and all remaining names and inode types, then
removes only the stage. Fail closed on unexpected content. After commitment
the new directory is independent of any remaining namespace. A live
transaction holds its lock. Crash testing covers process exits; physical
power loss requires separate evidence.
