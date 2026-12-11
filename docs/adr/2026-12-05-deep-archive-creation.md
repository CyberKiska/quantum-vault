# Prepare a Deep Archive and validate the proposed custody arrangement

The experimental constructor requires the exact
`QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1` identifier and a transparent provider.
It uses the already registered state, envelope, shares, fragments and pin.
Use fresh random material for every preparation. No recovery-key backup,
recipient slot, QVCS carrier, signer or lattice operation is needed. Ordinary
creation keeps its existing wire profile and 2-of-3 default.

The local custody plan contains a threshold and an ordered list of coordinates.
Each coordinate declares one primary copy and at least one backup. For each
copy record its medium, site, administrator and any additional failure domains
such as a shared cloud or backup operator. Identifiers share a namespace and
exist only in the creator's plan. Do not write them to the archive or its pin.
Require distinct media for the copies of any one coordinate. For every
declared domain, count distinct coordinates accessible there. Refuse if that
domain can obtain the threshold. Separately simulate loss of all copies in
that domain and refuse if fewer than the threshold of coordinates survive.
Multiple copies of one share count once. These checks evaluate the supplied
inventory; only custodians can establish that the inventory is accurate.

Use equal Shamir and fragment thresholds. Any threshold of transparent shares
discloses the recovery secret; possession of separate ciphertext may suffice
without the corresponding fragments. The preparation boundary admits 2 <= t
< n <= 6 within the packaged JS reader's existing six-input admission limit.
The wire accepts n up to 255. Larger product geometries also require bounded
all-set verification, candidate-key handling for sealed custody, and measured
work limits in both readers. Retain all existing source and fragment bounds.

Preparation holds the complete candidate set in volatile memory and returns
only a complete set with its cohort and profile pin. The ordinary product
publisher commits one file at a time and sends transparent carriers to one
directory. Using it here could leave published shares after an interrupted
distribution and concentrate all shares under one administrator. Keep Deep
publication disabled. Before enabling it, establish a protocol for durable
handoff to independent recipients which prevents disclosure of a threshold
before activation, preserves the source, and can resume after interruption.
Exercise this across real custody and backup domains, then cold-restore using
the retained reader and independently retained pin.
