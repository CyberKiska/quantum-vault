# Renew a witnessed observation and verify a proposed successor root

Status: disabled local experiment. Select the exact profile
`QV-LOCAL-EVIDENCE-SUCCESSION-EXPERIMENT-v1`. Both libraries return audit
results. They never install a root, issue a timestamp, authorize an archive
or release plaintext.

## Preserved evidence and time

Use one exact, independently identified object of up to 8 MiB. When auditing
attribution, preserve the original signed bytes, original signatures, policy
and supporting evidence in that object. Up to eight signed witness observations
form a chain. Every renewal rehashes the entire original object and the exact
canonical messages and raw signatures of every earlier observation. A new
imprint alone cannot preserve evidence if the original is gone.

All candidate hashes use SHA3-512 over the ASCII profile, zero octet, ASCII
purpose, zero octet, then each input framed by its unsigned 32-bit big-endian
length and exact bytes. Digests in JSON are lowercase hexadecimal. The
`subject` purpose takes the single original object. `witness-imprint` and
`evidence-tip` take the original and ordered message/signature pairs. For
index zero, the previous chain is empty. Messages are canonical UTF-8 JCS
records with the profile, action `witness-time`, 32-byte realm identifier,
zero-based index, imprint and inclusive UTC bounds `earliest` and `latest`
in integer Unix seconds. Only pure SLH-DSA-SHA2-256s, empty FIPS context, is
admitted for witnesses. This independent local time-witness format uses
neither ASN.1 nor a CMS time-stamp token.

A local authority independently authenticates and retains the current
`checkpoint` hash and epoch. Its evidence checkpoint binds the realm, subject,
complete terminal tip and count, independently trusted witness key, clock
interval of trust, observation horizon and first ineligible second of the
subject algorithm. The witness must be trustworthy and uncompromised through
that horizon. The intervals must be monotonic and wholly within the trusted
range. The first validated observation's **latest** second must precede the
loss of eligibility. A later first observation, an interval straddling the
cutoff, a missing chain or expired witness trust yields indeterminate
historical existence. A broken signature, reordered chain, fork or mismatched
anchor is refused. A witness can establish existence of exact bytes; historical
authorship, current signature permission and archive approval require their
own evidence. An updated timestamp cannot restore any of them.

RFC 4998 distinguishes timestamp renewal from rehashing original evidence.
This experiment demonstrates the single-object rehash and succession rules.
RFC 3161 interoperability requires an independent TSA validator for token
signatures, message imprints, policy OIDs, time accuracy, certificate path,
revocation and time of compromise. Hash-family rollover needs a new hash
profile and complete original bytes. The host clock is outside this
verification. [RFC 4998 §5](https://www.rfc-editor.org/rfc/rfc4998.html#section-5)
[RFC 3161 §2.4.2](https://www.rfc-editor.org/rfc/rfc3161.html#section-2.4.2)

## Successor root

The separate rotation checkpoint binds the same realm, an explicitly permitted
old root and nominated successor by their exact `root` digests. A root record
contains its realm, epoch, predecessor digest and SLH signer key. The successor
must immediately follow its predecessor, refer to it by digest and name a new
key. The old root signs the existing governed `governance-root-rotation` QSIG
request. It binds the successor target, old root and the rotating checkpoint as
a candidate governance-policy reference. The successor signs the exact
`governance-root-issuance` genesis-consistency request over itself to prove
possession. Both public keys come from the independently anchored transition.
Duplicate, substituted and embedded keys are refused. A successor's
self-signature alone cannot authorize replacement. The candidate can be
activated only by an external atomic compare-and-swap against the still-current
predecessor and policy checkpoint. A revoked predecessor needs an independent
owner ceremony.
