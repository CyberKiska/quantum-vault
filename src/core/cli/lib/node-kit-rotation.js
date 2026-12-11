import { createHash } from 'node:crypto';
import { checkCancellation as check, requireUnsharedBytes } from '../../crypto/common.js';
import { classifyArtifact } from '../../crypto/artifact-classification.js';
import { deriveRecipientPublicKeyReference, resealQvcs } from '../../crypto/qvcs.js';
import { adapterEnvironment } from './platform-tuples.js';
import { KIT_CAPSULE_MAXIMUM_BYTES } from './node-kit-recovery.js';
import { publishFile, readLocalFile } from './node-file-transaction.js';
import { withExternalRecipientKey } from './pkcs8-backup.js';
import { fingerprintPublicKeyReference } from './key-fingerprint.js';

// Rotation of one capsule to a new key (contract 7.7, ADR 005 section 6.5). The old carrier is read, never
// written, and stays valid until its owner discards it; the new carrier is a second carrier of the same
// authenticated inner capsule, which recovery counts once. Only the capsule's own key opens the old carrier.
// The new public key is supplied by the new custodian; whether it is already used by another capsule of the kit
// cannot be seen from sealed carriers, so that distinctness stays the caller's responsibility.
export async function rotateCapsule({ adapter, provider, capsulePath, backup, passphrase,
  claimedPublicKeyRef, expectedCohortRef, newRecipient, outputPath, signal }) {
  if (adapterEnvironment(adapter) !== 'qualified') throw new Error('rotation requires a qualified platform');
  requireUnsharedBytes(newRecipient?.publicKey, 1_568);
  const publicKey = Uint8Array.from(newRecipient.publicKey);
  const publicKeyRef = deriveRecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider, signal });
  const old = readLocalFile({ adapter, filePath: capsulePath, maximum: KIT_CAPSULE_MAXIMUM_BYTES });
  const oldDigest = createHash('sha3-512').update(old).digest('hex');
  const readback = { framing: false, byteIdentical: false, sourceUnchanged: false };
  let fresh, publication = { visibility: 'not-committed' };
  try {
    check(signal);
    if (classifyArtifact({ bytes: old, signal }).kind !== 'sealed-capsule') throw new Error('not a sealed capsule');
    await withExternalRecipientKey({ provider, backup, passphrase, claimedPublicKeyRef, signal,
      consume: async (candidates) => {
        const resealed = await resealQvcs({ authorizeCreation: async () => true, authorizeSecretWork: async () => true,
          bytes: old, candidates, digestProvider: provider.digestProvider, expectedCohortRef, operations: provider.carrierOperations,
          recipientPublicKey: publicKey, recipientPublicKeyRef: publicKeyRef, signal });
        fresh = resealed.bytes;
      } });
    if (createHash('sha3-512').update(fresh).digest('hex') === oldDigest) throw new Error('rotation produced the same carrier');
    check(signal);
    try { publication = publishFile({ adapter, outputPath, bytes: fresh, signal }); } catch (error) {
      if (signal?.aborted) throw error;
      publication = error.publication ?? publication;
    }
    // The transaction reports a refused publication (for example an existing output) as an outcome, not an error.
    if (publication.visibility !== 'committed' || publication.pathConfirmed !== true || publication.cleanup !== 'complete'
      || publication.durability !== 'full-sync-confirmed') {
      return Object.freeze({ rotated: false, publication, readback: Object.freeze(readback) });
    }
    // The delivered file is what counts: framed as a sealed capsule, byte-identical to the carrier produced, and
    // the carrier it replaces in the custodian's hands untouched. A visible file stays visible if this fails.
    const written = readLocalFile({ adapter, filePath: outputPath, maximum: KIT_CAPSULE_MAXIMUM_BYTES });
    const source = readLocalFile({ adapter, filePath: capsulePath, maximum: KIT_CAPSULE_MAXIMUM_BYTES });
    try {
      readback.framing = classifyArtifact({ bytes: written, signal }).kind === 'sealed-capsule';
      readback.byteIdentical = written.length === fresh.length && written.every((b, i) => b === fresh[i]);
      readback.sourceUnchanged = createHash('sha3-512').update(source).digest('hex') === oldDigest;
    } finally { written.fill(0); source.fill(0); }
    return Object.freeze({ rotated: readback.framing && readback.byteIdentical && readback.sourceUnchanged,
      publication, readback: Object.freeze(readback), newKeyRef: Object.freeze({ ...publicKeyRef }),
      newKeyFingerprint: fingerprintPublicKeyReference(publicKeyRef) });
  } finally { old.fill(0); fresh?.fill(0); publicKey.fill(0); }
}
