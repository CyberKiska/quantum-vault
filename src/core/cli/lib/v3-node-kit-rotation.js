import { createHash } from 'node:crypto';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from '../../crypto/v3/m2/common.js';
import { classifyExploratoryV3Artifact } from '../../crypto/v3/artifact-classification.js';
import { deriveExploratoryV3RecipientPublicKeyReference, resealExploratoryV3Qvcs } from '../../crypto/v3/m2/qvcs.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';
import { V3_KIT_CAPSULE_MAXIMUM_BYTES } from './v3-node-kit-recovery.js';
import { publishExploratoryV3File, readExploratoryV3File } from './v3-node-file-transaction.js';
import { withExploratoryV3ExternalRecipientKey } from './v3-pkcs8-backup.js';
import { fingerprintExploratoryV3PublicKeyReference } from './v3-key-fingerprint.js';

// Rotation of one capsule to a new key (contract 7.7, ADR 005 section 6.5). The old carrier is read, never
// written, and stays valid until its owner discards it; the new carrier is a second carrier of the same
// authenticated inner capsule, which recovery counts once. Only the capsule's own key opens the old carrier.
// The new public key is supplied by the new custodian; whether it is already used by another capsule of the kit
// cannot be seen from sealed carriers, so that distinctness stays the caller's responsibility.
export async function rotateExploratoryV3Capsule({ adapter, provider, backupPlan, capsulePath, backup, passphrase,
  claimedPublicKeyRef, expectedCohortRef, newRecipient, outputPath, signal }) {
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified') throw new Error('rotation requires a qualified platform');
  requireUnsharedBytes(newRecipient?.publicKey, 1_568);
  const publicKey = Uint8Array.from(newRecipient.publicKey);
  const publicKeyRef = deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider, signal });
  const old = readExploratoryV3File({ adapter, filePath: capsulePath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
  const oldDigest = createHash('sha3-512').update(old).digest('hex');
  const readback = { framing: false, byteIdentical: false, sourceUnchanged: false };
  let fresh, publication = { visibility: 'not-committed' };
  try {
    check(signal);
    if (classifyExploratoryV3Artifact({ bytes: old, signal }).kind !== 'sealed-capsule') throw new Error('not a sealed capsule');
    await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, backup, passphrase, claimedPublicKeyRef, signal,
      consume: async (candidates) => {
        const resealed = await resealExploratoryV3Qvcs({ authorizeCreation: async () => true, authorizeSecretWork: async () => true,
          bytes: old, candidates, digestProvider: provider.digestProvider, expectedCohortRef, operations: provider.carrierOperations,
          recipientPublicKey: publicKey, recipientPublicKeyRef: publicKeyRef, signal });
        fresh = resealed.bytes;
      } });
    if (createHash('sha3-512').update(fresh).digest('hex') === oldDigest) throw new Error('rotation produced the same carrier');
    check(signal);
    try { publication = publishExploratoryV3File({ adapter, outputPath, bytes: fresh, signal }); } catch (error) {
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
    const written = readExploratoryV3File({ adapter, filePath: outputPath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
    const source = readExploratoryV3File({ adapter, filePath: capsulePath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
    try {
      readback.framing = classifyExploratoryV3Artifact({ bytes: written, signal }).kind === 'sealed-capsule';
      readback.byteIdentical = written.length === fresh.length && written.every((b, i) => b === fresh[i]);
      readback.sourceUnchanged = createHash('sha3-512').update(source).digest('hex') === oldDigest;
    } finally { written.fill(0); source.fill(0); }
    return Object.freeze({ rotated: readback.framing && readback.byteIdentical && readback.sourceUnchanged,
      publication, readback: Object.freeze(readback), newKeyRef: Object.freeze({ ...publicKeyRef }),
      newKeyFingerprint: fingerprintExploratoryV3PublicKeyReference(publicKeyRef) });
  } finally { old.fill(0); fresh?.fill(0); publicKey.fill(0); }
}
