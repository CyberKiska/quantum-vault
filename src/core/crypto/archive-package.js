import { compareTypedReferences } from './digest-profile.js';
import {
  ERROR_CODES,
  checkCancellation,
  disabledResult,
  failQv,
  requireUnsharedBytes,
} from './common.js';
import {
  createQvcs,
  createQvcsCreationTransaction,
} from './qvcs.js';
import { writeQvct } from './qvct.js';
import { verifyQvic } from './qvic.js';

export const PERSONAL_ARCHIVE_PACKAGE_MAXIMUM_CAPSULES = 255;

function sameReference(left, right) {
  try { return compareTypedReferences(left, right); } catch { return false; }
}

export async function createPersonalArchivePackage({
  authorizeCreation,
  carrierKind,
  digestProvider,
  innerCapsuleBytes: capsuleInputs,
  operations,
  sealedRecipients = [],
  signal,
}) {
  checkCancellation(signal);
  if (!Array.isArray(capsuleInputs) || capsuleInputs.length < 1
    || capsuleInputs.length > PERSONAL_ARCHIVE_PACKAGE_MAXIMUM_CAPSULES
    || !['qvct', 'qvcs'].includes(carrierKind)) failQv(ERROR_CODES.FORMAT_INVALID);
  if (carrierKind === 'qvcs' && (typeof authorizeCreation !== 'function'
    || !Array.isArray(sealedRecipients)
    || sealedRecipients.length !== capsuleInputs.length)) {
    failQv(ERROR_CODES.POLICY_INELIGIBLE);
  }
  const snapshots = capsuleInputs.map((bytes) => Uint8Array.from(requireUnsharedBytes(bytes)));
  try {
    const verified = [];
    for (const bytes of snapshots) {
      checkCancellation(signal);
      verified.push(await verifyQvic({
        bytes, carrierKind: 'qvct', digestProvider, signal,
      }));
    }
    verified.sort((left, right) => left.capsule.descriptor.capsuleIndex
      - right.capsule.descriptor.capsuleIndex);
    const first = verified[0].capsule.descriptor;
    for (let index = 0; index < verified.length; index += 1) {
      const descriptor = verified[index].capsule.descriptor;
      if (descriptor.capsuleIndex !== index
        || descriptor.merkleLeaf.holderKind !== 'personal'
        || descriptor.merkleLeaf.participantSetRef !== null
        || descriptor.merkleLeaf.participantId !== null
        || descriptor.merkleLeaf.participantAuthenticationKeyRef !== null
        || !sameReference(descriptor.closureRef, first.closureRef)
        || !sameReference(descriptor.packageSnapshotRef, first.packageSnapshotRef)
        || !sameReference(descriptor.cohortRef, first.cohortRef)
        || !sameReference(descriptor.recoveryRouteRef, first.recoveryRouteRef)) {
        failQv(ERROR_CODES.CONTEXT_MISMATCH);
      }
    }
    const orderedBytes = verified.map(({ capsule }) => snapshots.find((bytes) => (
      new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(8, false)
        === capsule.descriptorBytes.byteLength
      && bytes.subarray(32, 32 + capsule.descriptorBytes.byteLength)
        .every((byte, index) => byte === capsule.descriptorBytes[index])
    )));
    if (orderedBytes.some((bytes) => bytes === undefined)) {
      failQv(ERROR_CODES.CONTEXT_MISMATCH);
    }
    const carriers = [];
    if (carrierKind === 'qvct') {
      for (const bytes of orderedBytes) {
        carriers.push((await writeQvct({
          innerCapsuleBytes: bytes, digestProvider, signal,
        })).bytes);
      }
    } else {
      const transaction = createQvcsCreationTransaction();
      for (let index = 0; index < orderedBytes.length; index += 1) {
        const recipient = sealedRecipients[index];
        carriers.push((await createQvcs({
          authorizeCreation,
          creationTransaction: transaction,
          digestProvider,
          innerCapsuleBytes: orderedBytes[index],
          operations,
          participantBindingKind: 0,
          participantId: new Uint8Array(32),
          participantSetReferenceDigest: new Uint8Array(64),
          recipientPublicKey: recipient?.recipientPublicKey,
          recipientPublicKeyRef: recipient?.recipientPublicKeyRef,
          signal,
        })).bytes);
      }
    }
    return disabledResult({
      carrierKind,
      capsuleCount: carriers.length,
      cohortRef: Object.freeze({ ...first.cohortRef }),
      get carriers() { return Object.freeze(carriers.map((bytes) => Uint8Array.from(bytes))); },
      packageSnapshotRef: Object.freeze({ ...first.packageSnapshotRef }),
      selfChecked: true,
    });
  } finally {
    for (const bytes of snapshots) bytes.fill(0);
  }
}
