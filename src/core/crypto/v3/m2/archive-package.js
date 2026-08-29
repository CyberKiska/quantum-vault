import { compareV3TypedReferences } from '../digest-profile.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  createExploratoryV3Qvcs,
  createExploratoryV3QvcsCreationTransaction,
} from './qvcs.js';
import { writeExploratoryV3Qvct } from './qvct.js';
import { verifyExploratoryV3Qvic } from './qvic.js';

export const V3_PERSONAL_ARCHIVE_PACKAGE_MAXIMUM_CAPSULES = 255;

function sameReference(left, right) {
  try { return compareV3TypedReferences(left, right); } catch { return false; }
}

export async function createExploratoryV3PersonalArchivePackage({
  authorizeCreation,
  carrierKind,
  digestProvider,
  innerCapsuleBytes: capsuleInputs,
  operations,
  sealedRecipients = [],
  signal,
}) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(capsuleInputs) || capsuleInputs.length < 1
    || capsuleInputs.length > V3_PERSONAL_ARCHIVE_PACKAGE_MAXIMUM_CAPSULES
    || !['qvct', 'qvcs'].includes(carrierKind)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (carrierKind === 'qvcs' && (typeof authorizeCreation !== 'function'
    || !Array.isArray(sealedRecipients)
    || sealedRecipients.length !== capsuleInputs.length)) {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  const snapshots = capsuleInputs.map((bytes) => Uint8Array.from(requireUnsharedBytes(bytes)));
  try {
    const verified = [];
    for (const bytes of snapshots) {
      checkV3M2Cancellation(signal);
      verified.push(await verifyExploratoryV3Qvic({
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
        failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
      }
    }
    const orderedBytes = verified.map(({ capsule }) => snapshots.find((bytes) => (
      new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(8, false)
        === capsule.descriptorBytes.byteLength
      && bytes.subarray(32, 32 + capsule.descriptorBytes.byteLength)
        .every((byte, index) => byte === capsule.descriptorBytes[index])
    )));
    if (orderedBytes.some((bytes) => bytes === undefined)) {
      failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    }
    const carriers = [];
    if (carrierKind === 'qvct') {
      for (const bytes of orderedBytes) {
        carriers.push((await writeExploratoryV3Qvct({
          innerCapsuleBytes: bytes, digestProvider, signal,
        })).bytes);
      }
    } else {
      const transaction = createExploratoryV3QvcsCreationTransaction();
      for (let index = 0; index < orderedBytes.length; index += 1) {
        const recipient = sealedRecipients[index];
        carriers.push((await createExploratoryV3Qvcs({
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
    return disabledV3M2Result({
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
