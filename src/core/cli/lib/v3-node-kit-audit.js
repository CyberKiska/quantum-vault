import { V3_ARCHIVE_STATE_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID } from '../../crypto/v3/archive-objects/archive-state.js';
import { compareV3TypedReferences } from '../../crypto/v3/digest-profile.js';
import { openExploratoryV3QvctSource, readExploratoryV3QvctStructure, V3_QVCT_HEADER_BYTES } from '../../crypto/v3/m2/qvct.js';
import { disposeExploratoryV3VerifiedQvic, verifyExploratoryV3Qvic } from '../../crypto/v3/m2/qvic.js';

import { defineExploratoryV3ImmutableByteSource, readExploratoryV3ByteSource,
  createExploratoryV3VerifiedSnapshotByteSource } from '../../crypto/v3/m2/byte-source.js';
import { checkV3M2Cancellation, V3_M2_ERROR_CODES } from '../../crypto/v3/m2/common.js';
import { withV3HeldCapsuleFiles } from './v3-node-kit-inputs.js';

export const V3_KIT_AUDIT_MAXIMUM_INPUTS = 16;

const magic = (bytes) => String.fromCharCode(...bytes.subarray(0, 4));

// One file, without a key: a transparent capsule is authenticated against its own closure and cohort root
// (and, for an inventory, its listed leaf hashes). Nothing is opened, combined or recovered.
export async function auditExploratoryV3Capsule({ bytes, recoveryIntent, digestProvider, signal }) {
  if (magic(bytes) === 'QVCS') return { status: 'sealed' };
  let verified;
  try {
    if (magic(bytes) !== 'QVCT') return { status: 'invalid' };
    readExploratoryV3QvctStructure({ bytes, signal });
    verified = await verifyExploratoryV3Qvic({ bytes: Uint8Array.from(bytes.subarray(V3_QVCT_HEADER_BYTES)), digestProvider, signal });
  } catch (error) {
    if (signal?.aborted) throw error;
    return { status: 'invalid' };
  }
  return membership(verified, recoveryIntent);
}

function membership(verified, recoveryIntent) {
  try {
    const record = (type) => verified.closure.records.find((entry) => entry.reference.objectType === type);
    const cohort = record('custody-cohort'), profileId = record('archive-state').value.archiveStateProfileId;
    return {
      status: 'authentic',
      cohortKey: cohort.reference.digestValue,
      capsuleIndex: verified.capsule.descriptor.capsuleIndex,
      capsules: cohort.value.shareCount,
      threshold: cohort.value.shareThreshold,
      listed: profileId === V3_PERSONAL_INVENTORY_PROFILE_ID,
      // The pin's absent profile names the ordinary state, as in recovery.
      pinned: recoveryIntent ? compareV3TypedReferences(cohort.reference, recoveryIntent.expectedCohortRef)
        && (recoveryIntent.expectedArchiveStateProfileId ?? V3_ARCHIVE_STATE_PROFILE_ID) === profileId : null,
    };
  } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
}

async function auditLargeFile(file, digestProvider, recoveryIntent, signal) {
  checkV3M2Cancellation(signal);
  if (!file) return { status: 'unreadable' };
  if (file.size < 4) return { status: 'invalid' };
  const source = defineExploratoryV3ImmutableByteSource({ byteLength: file.size, read: file.range });
  try {
    const prefix = await readExploratoryV3ByteSource({ source, offset: 0n, length: 4, signal });
    let kind;
    try { kind = magic(prefix); } finally { prefix.fill(0); }
    if (kind === 'QVCS') return { status: 'sealed' };
    if (kind !== 'QVCT') return { status: 'invalid' };
    const resourceProfile = 'large';
    const snapshot = await createExploratoryV3VerifiedSnapshotByteSource({ source, resourceProfile, digestProvider, signal });
    const { verifiedCapsule } = await openExploratoryV3QvctSource({ source: snapshot.source, resourceProfile, digestProvider, signal });
    return membership(verifiedCapsule, recoveryIntent);
  } catch (error) {
    if (signal?.aborted) throw error;
    return { status: error.code === V3_M2_ERROR_CODES.STAGING_FAILED ? 'unreadable' : 'invalid' };
  }
}

export function auditExploratoryV3LargeKit({ adapter, paths, makeDigestProvider, recoveryIntent, signal }) {
  return withV3HeldCapsuleFiles({ adapter, paths, resourceProfile: 'large', maximumInputs: V3_KIT_AUDIT_MAXIMUM_INPUTS, signal },
    async (files) => {
      const digestProvider = await makeDigestProvider();
      return auditPositions(files.length, recoveryIntent, index => auditLargeFile(files[index], digestProvider, recoveryIntent, signal));
    });
}

// Inputs by position and cohorts by ordinal of first appearance: the report names no archive, cohort or path.
export async function auditExploratoryV3Kit({ count, read, recoveryIntent, digestProvider, signal }) {
  if (!Number.isSafeInteger(count) || count < 1 || count > V3_KIT_AUDIT_MAXIMUM_INPUTS) throw new TypeError('audit input count');
  return auditPositions(count, recoveryIntent, async (position) => {
    let bytes;
    try { bytes = read(position); } catch (error) {
      if (signal?.aborted) throw error;
      return { status: 'unreadable' };
    }
    try { return await auditExploratoryV3Capsule({ bytes, recoveryIntent, digestProvider, signal }); } finally { bytes.fill(0); }
  });
}

async function auditPositions(count, recoveryIntent, audit) {
  const inputs = [], cohorts = [], byKey = new Map();
  for (let position = 0; position < count; position++) {
    const audited = await audit(position);
    if (audited.status !== 'authentic') { inputs.push({ status: audited.status }); continue; }
    let group = byKey.get(audited.cohortKey);
    if (!group) {
      group = { cohort: cohorts.length, pinned: audited.pinned, capsules: audited.capsules, threshold: audited.threshold,
        inventory: audited.listed ? 'listed' : 'absent', seen: new Map() };
      byKey.set(audited.cohortKey, group);
      cohorts.push(group);
    }
    group.seen.set(audited.capsuleIndex, (group.seen.get(audited.capsuleIndex) ?? 0) + 1);
    inputs.push({ status: 'authentic', cohort: group.cohort, capsuleIndex: audited.capsuleIndex });
  }
  return {
    inputs,
    cohorts: cohorts.map(({ seen, ...group }) => {
      const indices = Array.from({ length: group.capsules }, (_, index) => index);
      const present = indices.filter((index) => seen.has(index));
      return { ...group, present, missing: indices.filter((index) => !seen.has(index)),
        repeated: present.filter((index) => seen.get(index) > 1), thresholdMet: present.length >= group.threshold };
    }),
    pinMatched: recoveryIntent ? cohorts.some((group) => group.pinned) : null,
  };
}
