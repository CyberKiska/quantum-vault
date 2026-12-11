import { ARCHIVE_STATE_PROFILE_ID, PERSONAL_INVENTORY_PROFILE_ID } from '../../crypto/archive-objects/archive-state.js';
import { compareTypedReferences } from '../../crypto/digest-profile.js';
import { openQvctSource, readQvctStructure, QVCT_HEADER_BYTES } from '../../crypto/qvct.js';
import { disposeVerifiedQvic, verifyQvic } from '../../crypto/qvic.js';

import { defineImmutableByteSource, readByteSource,
  createVerifiedSnapshotByteSource } from '../../crypto/byte-source.js';
import { checkCancellation, ERROR_CODES } from '../../crypto/common.js';
import { withHeldCapsuleFiles } from './node-kit-inputs.js';

export const KIT_AUDIT_MAXIMUM_INPUTS = 16;

const magic = (bytes) => String.fromCharCode(...bytes.subarray(0, 4));

// One file, without a key: a transparent capsule is authenticated against its own closure and cohort root
// (and, for an inventory, its listed leaf hashes). Nothing is opened, combined or recovered.
export async function auditCapsule({ bytes, recoveryIntent, digestProvider, signal }) {
  if (magic(bytes) === 'QVCS') return { status: 'sealed' };
  let verified;
  try {
    if (magic(bytes) !== 'QVCT') return { status: 'invalid' };
    readQvctStructure({ bytes, signal });
    verified = await verifyQvic({ bytes: Uint8Array.from(bytes.subarray(QVCT_HEADER_BYTES)), digestProvider, signal });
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
      listed: profileId === PERSONAL_INVENTORY_PROFILE_ID,
      // The pin's absent profile names the ordinary state, as in recovery.
      pinned: recoveryIntent ? compareTypedReferences(cohort.reference, recoveryIntent.expectedCohortRef)
        && (recoveryIntent.expectedArchiveStateProfileId ?? ARCHIVE_STATE_PROFILE_ID) === profileId : null,
    };
  } finally { disposeVerifiedQvic({ verifiedCapsule: verified }); }
}

async function auditLargeFile(file, digestProvider, recoveryIntent, signal) {
  checkCancellation(signal);
  if (!file) return { status: 'unreadable' };
  if (file.size < 4) return { status: 'invalid' };
  const source = defineImmutableByteSource({ byteLength: file.size, read: file.range });
  try {
    const prefix = await readByteSource({ source, offset: 0n, length: 4, signal });
    let kind;
    try { kind = magic(prefix); } finally { prefix.fill(0); }
    if (kind === 'QVCS') return { status: 'sealed' };
    if (kind !== 'QVCT') return { status: 'invalid' };
    const resourceProfile = 'large';
    const snapshot = await createVerifiedSnapshotByteSource({ source, resourceProfile, digestProvider, signal });
    const { verifiedCapsule } = await openQvctSource({ source: snapshot.source, resourceProfile, digestProvider, signal });
    return membership(verifiedCapsule, recoveryIntent);
  } catch (error) {
    if (signal?.aborted) throw error;
    return { status: error.code === ERROR_CODES.STAGING_FAILED ? 'unreadable' : 'invalid' };
  }
}

export function auditLargeKit({ adapter, paths, makeDigestProvider, recoveryIntent, signal }) {
  return withHeldCapsuleFiles({ adapter, paths, resourceProfile: 'large', maximumInputs: KIT_AUDIT_MAXIMUM_INPUTS, signal },
    async (files) => {
      const digestProvider = await makeDigestProvider();
      return auditPositions(files.length, recoveryIntent, index => auditLargeFile(files[index], digestProvider, recoveryIntent, signal));
    });
}

// Inputs by position and cohorts by ordinal of first appearance: the report names no archive, cohort or path.
export async function auditKit({ count, read, recoveryIntent, digestProvider, signal }) {
  if (!Number.isSafeInteger(count) || count < 1 || count > KIT_AUDIT_MAXIMUM_INPUTS) throw new TypeError('audit input count');
  return auditPositions(count, recoveryIntent, async (position) => {
    let bytes;
    try { bytes = read(position); } catch (error) {
      if (signal?.aborted) throw error;
      return { status: 'unreadable' };
    }
    try { return await auditCapsule({ bytes, recoveryIntent, digestProvider, signal }); } finally { bytes.fill(0); }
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
