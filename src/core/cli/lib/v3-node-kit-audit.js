import { V3_ARCHIVE_STATE_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID } from '../../crypto/v3/archive-objects/archive-state.js';
import { compareV3TypedReferences } from '../../crypto/v3/digest-profile.js';
import { readExploratoryV3QvctStructure, V3_QVCT_HEADER_BYTES } from '../../crypto/v3/m2/qvct.js';
import { disposeExploratoryV3VerifiedQvic, verifyExploratoryV3Qvic } from '../../crypto/v3/m2/qvic.js';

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

// Inputs by position and cohorts by ordinal of first appearance: the report names no archive, cohort or path.
export async function auditExploratoryV3Kit({ count, read, recoveryIntent, digestProvider, signal }) {
  if (!Number.isSafeInteger(count) || count < 1 || count > V3_KIT_AUDIT_MAXIMUM_INPUTS) throw new TypeError('audit input count');
  const inputs = [], cohorts = [], byKey = new Map();
  for (let position = 0; position < count; position++) {
    let bytes;
    try { bytes = read(position); } catch (error) {
      if (signal?.aborted) throw error;
      inputs.push({ status: 'unreadable' });
      continue;
    }
    let audited;
    try { audited = await auditExploratoryV3Capsule({ bytes, recoveryIntent, digestProvider, signal }); } finally { bytes.fill(0); }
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
