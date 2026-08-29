import {
  V3_DIGEST_ERROR_CODES,
  V3DigestProfileError,
  compareV3TypedReferences,
  validateV3TypedReference,
} from '../digest-profile.js';
import {
  V3_DISCLOSURE_PROFILE_IDS,
  evaluateV3DisclosureFloor,
} from '../disclosure/profiles.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
} from './common.js';
import { isExploratoryV3VerifiedQvic } from './qvic.js';

export const V3_RECOVERY_CAPSULE_MAXIMUM_COUNT = 255;

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function stateReference(recoveryIntent) {
  try {
    exactKeys(recoveryIntent, ['expectedStateRef']);
  } catch {
    failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
  }
  try {
    const reference = validateV3TypedReference(recoveryIntent.expectedStateRef);
    if (reference.objectType !== 'archive-state') failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
    return reference;
  } catch (error) {
    if (error instanceof V3DigestProfileError
      && error.code === V3_DIGEST_ERROR_CODES.INVALID_REFERENCE) {
      failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
    }
    throw error;
  }
}

function stateRecord(verified) {
  const records = verified.closure?.records;
  if (!Array.isArray(records)) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
  const states = records.filter(({ reference }) => reference?.objectType === 'archive-state');
  if (states.length !== 1) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
  return states[0];
}

function profileFor(verified) {
  if (verified.carrierKind === 'qvcs') {
    return V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  }
  if (verified.carrierKind === 'qvct') return V3_DISCLOSURE_PROFILE_IDS.transparentAudit;
  failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
}

export function aggregateExploratoryV3RecoveryCapsules({
  capsules,
  recoveryIntent,
  signal,
}) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(capsules) || capsules.length < 1) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (capsules.length > V3_RECOVERY_CAPSULE_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const snapshot = Array.from(capsules);
  if (snapshot.some((capsule) => !isExploratoryV3VerifiedQvic(capsule)
    || capsule.stage9Eligible !== true)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const expectedStateRef = stateReference(recoveryIntent);
  const anchored = [];
  for (const capsule of snapshot) {
    checkV3M2Cancellation(signal);
    const state = stateRecord(capsule);
    if (!compareV3TypedReferences(expectedStateRef, state.reference)) {
      failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
    }
    anchored.push({ capsule, profileId: profileFor(capsule), state });
  }
  const eligible = [];
  let disclosureRejectedCount = 0;
  for (const entry of anchored) {
    checkV3M2Cancellation(signal);
    const floor = evaluateV3DisclosureFloor({
      committedMinimumDisclosureProfileId: entry.state.value.minimumDisclosureProfileId,
      observedCarrierProfileId: entry.profileId,
    });
    if (!floor.shareCountingAllowedByDisclosureFloor) disclosureRejectedCount += 1;
    else eligible.push(entry.capsule);
  }
  if (eligible.length === 0) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  return disabledV3M2Result({
    anchored: true,
    disclosureFloorEvaluated: true,
    disclosureRejectedCount,
    get eligibleCapsules() { return Object.freeze(Array.from(eligible)); },
    eligibleCapsuleCount: eligible.length,
    expectedStateRef: Object.freeze({ ...expectedStateRef }),
    stage10Eligible: true,
  });
}
