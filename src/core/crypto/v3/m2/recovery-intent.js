import { V3_PINNED_TRANSPARENT_PROFILES } from '../archive-objects/archive-state.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../digest-profile.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';
import {
  checkV3M2Cancellation, failV3M2, requireUnsharedBytes, V3_M2_ERROR_CODES,
} from './common.js';

export const V3_RECOVERY_INTENT_MAXIMUM_BYTES = 4_096;
const SNAPSHOTS = new WeakSet();

function dataObject(value, keys) {
  if (!value || typeof value !== 'object'
    || ![null, Object.prototype].includes(Object.getPrototypeOf(value))) throw new TypeError();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== keys.length
    || keys.some((key) => !Object.hasOwn(descriptors, key)
      || !Object.hasOwn(descriptors[key], 'value') || !descriptors[key].enumerable)) {
    throw new TypeError();
  }
  return Object.fromEntries(keys.map((key) => [key, descriptors[key].value]));
}

// This copies local input, never a reference discovered in a recovery candidate.
// Independent retention is a caller responsibility; parsing cannot establish its history.
export function snapshotExploratoryV3RecoveryIntent(input) {
  if (SNAPSHOTS.has(input)) return input;
  try {
    const explicitProfile = Object.hasOwn(input, 'expectedArchiveStateProfileId');
    const value = dataObject(input, explicitProfile ? ['expectedArchiveStateProfileId', 'expectedCohortRef'] : ['expectedCohortRef']);
    if (explicitProfile && !V3_PINNED_TRANSPARENT_PROFILES.includes(value.expectedArchiveStateProfileId)) throw new TypeError();
    const reference = validateV3TypedReference(dataObject(value.expectedCohortRef,
      ['digestAlgorithm', 'digestValue', 'objectType']));
    if (reference.objectType !== 'custody-cohort') throw new TypeError();
    const snapshot = Object.freeze({ ...value, expectedCohortRef: reference });
    SNAPSHOTS.add(snapshot);
    return snapshot;
  } catch { failV3M2(V3_M2_ERROR_CODES.UNANCHORED); }
}

export function importExploratoryV3RecoveryIntent(bytes, { signal } = {}) {
  checkV3M2Cancellation(signal);
  let snapshot;
  try {
    requireUnsharedBytes(bytes);
    // Bound the complete portable input before copying, decoding, or parsing it.
    if (bytes.byteLength > V3_RECOVERY_INTENT_MAXIMUM_BYTES) throw new TypeError();
    const { value } = decodeV3CanonicalJson(Uint8Array.from(bytes), {
      maximumBytes: V3_RECOVERY_INTENT_MAXIMUM_BYTES,
    });
    snapshot = snapshotExploratoryV3RecoveryIntent(value);
  } catch { failV3M2(V3_M2_ERROR_CODES.UNANCHORED); }
  checkV3M2Cancellation(signal);
  return snapshot;
}

export function exportExploratoryV3RecoveryIntent(input, { signal } = {}) {
  checkV3M2Cancellation(signal);
  const snapshot = snapshotExploratoryV3RecoveryIntent(input);
  const bytes = canonicalizeJsonToBytes(snapshot);
  const imported = importExploratoryV3RecoveryIntent(bytes, { signal });
  if (imported.expectedArchiveStateProfileId !== snapshot.expectedArchiveStateProfileId
    || !compareV3TypedReferences(imported.expectedCohortRef, snapshot.expectedCohortRef)) {
    failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
  }
  return bytes;
}
