import { PINNED_ARCHIVE_PROFILES } from './archive-objects/archive-state.js';
import { canonicalizeJsonToBytes } from './manifest/jcs.js';
import { compareTypedReferences, validateTypedReference } from './digest-profile.js';
import { decodeCanonicalJson } from './format/canonical-json.js';
import {
  checkCancellation, failQv, requireUnsharedBytes, ERROR_CODES,
} from './common.js';

export const RECOVERY_INTENT_MAXIMUM_BYTES = 4_096;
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
export function snapshotRecoveryIntent(input) {
  if (SNAPSHOTS.has(input)) return input;
  try {
    const explicitProfile = Object.hasOwn(input, 'expectedArchiveStateProfileId');
    const value = dataObject(input, explicitProfile ? ['expectedArchiveStateProfileId', 'expectedCohortRef'] : ['expectedCohortRef']);
    if (explicitProfile && !PINNED_ARCHIVE_PROFILES.includes(value.expectedArchiveStateProfileId)) throw new TypeError();
    const reference = validateTypedReference(dataObject(value.expectedCohortRef,
      ['digestAlgorithm', 'digestValue', 'objectType']));
    if (reference.objectType !== 'custody-cohort') throw new TypeError();
    const snapshot = Object.freeze({ ...value, expectedCohortRef: reference });
    SNAPSHOTS.add(snapshot);
    return snapshot;
  } catch { failQv(ERROR_CODES.UNANCHORED); }
}

export function importRecoveryIntent(bytes, { signal } = {}) {
  checkCancellation(signal);
  let snapshot;
  try {
    requireUnsharedBytes(bytes);
    // Bound the complete portable input before copying, decoding, or parsing it.
    if (bytes.byteLength > RECOVERY_INTENT_MAXIMUM_BYTES) throw new TypeError();
    const { value } = decodeCanonicalJson(Uint8Array.from(bytes), {
      maximumBytes: RECOVERY_INTENT_MAXIMUM_BYTES,
    });
    snapshot = snapshotRecoveryIntent(value);
  } catch { failQv(ERROR_CODES.UNANCHORED); }
  checkCancellation(signal);
  return snapshot;
}

export function exportRecoveryIntent(input, { signal } = {}) {
  checkCancellation(signal);
  const snapshot = snapshotRecoveryIntent(input);
  const bytes = canonicalizeJsonToBytes(snapshot);
  const imported = importRecoveryIntent(bytes, { signal });
  if (imported.expectedArchiveStateProfileId !== snapshot.expectedArchiveStateProfileId
    || !compareTypedReferences(imported.expectedCohortRef, snapshot.expectedCohortRef)) {
    failQv(ERROR_CODES.UNANCHORED);
  }
  return bytes;
}
