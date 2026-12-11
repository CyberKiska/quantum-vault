import {
  compareTypedReferences,
  validateTypedReference,
} from '../digest-profile.js';
import { readArchiveState } from './archive-state.js';
import { readCeremonyResult } from './ceremony-result.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ARCHIVE_OBJECT_STATUS,
  failArchiveObject,
} from './common.js';
import { readCustodyCohort } from './custody-cohort.js';
import { readPackageSnapshot } from './package-snapshot.js';
import { readParticipantSet } from './participant-set.js';
import { readPublicDescription } from './public-description.js';
import { readRecoveryClosure } from './recovery-closure.js';
import { readRecoveryRoute } from './recovery-route.js';

export const OBJECT_BAG_MAXIMUM_RECORDS = 4_096;
export const OBJECT_BAG_MAXIMUM_OBJECT_BYTES = 1_048_576;
export const OBJECT_BAG_MAXIMUM_TOTAL_BYTES = 67_108_864;

export const ARCHIVE_OBJECT_READERS = Object.freeze({
  'archive-package-snapshot': readPackageSnapshot,
  'archive-state': readArchiveState,
  'custody-ceremony-result': readCeremonyResult,
  'custody-cohort': readCustodyCohort,
  'participant-set': readParticipantSet,
  'public-description': readPublicDescription,
  'recovery-closure': readRecoveryClosure,
  'recovery-route': readRecoveryRoute,
});

function exactRecordKeys(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = Object.keys(record).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['bytes', 'reference'])) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function snapshotRecord(record) {
  exactRecordKeys(record);
  if (!(record.bytes instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined'
      && record.bytes.buffer instanceof SharedArrayBuffer)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  if (record.bytes.byteLength > OBJECT_BAG_MAXIMUM_OBJECT_BYTES) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
  }
  let reference;
  try {
    reference = validateTypedReference(record.reference);
  } catch {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    bytes: Uint8Array.from(record.bytes),
    reference,
  });
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

export function verifyObjectBag({ digestProvider, records }) {
  if (!Array.isArray(records)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  if (records.length > OBJECT_BAG_MAXIMUM_RECORDS) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
  }
  let declaredTotal = 0n;
  for (const record of records) {
    exactRecordKeys(record);
    if (!(record.bytes instanceof Uint8Array)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    declaredTotal += BigInt(record.bytes.byteLength);
    if (declaredTotal > BigInt(OBJECT_BAG_MAXIMUM_TOTAL_BYTES)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
    }
  }

  const snapshots = records.map(snapshotRecord);
  const references = [];
  const seen = new Set();
  for (const record of snapshots) {
    const key = referenceKey(record.reference);
    if (seen.has(key)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    seen.add(key);
    const reader = ARCHIVE_OBJECT_READERS[record.reference.objectType];
    if (!reader) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
    }
    const parsed = reader({ bytes: record.bytes, digestProvider });
    if (!compareTypedReferences(parsed.reference, record.reference)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    references.push(parsed.reference);
  }

  return Object.freeze({
    bagIdentity: null,
    claimEligible: false,
    closureEstablished: false,
    conformingBytesEnabled: false,
    identified: false,
    objectCount: references.length,
    operatingProfileEstablished: false,
    operationallyEnabled: false,
    packageSnapshot: false,
    receiptTargetEligible: false,
    references: Object.freeze(references),
    status: ARCHIVE_OBJECT_STATUS,
    totalBytes: Number(declaredTotal),
    transportOnly: true,
    trustEstablished: false,
  });
}
