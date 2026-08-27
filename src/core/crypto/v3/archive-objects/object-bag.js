import {
  compareV3TypedReferences,
  validateV3TypedReference,
} from '../digest-profile.js';
import { readExploratoryV3ArchiveState } from './archive-state.js';
import { readExploratoryV3CeremonyResult } from './ceremony-result.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3_ARCHIVE_OBJECT_STATUS,
  failV3ArchiveObject,
} from './common.js';
import { readExploratoryV3CustodyCohort } from './custody-cohort.js';
import { readExploratoryV3PackageSnapshot } from './package-snapshot.js';
import { readExploratoryV3ParticipantSet } from './participant-set.js';
import { readExploratoryV3PublicDescription } from './public-description.js';
import { readExploratoryV3RecoveryClosure } from './recovery-closure.js';
import { readExploratoryV3RecoveryRoute } from './recovery-route.js';

export const V3_OBJECT_BAG_MAXIMUM_RECORDS = 4_096;
export const V3_OBJECT_BAG_MAXIMUM_OBJECT_BYTES = 1_048_576;
export const V3_OBJECT_BAG_MAXIMUM_TOTAL_BYTES = 67_108_864;

export const V3_ARCHIVE_OBJECT_READERS = Object.freeze({
  'archive-package-snapshot': readExploratoryV3PackageSnapshot,
  'archive-state': readExploratoryV3ArchiveState,
  'custody-ceremony-result': readExploratoryV3CeremonyResult,
  'custody-cohort': readExploratoryV3CustodyCohort,
  'participant-set': readExploratoryV3ParticipantSet,
  'public-description': readExploratoryV3PublicDescription,
  'recovery-closure': readExploratoryV3RecoveryClosure,
  'recovery-route': readExploratoryV3RecoveryRoute,
});

function exactRecordKeys(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = Object.keys(record).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['bytes', 'reference'])) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function snapshotRecord(record) {
  exactRecordKeys(record);
  if (!(record.bytes instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined'
      && record.bytes.buffer instanceof SharedArrayBuffer)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  if (record.bytes.byteLength > V3_OBJECT_BAG_MAXIMUM_OBJECT_BYTES) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
  }
  let reference;
  try {
    reference = validateV3TypedReference(record.reference);
  } catch {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    bytes: Uint8Array.from(record.bytes),
    reference,
  });
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

export function verifyExploratoryV3ObjectBag({ digestProvider, records }) {
  if (!Array.isArray(records)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  if (records.length > V3_OBJECT_BAG_MAXIMUM_RECORDS) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
  }
  let declaredTotal = 0n;
  for (const record of records) {
    exactRecordKeys(record);
    if (!(record.bytes instanceof Uint8Array)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    declaredTotal += BigInt(record.bytes.byteLength);
    if (declaredTotal > BigInt(V3_OBJECT_BAG_MAXIMUM_TOTAL_BYTES)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
    }
  }

  const snapshots = records.map(snapshotRecord);
  const references = [];
  const seen = new Set();
  for (const record of snapshots) {
    const key = referenceKey(record.reference);
    if (seen.has(key)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    seen.add(key);
    const reader = V3_ARCHIVE_OBJECT_READERS[record.reference.objectType];
    if (!reader) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
    }
    const parsed = reader({ bytes: record.bytes, digestProvider });
    if (!compareV3TypedReferences(parsed.reference, record.reference)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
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
    status: V3_ARCHIVE_OBJECT_STATUS,
    totalBytes: Number(declaredTotal),
    transportOnly: true,
    trustEstablished: false,
  });
}
