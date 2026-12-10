import { V3_SUITES, admitV3Suite } from '../suite-registry.js';
import { compareV3TypedReferences } from '../digest-profile.js';
import { V3_DECODER_LIMITS } from '../format/limits.js';
import {
  V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
} from './archive-state.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledParsedObjectResult,
  decodeV3ArchiveObject,
  failV3ArchiveObject,
  requireV3ExactValue,
  requireV3Hex32,
  requireV3LowerHex,
  requireV3TypedReference,
} from './common.js';
import { V3_THRESHOLD_SLOT_SUITE_ID } from './recovery-route.js';

export const V3_ENVELOPE_PROFILE_ID = V3_SUITES.envelope.id;
export const V3_ENVELOPE_MANIFEST_SCHEMA = 'quantum-vault-envelope-manifest/v3';
export const V3_ENVELOPE_SLOT_SCHEMA = 'quantum-vault-envelope-slot/v3';
export const V3_ENVELOPE_VERSION = 3;
export const V3_SLOT_SET_PROFILE_ID = V3_SUITES.slotSet.id;
export const V3_ML_KEM_SLOT_SUITE_ID =
  V3_SUITES.mlKemSlot.id;
export const V3_ENVELOPE_MAXIMUM_SLOTS = 255;

const ENVELOPE_FIELDS = Object.freeze([
  'envelopeProfileId',
  'manifest',
  'slotSetTag',
]);
const MANIFEST_FIELDS = Object.freeze([
  'archiveId',
  'cryptoSuiteId',
  'payloadRef',
  'schema',
  'slotSetProfileId',
  'slots',
  'version',
]);
const ML_KEM_SLOT_FIELDS = Object.freeze([
  'kemCiphertext',
  'recipientAcceptanceKeyRef',
  'recipientKeyRef',
  'schema',
  'slotId',
  'slotKind',
  'slotSuiteId',
  'version',
  'wrappedDEK',
]);
const THRESHOLD_SLOT_FIELDS = Object.freeze([
  'recoveryRouteRef',
  'schema',
  'slotId',
  'slotKind',
  'slotSuiteId',
  'version',
  'wrappedDEK',
]);

function requireExactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function referenceKey(reference) {
  return `${reference.objectType}:${reference.digestValue}`;
}

function validateCommonSlot(slot, expectedFields) {
  requireExactKeys(slot, expectedFields);
  if (admitV3Suite('slot', slot.slotSuiteId, 'open')) failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  requireV3ExactValue(
    slot.schema,
    V3_ENVELOPE_SLOT_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    slot.version,
    V3_ENVELOPE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3Hex32(slot.slotId);
  requireV3LowerHex(slot.wrappedDEK, 40);
}

function validateSlots(slots) {
  if (!Array.isArray(slots)
    || slots.length < 1
    || slots.length > V3_ENVELOPE_MAXIMUM_SLOTS) {
    failV3ArchiveObject(slots?.length > V3_ENVELOPE_MAXIMUM_SLOTS
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  let previousSlotId = null;
  let mlKemCount = 0;
  let thresholdCount = 0;
  const recipientKeys = new Set();
  const recoveryRoutes = new Set();
  const acceptanceKeys = new Set();

  for (const slot of slots) {
    if (slot?.slotKind === 'ml-kem-recipient') {
      validateCommonSlot(slot, ML_KEM_SLOT_FIELDS);
      requireV3ExactValue(
        slot.slotSuiteId,
        V3_ML_KEM_SLOT_SUITE_ID,
        V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
      );
      requireV3LowerHex(slot.kemCiphertext, 1_568);
      const recipientKeyRef = requireV3TypedReference(slot.recipientKeyRef, 'public-key');
      const acceptanceKeyRef = requireV3TypedReference(
        slot.recipientAcceptanceKeyRef,
        'public-key',
      );
      if (compareV3TypedReferences(recipientKeyRef, acceptanceKeyRef)) {
        failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      const recipientKey = referenceKey(recipientKeyRef);
      if (recipientKeys.has(recipientKey)) {
        failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      recipientKeys.add(recipientKey);
      acceptanceKeys.add(referenceKey(acceptanceKeyRef));
      mlKemCount += 1;
    } else if (slot?.slotKind === 'threshold-recovery') {
      validateCommonSlot(slot, THRESHOLD_SLOT_FIELDS);
      requireV3ExactValue(
        slot.slotSuiteId,
        V3_THRESHOLD_SLOT_SUITE_ID,
        V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
      );
      const routeRef = requireV3TypedReference(slot.recoveryRouteRef, 'recovery-route');
      const routeKey = referenceKey(routeRef);
      if (recoveryRoutes.has(routeKey)) {
        failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      recoveryRoutes.add(routeKey);
      thresholdCount += 1;
    } else {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
    }
    if (previousSlotId !== null && slot.slotId <= previousSlotId) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousSlotId = slot.slotId;
  }

  return Object.freeze({
    acceptanceKeyCount: acceptanceKeys.size,
    mlKemSlotCount: mlKemCount,
    thresholdSlotCount: thresholdCount,
  });
}

export function readExploratoryV3EnvelopeDocument({ bytes }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: V3_ENVELOPE_MAXIMUM_SLOTS,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 5,
    maximumObjectMembers: ML_KEM_SLOT_FIELDS.length,
    maximumStringUtf8Bytes: 3_136,
    requiredFields: ENVELOPE_FIELDS,
  });
  const envelope = decoded.value;
  requireV3ExactValue(
    envelope.envelopeProfileId,
    V3_ENVELOPE_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3LowerHex(envelope.slotSetTag, 32);
  requireExactKeys(envelope.manifest, MANIFEST_FIELDS);
  requireV3ExactValue(
    envelope.manifest.schema,
    V3_ENVELOPE_MANIFEST_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    envelope.manifest.version,
    V3_ENVELOPE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    envelope.manifest.cryptoSuiteId,
    V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
  );
  requireV3ExactValue(
    envelope.manifest.slotSetProfileId,
    V3_SLOT_SET_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Hex32(envelope.manifest.archiveId);
  requireV3TypedReference(envelope.manifest.payloadRef, 'immutable-payload');
  const slotCounts = validateSlots(envelope.manifest.slots);

  return createV3DisabledParsedObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      ...slotCounts,
      authorityEstablished: false,
      recipientKeyPossessionEstablished: false,
      slotCount: envelope.manifest.slots.length,
      slotSetTagVerified: false,
      unwrapEnabled: false,
    },
    metrics: decoded.metrics,
    value: envelope,
  });
}
