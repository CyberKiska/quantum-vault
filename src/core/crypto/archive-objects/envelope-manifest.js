import { SUITES, admitSuite } from '../suite-registry.js';
import { compareTypedReferences } from '../digest-profile.js';
import { DECODER_LIMITS } from '../format/limits.js';
import {
  ARCHIVE_STATE_CRYPTO_SUITE_ID,
} from './archive-state.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledParsedObjectResult,
  decodeArchiveObject,
  failArchiveObject,
  requireExactValue,
  requireHex32,
  requireLowerHex,
  requireTypedReference,
} from './common.js';
import { THRESHOLD_SLOT_SUITE_ID } from './recovery-route.js';

export const ENVELOPE_PROFILE_ID = SUITES.envelope.id;
export const ENVELOPE_MANIFEST_SCHEMA = 'quantum-vault-envelope-manifest/v3';
export const ENVELOPE_SLOT_SCHEMA = 'quantum-vault-envelope-slot/v3';
export const ENVELOPE_VERSION = 3;
export const SLOT_SET_PROFILE_ID = SUITES.slotSet.id;
export const ML_KEM_SLOT_SUITE_ID =
  SUITES.mlKemSlot.id;
export const ENVELOPE_MAXIMUM_SLOTS = 255;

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
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function referenceKey(reference) {
  return `${reference.objectType}:${reference.digestValue}`;
}

function validateCommonSlot(slot, expectedFields) {
  requireExactKeys(slot, expectedFields);
  if (admitSuite('slot', slot.slotSuiteId, 'open')) failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  requireExactValue(
    slot.schema,
    ENVELOPE_SLOT_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    slot.version,
    ENVELOPE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireHex32(slot.slotId);
  requireLowerHex(slot.wrappedDEK, 40);
}

function validateSlots(slots) {
  if (!Array.isArray(slots)
    || slots.length < 1
    || slots.length > ENVELOPE_MAXIMUM_SLOTS) {
    failArchiveObject(slots?.length > ENVELOPE_MAXIMUM_SLOTS
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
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
      requireExactValue(
        slot.slotSuiteId,
        ML_KEM_SLOT_SUITE_ID,
        ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
      );
      requireLowerHex(slot.kemCiphertext, 1_568);
      const recipientKeyRef = requireTypedReference(slot.recipientKeyRef, 'public-key');
      const acceptanceKeyRef = requireTypedReference(
        slot.recipientAcceptanceKeyRef,
        'public-key',
      );
      if (compareTypedReferences(recipientKeyRef, acceptanceKeyRef)) {
        failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      const recipientKey = referenceKey(recipientKeyRef);
      if (recipientKeys.has(recipientKey)) {
        failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      recipientKeys.add(recipientKey);
      acceptanceKeys.add(referenceKey(acceptanceKeyRef));
      mlKemCount += 1;
    } else if (slot?.slotKind === 'threshold-recovery') {
      validateCommonSlot(slot, THRESHOLD_SLOT_FIELDS);
      requireExactValue(
        slot.slotSuiteId,
        THRESHOLD_SLOT_SUITE_ID,
        ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
      );
      const routeRef = requireTypedReference(slot.recoveryRouteRef, 'recovery-route');
      const routeKey = referenceKey(routeRef);
      if (recoveryRoutes.has(routeKey)) {
        failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
      }
      recoveryRoutes.add(routeKey);
      thresholdCount += 1;
    } else {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
    }
    if (previousSlotId !== null && slot.slotId <= previousSlotId) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousSlotId = slot.slotId;
  }

  return Object.freeze({
    acceptanceKeyCount: acceptanceKeys.size,
    mlKemSlotCount: mlKemCount,
    thresholdSlotCount: thresholdCount,
  });
}

export function readEnvelopeDocument({ bytes }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: ENVELOPE_MAXIMUM_SLOTS,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 5,
    maximumObjectMembers: ML_KEM_SLOT_FIELDS.length,
    maximumStringUtf8Bytes: 3_136,
    requiredFields: ENVELOPE_FIELDS,
  });
  const envelope = decoded.value;
  requireExactValue(
    envelope.envelopeProfileId,
    ENVELOPE_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireLowerHex(envelope.slotSetTag, 32);
  requireExactKeys(envelope.manifest, MANIFEST_FIELDS);
  requireExactValue(
    envelope.manifest.schema,
    ENVELOPE_MANIFEST_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    envelope.manifest.version,
    ENVELOPE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    envelope.manifest.cryptoSuiteId,
    ARCHIVE_STATE_CRYPTO_SUITE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE,
  );
  requireExactValue(
    envelope.manifest.slotSetProfileId,
    SLOT_SET_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireHex32(envelope.manifest.archiveId);
  requireTypedReference(envelope.manifest.payloadRef, 'immutable-payload');
  const slotCounts = validateSlots(envelope.manifest.slots);

  return createDisabledParsedObjectResult({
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
