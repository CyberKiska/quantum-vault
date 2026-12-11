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
import { readEnvelopeDocument } from './envelope-manifest.js';
import { readParticipantSet } from './participant-set.js';
import { readRecoveryRoute } from './recovery-route.js';

const CEREMONY_TO_COHORT_FIELDS = Object.freeze([
  'archiveId',
  'custodySchemeId',
  'distributionNonce',
  'fragmentCount',
  'fragmentProfileId',
  'fragmentRecoveryCount',
  'indexProfileId',
  'outputCardinality',
  'recoveryRouteRef',
  'rootDescriptor',
  'shareCount',
  'shareEpoch',
  'shareProfileId',
  'shareThreshold',
  'stateRef',
]);

function requireSameReference(left, right) {
  if (!compareTypedReferences(left, right)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function requireSameJsonValue(left, right) {
  if (JSON.stringify(left) !== JSON.stringify(right)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function requireArchiveId(expected, ...values) {
  if (values.some((value) => value !== expected)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateUniversalRouteJoin({ cohort, envelope, route }) {
  const matchingThresholdSlots = envelope.manifest.slots.filter(
    (slot) => slot.slotKind === 'threshold-recovery'
      && compareTypedReferences(slot.recoveryRouteRef, route.reference),
  );
  if (matchingThresholdSlots.length !== 1
    || matchingThresholdSlots[0].slotSuiteId !== route.value.thresholdSlotSuiteId
    || cohort.value.recoverySecretProfileId !== route.value.recoverySecretProfileId) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateRosteredJoin({ ceremony, cohort, participantSet, route, state }) {
  requireSameReference(cohort.value.participantSetRef, participantSet.reference);
  requireSameReference(cohort.value.ceremonyResultRef, ceremony.reference);
  requireSameReference(ceremony.value.participantSetRef, participantSet.reference);
  requireSameReference(ceremony.value.recoveryRouteRef, route.reference);
  requireSameReference(ceremony.value.stateRef, state.reference);
  for (const field of CEREMONY_TO_COHORT_FIELDS) {
    requireSameJsonValue(ceremony.value[field], cohort.value[field]);
  }
  if (participantSet.value.participants.length > cohort.value.outputCardinality) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function validateArchiveGraph({
  ceremonyResultBytes = null,
  cohortBytes,
  digestProvider,
  envelopeBytes,
  envelopeRef,
  participantSetBytes = null,
  recoveryRouteBytes,
  stateBytes,
}) {
  const state = readArchiveState({ bytes: stateBytes, digestProvider });
  const cohort = readCustodyCohort({ bytes: cohortBytes, digestProvider });
  const route = readRecoveryRoute({ bytes: recoveryRouteBytes, digestProvider });
  const envelope = readEnvelopeDocument({ bytes: envelopeBytes });
  let normalizedEnvelopeRef;
  try {
    normalizedEnvelopeRef = validateTypedReference(envelopeRef);
  } catch {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  if (normalizedEnvelopeRef.objectType !== 'envelope') {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }

  requireArchiveId(
    state.value.archiveId,
    cohort.value.archiveId,
    route.value.archiveId,
    envelope.value.manifest.archiveId,
  );
  requireSameReference(cohort.value.stateRef, state.reference);
  requireSameReference(cohort.value.recoveryRouteRef, route.reference);
  requireSameReference(state.value.envelopeRef, normalizedEnvelopeRef);
  requireSameReference(state.value.payloadRef, envelope.value.manifest.payloadRef);
  validateUniversalRouteJoin({ cohort, envelope: envelope.value, route });

  let holderJoin;
  let predecessorJoin;
  let ceremony = null;
  let participantSet = null;
  if (cohort.holderMode === 'personal') {
    if (participantSetBytes !== null || ceremonyResultBytes !== null) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    holderJoin = 'personal-not-applicable';
    predecessorJoin = 'not-applicable';
  } else {
    if (!(participantSetBytes instanceof Uint8Array)
      || !(ceremonyResultBytes instanceof Uint8Array)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    participantSet = readParticipantSet({
      bytes: participantSetBytes,
      digestProvider,
    });
    ceremony = readCeremonyResult({
      bytes: ceremonyResultBytes,
      digestProvider,
    });
    requireArchiveId(
      state.value.archiveId,
      participantSet.value.archiveId,
      ceremony.value.archiveId,
    );
    validateRosteredJoin({ ceremony, cohort, participantSet, route, state });
    holderJoin = 'rostered-structural-match';
    predecessorJoin = ceremony.value.ceremonyKind === 'dealer-genesis'
      ? 'not-applicable'
      : 'not-evaluated';
  }

  return Object.freeze({
    authorityEstablished: false,
    conformingBytesEnabled: false,
    envelopeIdentityEstablished: false,
    graphIntegrityEstablished: false,
    holderJoin,
    leafSetJoinEstablished: false,
    operationallyEnabled: false,
    plaintextReleaseEnabled: false,
    predecessorJoin,
    productionEligible: false,
    references: Object.freeze({
      ceremonyResult: ceremony?.reference ?? null,
      cohort: cohort.reference,
      envelope: normalizedEnvelopeRef,
      participantSet: participantSet?.reference ?? null,
      recoveryRoute: route.reference,
      state: state.reference,
    }),
    releaseEligible: false,
    status: ARCHIVE_OBJECT_STATUS,
    structuralJoinsEstablished: true,
    universalRecoveryRouteJoinEstablished: true,
  });
}
