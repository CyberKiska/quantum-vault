import {
  DIGEST_PURPOSES,
  compareTypedReferences,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import { DECODER_LIMITS } from '../format/limits.js';
import { readCeremonyResult } from './ceremony-result.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledFramedDigestResult,
  decodeArchiveObject,
  failArchiveObject,
  requireAsciiId,
  requireExactValue,
  requireTypedReference,
} from './common.js';

export const SIGNATURE_INPUT_SCHEMA = 'quantum-vault-signature-input/v3';
export const SIGNATURE_INPUT_VERSION = 3;
export const SIGNATURE_SUITE_ID = 'ML-DSA-87-FIPS204-PURE-v1';
export const SLH_DSA_SIGNATURE_SUITE_ID = 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1';
export const COMPOSITE_SIGNATURE_SUITE_ID = 'QV-QSIG-ML-DSA-87-SLH-DSA-SHA2-256s-PURE-v1';
export const SIGNATURE_REQUEST_PROFILE_ID = 'QV-SIGNATURE-REQUEST-v1';

const REQUIRED_FIELDS = Object.freeze([
  'authorizationContext',
  'formatGeneration',
  'purpose',
  'schema',
  'signatureSuite',
  'signerKeyRef',
  'target',
  'version',
]);
const AUTHORIZATION_CONTEXT_FIELDS = Object.freeze([
  'actionContextRef',
  'governanceRootRef',
  'policyRef',
]);

function row(purpose, contextMode, targetObjectType, actionContextRef, policyRef,
  governanceRootRef, eligibility) {
  return Object.freeze({
    actionContextRef,
    contextMode,
    eligibility,
    governanceRootRef,
    policyRef,
    purpose,
    targetObjectType,
  });
}

export const SIGNATURE_PURPOSE_ROWS = Object.freeze([
  row('archive-state-approval', 'governed', 'archive-state', null, 'archive-approval-policy', 'governance-root', 'reserved-disabled'),
  row('continuity-result-ratification', 'governed', 'continuity-statement', 'transformation-plan', 'action-policy', 'governance-root', 'reserved-disabled'),
  row('crypto-policy-issuance', 'governed', 'crypto-policy-snapshot', null, 'crypto-policy-issuance-policy', 'governance-root', 'reserved-disabled'),
  row('custody-capsule-acceptance', 'governed', 'custody-capsule-acceptance', 'custody-activation-plan', 'custody-action-policy', 'governance-root', 'reserved-disabled'),
  row('custody-capsule-acceptance', 'local-attribution', 'custody-capsule-acceptance', null, null, null, 'reserved-disabled'),
  row('custody-ceremony-result-attestation', 'governed dealer-genesis', 'custody-ceremony-result', 'custody-ceremony-plan', 'custody-action-policy', 'governance-root', 'reserved-disabled'),
  row('custody-ceremony-result-attestation', 'governed state-rebind', 'custody-ceremony-result', 'transformation-plan', 'custody-action-policy', 'governance-root', 'reserved-disabled'),
  row('custody-ceremony-result-attestation', 'local-rostered', 'custody-ceremony-result', null, null, null, 'proposed-disabled'),
  row('evidence-renewal-plan-authorization', 'governed', 'evidence-renewal-request', null, 'evidence-renewal-policy', 'governance-root', 'reserved-disabled'),
  row('evidence-renewal-result-ratification', 'governed', 'evidence-record', 'evidence-renewal-request', 'evidence-renewal-policy', 'governance-root', 'reserved-disabled'),
  row('governance-root-issuance', 'genesis consistency only', 'governance-root', null, null, 'same-target', 'reserved-disabled'),
  row('governance-root-rotation', 'governed', 'governance-root', null, 'governance-policy', 'governance-root', 'reserved-disabled'),
  row('governance-statement-issuance', 'governed', 'governance-statement', null, 'governance-policy', 'governance-root', 'reserved-disabled'),
  row('personal-reshare-continuity', 'independently-retained-owner', 'custody-cohort', null, null, null, 'reserved-disabled'),
  row('recipient-route-acceptance', 'governed', 'recipient-route-acceptance', 'transformation-plan', 'action-policy', 'governance-root', 'reserved-disabled'),
  row('recipient-route-acceptance', 'local-attribution', 'recipient-route-acceptance', null, null, null, 'reserved-disabled'),
  row('stewardship-decision-authorization', 'governed', 'stewardship-decision', null, 'stewardship-policy', 'governance-root', 'reserved-disabled'),
  row('transformation-claim-attestation', 'governed', 'transformation-attestation', 'continuity-statement', 'action-policy', 'governance-root', 'reserved-disabled'),
  row('transformation-plan-authorization', 'governed', 'transformation-plan', null, 'action-policy', 'governance-root', 'reserved-disabled'),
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

function normalizeNullableReference(reference) {
  if (reference === null) return null;
  return requireTypedReference(reference, reference?.objectType);
}

function contextMemberMatches(actual, expected, target) {
  if (expected === null) return actual === null;
  if (expected === 'same-target') {
    return actual !== null && compareTypedReferences(actual, target);
  }
  return actual?.objectType === expected;
}

function resolvePurposeRow(input, context) {
  const purposeRows = SIGNATURE_PURPOSE_ROWS.filter((candidate) =>
    candidate.purpose === input.purpose);
  if (purposeRows.length === 0) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  const matches = purposeRows.filter((candidate) =>
    candidate.targetObjectType === input.target.objectType
      && contextMemberMatches(context.actionContextRef, candidate.actionContextRef, input.target)
      && contextMemberMatches(context.policyRef, candidate.policyRef, input.target)
      && contextMemberMatches(context.governanceRootRef, candidate.governanceRootRef, input.target));
  if (matches.length !== 1) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return matches[0];
}

export const RESHARE_QSIG_RECORD_PROFILE = 'QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1';

export function validateQsigReshareRecord(record) {
  requireExactKeys(record, ['profile', 'stateRef', 'envelopeRef', 'payloadRef', 'recoveryRouteRef', 'predecessor', 'successor']);
  requireExactValue(record.profile, RESHARE_QSIG_RECORD_PROFILE, ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  for (const [field, type] of Object.entries({ stateRef: 'archive-state', envelopeRef: 'envelope',
    payloadRef: 'immutable-payload', recoveryRouteRef: 'recovery-route' })) requireTypedReference(record[field], type);
  for (const [epoch, branch] of [record.predecessor, record.successor].entries()) {
    requireExactKeys(branch, ['cohortRef', 'shareEpoch', 'threshold', 'capsules']);
    requireTypedReference(branch.cohortRef, 'custody-cohort');
    if (branch.shareEpoch !== epoch || !Number.isInteger(branch.threshold) || !Number.isInteger(branch.capsules)
      || branch.threshold < 2 || branch.threshold >= branch.capsules || branch.capsules > 16) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
  }
  if (compareTypedReferences(record.predecessor.cohortRef, record.successor.cohortRef)
    || (record.predecessor.threshold === record.successor.threshold && record.predecessor.capsules === record.successor.capsules)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readSignatureInput({ bytes, digestProvider, candidateSuiteId = null }) {
  const composite = candidateSuiteId === COMPOSITE_SIGNATURE_SUITE_ID;
  const receipt = candidateSuiteId !== null;
  if (receipt && !composite && candidateSuiteId !== SIGNATURE_SUITE_ID) failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  const fieldsForSuite = receipt ? [...REQUIRED_FIELDS, 'continuityRecord', ...(composite ? ['componentSignerKeyRefs'] : [])] : REQUIRED_FIELDS;
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: composite ? 2 : 0,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: receipt ? 5 : 3,
    maximumObjectMembers: fieldsForSuite.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: fieldsForSuite,
  });
  const input = decoded.value;
  requireExactValue(
    input.schema,
    SIGNATURE_INPUT_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    input.version,
    SIGNATURE_INPUT_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    input.formatGeneration,
    SIGNATURE_INPUT_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireAsciiId(input.purpose);
  if (receipt) {
    if (input.signatureSuite !== candidateSuiteId || input.purpose !== 'personal-reshare-continuity') {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    validateQsigReshareRecord(input.continuityRecord);
  }
  if (composite) {
    if (!Array.isArray(input.componentSignerKeyRefs) || input.componentSignerKeyRefs.length !== 2) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    for (const ref of input.componentSignerKeyRefs) requireTypedReference(ref, 'public-key');
  } else if (input.signatureSuite !== SIGNATURE_SUITE_ID
    && input.signatureSuite !== SLH_DSA_SIGNATURE_SUITE_ID) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireTypedReference(input.signerKeyRef, 'public-key');
  requireTypedReference(input.target, input.target?.objectType);
  requireExactKeys(input.authorizationContext, AUTHORIZATION_CONTEXT_FIELDS);
  const context = Object.freeze({
    actionContextRef: normalizeNullableReference(input.authorizationContext.actionContextRef),
    governanceRootRef: normalizeNullableReference(input.authorizationContext.governanceRootRef),
    policyRef: normalizeNullableReference(input.authorizationContext.policyRef),
  });
  if (receipt !== (input.purpose === 'personal-reshare-continuity')) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  if (receipt) {
    if (!compareTypedReferences(input.target, input.continuityRecord.successor.cohortRef) || Object.values(context).some(value => value !== null)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
  const purposeRow = resolvePurposeRow(input, context);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'ASCII_ID', value: SIGNATURE_REQUEST_PROFILE_ID }),
    Object.freeze({ id: 2, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const frameBytes = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });
  const digestBytes = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });
  const digestReference = createTypedReference({
    digest: digestBytes,
    purpose: DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });

  return createDisabledFramedDigestResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      authorization: purposeRow.contextMode === 'local-rostered'
        ? 'not-applicable'
        : 'not-evaluated',
      contextMode: purposeRow.contextMode,
      digestRole: 'transport-request-matching-only',
      purposeEligibility: purposeRow.eligibility,
      signatureMath: 'not-evaluated',
      signatureMessageIsCanonicalBytes: true,
      signingEnabled: false,
      suiteAccepted: false,
      verificationEnabled: false,
    },
    digestBytes,
    digestReference,
    frameBytes,
    metrics: decoded.metrics,
    value: input,
  });
}

export function validateCeremonySignatureInput({
  ceremonyResultBytes,
  digestProvider,
  signatureInputBytes,
}) {
  const input = readSignatureInput({
    bytes: signatureInputBytes,
    digestProvider,
  });
  const ceremony = readCeremonyResult({
    bytes: ceremonyResultBytes,
    digestProvider,
  });
  if (input.value.purpose !== 'custody-ceremony-result-attestation'
    || !compareTypedReferences(input.value.target, ceremony.reference)
    || !compareTypedReferences(
      input.value.signerKeyRef,
      ceremony.value.actorAuthenticationKeyRef,
    )) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return Object.freeze({
    actorAuthorizationEstablished: false,
    authorization: input.authorization,
    conformingBytesEnabled: false,
    contextMode: input.contextMode,
    operationallyEnabled: false,
    purposeEligibility: input.purposeEligibility,
    requestMatchingReference: input.digestReference,
    signatureMath: 'not-evaluated',
    signerJoinEstablished: true,
    status: 'exploratory-disabled',
    targetJoinEstablished: true,
  });
}
