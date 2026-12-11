import {
  V3_DIGEST_PURPOSES,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import { V3_DECODER_LIMITS } from '../format/limits.js';
import { readExploratoryV3CeremonyResult } from './ceremony-result.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledFramedDigestResult,
  decodeV3ArchiveObject,
  failV3ArchiveObject,
  requireV3AsciiId,
  requireV3ExactValue,
  requireV3TypedReference,
} from './common.js';

export const V3_SIGNATURE_INPUT_SCHEMA = 'quantum-vault-signature-input/v3';
export const V3_SIGNATURE_INPUT_VERSION = 3;
export const V3_SIGNATURE_SUITE_ID = 'ML-DSA-87-FIPS204-PURE-v1';
export const V3_SLH_DSA_SIGNATURE_SUITE_ID = 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1';
export const V3_COMPOSITE_SIGNATURE_SUITE_ID = 'QV-QSIG-ML-DSA-87-SLH-DSA-SHA2-256s-PURE-v1';
export const V3_SIGNATURE_REQUEST_PROFILE_ID = 'QV-SIGNATURE-REQUEST-v1';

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

export const V3_SIGNATURE_PURPOSE_ROWS = Object.freeze([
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
  row('recipient-route-acceptance', 'governed', 'recipient-route-acceptance', 'transformation-plan', 'action-policy', 'governance-root', 'reserved-disabled'),
  row('recipient-route-acceptance', 'local-attribution', 'recipient-route-acceptance', null, null, null, 'reserved-disabled'),
  row('stewardship-decision-authorization', 'governed', 'stewardship-decision', null, 'stewardship-policy', 'governance-root', 'reserved-disabled'),
  row('transformation-claim-attestation', 'governed', 'transformation-attestation', 'continuity-statement', 'action-policy', 'governance-root', 'reserved-disabled'),
  row('transformation-plan-authorization', 'governed', 'transformation-plan', null, 'action-policy', 'governance-root', 'reserved-disabled'),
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

function normalizeNullableReference(reference) {
  if (reference === null) return null;
  return requireV3TypedReference(reference, reference?.objectType);
}

function contextMemberMatches(actual, expected, target) {
  if (expected === null) return actual === null;
  if (expected === 'same-target') {
    return actual !== null && compareV3TypedReferences(actual, target);
  }
  return actual?.objectType === expected;
}

function resolvePurposeRow(input, context) {
  const purposeRows = V3_SIGNATURE_PURPOSE_ROWS.filter((candidate) =>
    candidate.purpose === input.purpose);
  if (purposeRows.length === 0) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  const matches = purposeRows.filter((candidate) =>
    candidate.targetObjectType === input.target.objectType
      && contextMemberMatches(context.actionContextRef, candidate.actionContextRef, input.target)
      && contextMemberMatches(context.policyRef, candidate.policyRef, input.target)
      && contextMemberMatches(context.governanceRootRef, candidate.governanceRootRef, input.target));
  if (matches.length !== 1) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return matches[0];
}

export const RESHARE_QSIG_RECORD_PROFILE = 'QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1';

export function validateQsigReshareRecord(record) {
  requireExactKeys(record, ['profile', 'stateRef', 'envelopeRef', 'payloadRef', 'recoveryRouteRef', 'predecessor', 'successor']);
  requireV3ExactValue(record.profile, RESHARE_QSIG_RECORD_PROFILE, V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  for (const [field, type] of Object.entries({ stateRef: 'archive-state', envelopeRef: 'envelope',
    payloadRef: 'immutable-payload', recoveryRouteRef: 'recovery-route' })) requireV3TypedReference(record[field], type);
  for (const [epoch, branch] of [record.predecessor, record.successor].entries()) {
    requireExactKeys(branch, ['cohortRef', 'shareEpoch', 'threshold', 'capsules']);
    requireV3TypedReference(branch.cohortRef, 'custody-cohort');
    if (branch.shareEpoch !== epoch || !Number.isInteger(branch.threshold) || !Number.isInteger(branch.capsules)
      || branch.threshold < 2 || branch.threshold >= branch.capsules || branch.capsules > 16) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
  }
  if (compareV3TypedReferences(record.predecessor.cohortRef, record.successor.cohortRef)
    || (record.predecessor.threshold === record.successor.threshold && record.predecessor.capsules === record.successor.capsules)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readExploratoryV3SignatureInput({ bytes, digestProvider, candidateSuiteId = null }) {
  const composite = candidateSuiteId === V3_COMPOSITE_SIGNATURE_SUITE_ID;
  const receipt = candidateSuiteId !== null;
  if (receipt && !composite && candidateSuiteId !== V3_SIGNATURE_SUITE_ID) failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  const fieldsForSuite = receipt ? [...REQUIRED_FIELDS, 'continuityRecord', ...(composite ? ['componentSignerKeyRefs'] : [])] : REQUIRED_FIELDS;
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: composite ? 2 : 0,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: receipt ? 5 : 3,
    maximumObjectMembers: fieldsForSuite.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: fieldsForSuite,
  });
  const input = decoded.value;
  requireV3ExactValue(
    input.schema,
    V3_SIGNATURE_INPUT_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    input.version,
    V3_SIGNATURE_INPUT_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    input.formatGeneration,
    V3_SIGNATURE_INPUT_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3AsciiId(input.purpose);
  if (receipt) {
    if (input.signatureSuite !== candidateSuiteId || input.purpose !== 'personal-reshare-continuity') {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    validateQsigReshareRecord(input.continuityRecord);
  }
  if (composite) {
    if (!Array.isArray(input.componentSignerKeyRefs) || input.componentSignerKeyRefs.length !== 2) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    for (const ref of input.componentSignerKeyRefs) requireV3TypedReference(ref, 'public-key');
  } else if (input.signatureSuite !== V3_SIGNATURE_SUITE_ID
    && input.signatureSuite !== V3_SLH_DSA_SIGNATURE_SUITE_ID) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireV3TypedReference(input.signerKeyRef, 'public-key');
  requireV3TypedReference(input.target, input.target?.objectType);
  requireExactKeys(input.authorizationContext, AUTHORIZATION_CONTEXT_FIELDS);
  const context = Object.freeze({
    actionContextRef: normalizeNullableReference(input.authorizationContext.actionContextRef),
    governanceRootRef: normalizeNullableReference(input.authorizationContext.governanceRootRef),
    policyRef: normalizeNullableReference(input.authorizationContext.policyRef),
  });
  let purposeRow;
  if (receipt) {
    if (!compareV3TypedReferences(input.target, input.continuityRecord.successor.cohortRef) || Object.values(context).some(value => value !== null)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    purposeRow = { contextMode: 'independently-retained-owner', eligibility: 'reserved-disabled' };
  } else {
    purposeRow = resolvePurposeRow(input, context);
  }

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_SIGNATURE_REQUEST_PROFILE_ID }),
    Object.freeze({ id: 2, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const frameBytes = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });
  const digestBytes = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });
  const digestReference = createExploratoryV3TypedReference({
    digest: digestBytes,
    purpose: V3_DIGEST_PURPOSES.signatureRequestMatchingDigest,
  });

  return createV3DisabledFramedDigestResult({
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

export function validateExploratoryV3CeremonySignatureInput({
  ceremonyResultBytes,
  digestProvider,
  signatureInputBytes,
}) {
  const input = readExploratoryV3SignatureInput({
    bytes: signatureInputBytes,
    digestProvider,
  });
  const ceremony = readExploratoryV3CeremonyResult({
    bytes: ceremonyResultBytes,
    digestProvider,
  });
  if (input.value.purpose !== 'custody-ceremony-result-attestation'
    || !compareV3TypedReferences(input.value.target, ceremony.reference)
    || !compareV3TypedReferences(
      input.value.signerKeyRef,
      ceremony.value.actorAuthenticationKeyRef,
    )) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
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
