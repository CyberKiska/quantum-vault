import { canonicalizeJsonToBytes } from '../manifest/jcs.js';
import { SUITES, admitSuite, findSuite } from '../suite-registry.js';
import {
  DIGEST_PURPOSES,
  compareTypedReferences,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import {
  DISCLOSURE_PROFILE_IDS,
  OPERATING_PROFILE_IDS,
} from '../disclosure/profiles.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledArchiveObjectResult,
  decodeArchiveObject,
  failArchiveObject,
  requireExactValue,
  requireHex32,
  requireMember,
  requireTypedReference,
} from './common.js';

export const DEEP_ARCHIVE_PROFILE_ID = 'QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1';
export const PERSONAL_THRESHOLD_PROFILE_ID = 'QV-PERSONAL-TRANSPARENT-THRESHOLD-v1';
export const PERSONAL_MULTI_ENTRY_PROFILE_ID = 'QV-PERSONAL-MULTI-ENTRY-v1';
// Personal creation and personal resharing admit any threshold t of n capsules with 2 <= t < n <= 16. The wire
// admits wider cohorts; personal profiles stop where every minimal subset can still be self-checked or windowed.
export const PERSONAL_MAXIMUM_CAPSULES = 16;
// The auditable variant: every capsule lists the leaf hashes of the whole cohort (QV-INNER-CAPSULE-INVENTORY-v1).
export const PERSONAL_INVENTORY_PROFILE_ID = 'QV-PERSONAL-TRANSPARENT-INVENTORY-v1';
export const INVENTORY_DESCRIPTOR_PROFILE_ID = 'QV-INNER-CAPSULE-INVENTORY-v1';
// Personal profiles whose recovery refuses a repeated coordinate and requires every selected capsule to authenticate.
export const STRICT_PERSONAL_PROFILES = Object.freeze([PERSONAL_THRESHOLD_PROFILE_ID, PERSONAL_MULTI_ENTRY_PROFILE_ID, PERSONAL_INVENTORY_PROFILE_ID]);
export const PINNED_TRANSPARENT_PROFILES = Object.freeze([DEEP_ARCHIVE_PROFILE_ID, PERSONAL_THRESHOLD_PROFILE_ID, PERSONAL_INVENTORY_PROFILE_ID]);
export const PINNED_ARCHIVE_PROFILES = Object.freeze([...PINNED_TRANSPARENT_PROFILES, PERSONAL_MULTI_ENTRY_PROFILE_ID]);
export const ARCHIVE_STATE_SCHEMA = 'quantum-vault-archive-state/v3';
export const ARCHIVE_STATE_VERSION = 3;
export const ARCHIVE_STATE_PROFILE_ID = 'QV-ARCHIVE-STATE-v1';
export const ARCHIVE_STATE_CANONICALIZATION_PROFILE_ID = 'QV-JSON-RFC8785-v1';
export const ARCHIVE_STATE_CRYPTO_SUITE_ID = SUITES.archive.id;
export const ARCHIVE_STATE_DISCLOSURE_POLICY_ID =
  'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1';
export const ARCHIVE_STATE_REPRESENTATION_PROFILE_ID = 'QV-PRIVATE-REPRESENTATION-v1';
export const ARCHIVE_STATE_MAXIMUM_BYTES = 16_384;

const REQUIRED_FIELDS = Object.freeze([
  'archiveApprovalPolicyRef',
  'archiveId',
  'archiveStateProfileId',
  'canonicalizationProfileId',
  'cryptoSuiteId',
  'disclosurePolicyId',
  'envelopeRef',
  'formatGeneration',
  'governanceRootRef',
  'minimumDisclosureProfileId',
  'operatingProfileId',
  'payloadRef',
  'publicDescriptionRef',
  'representationManifestRef',
  'representationProfileId',
  'schema',
  'version',
]);

const DISCLOSURE_PROFILE_ID_LIST = Object.freeze(Object.values(DISCLOSURE_PROFILE_IDS));
const OPERATING_PROFILE_ID_LIST = Object.freeze(Object.values(OPERATING_PROFILE_IDS));

function validateProfiles(state) {
  requireMember(
    state.archiveStateProfileId,
    [ARCHIVE_STATE_PROFILE_ID, ...PINNED_ARCHIVE_PROFILES],
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    state.canonicalizationProfileId,
    ARCHIVE_STATE_CANONICALIZATION_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  if (admitSuite('archive', state.cryptoSuiteId, 'open')) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireExactValue(
    state.disclosurePolicyId,
    ARCHIVE_STATE_DISCLOSURE_POLICY_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    state.representationProfileId,
    ARCHIVE_STATE_REPRESENTATION_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  if (state.archiveStateProfileId === PERSONAL_MULTI_ENTRY_PROFILE_ID && (state.operatingProfileId !== OPERATING_PROFILE_IDS.personalBackup
    || ![DISCLOSURE_PROFILE_IDS.transparentAudit, DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized].includes(state.minimumDisclosureProfileId))) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  if (PINNED_TRANSPARENT_PROFILES.includes(state.archiveStateProfileId)
    && (state.minimumDisclosureProfileId !== DISCLOSURE_PROFILE_IDS.transparentAudit
      || state.operatingProfileId !== OPERATING_PROFILE_IDS.personalBackup)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  requireMember(
    state.minimumDisclosureProfileId,
    DISCLOSURE_PROFILE_ID_LIST,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireMember(
    state.operatingProfileId,
    OPERATING_PROFILE_ID_LIST,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
}

function validateGovernanceMode(state) {
  const approvalPolicyRef = requireTypedReference(
    state.archiveApprovalPolicyRef,
    'archive-approval-policy',
    { nullable: true },
  );
  const governanceRootRef = requireTypedReference(
    state.governanceRootRef,
    'governance-root',
    { nullable: true },
  );
  const personal = state.operatingProfileId === OPERATING_PROFILE_IDS.personalBackup;
  if (personal) {
    if (approvalPolicyRef !== null || governanceRootRef !== null) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    return;
  }
  if (approvalPolicyRef === null || governanceRootRef === null) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

// Local maintenance policy. Callers must separately establish key authority,
// the pinned cohort and preservation of the operation-specific commitments.
export function permitsArchiveTransition(operation, from, to) {
  return (operation === 'rotate' && from === ARCHIVE_STATE_PROFILE_ID && to === ARCHIVE_STATE_PROFILE_ID)
    || (operation === 'reshare' && from === PERSONAL_THRESHOLD_PROFILE_ID && to === PERSONAL_THRESHOLD_PROFILE_ID);
}

export function readArchiveState(args) {
  return readState(args, REQUIRED_FIELDS);
}

const FLOOR_FIELDS = Object.freeze([...REQUIRED_FIELDS, 'sealedCarrierSuiteFloorId']);

export function readCandidateFloorArchiveState(args) {
  return readState(args, FLOOR_FIELDS);
}

function readState({ bytes, digestProvider }, requiredFields) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: ARCHIVE_STATE_MAXIMUM_BYTES,
    maximumDepth: 4,
    maximumObjectMembers: requiredFields.length,
    maximumStringUtf8Bytes: 128,
    requiredFields,
  });
  const state = decoded.value;

  requireExactValue(
    state.schema,
    ARCHIVE_STATE_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    state.version,
    ARCHIVE_STATE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    state.formatGeneration,
    ARCHIVE_STATE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireHex32(state.archiveId);
  validateProfiles(state);
  if (requiredFields === FLOOR_FIELDS) {
    requireExactValue(state.sealedCarrierSuiteFloorId, SUITES.sealed1.id, ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireTypedReference(state.envelopeRef, 'envelope');
  requireTypedReference(state.payloadRef, 'immutable-payload');
  requireTypedReference(state.publicDescriptionRef, 'public-description', { nullable: true });
  requireTypedReference(state.representationManifestRef, 'representation-manifest');
  validateGovernanceMode(state);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.stateId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.stateId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.stateId,
  });

  return createDisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: state,
  });
}


// The explicit successor codec binds the floor through the complete canonical state.
function checkSealedCohort(suiteIds, floorId) {
  if (!Array.isArray(suiteIds) || suiteIds.length === 0 || suiteIds.length > 255) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const floor = findSuite('sealed', floorId);
  for (let i = 0; i < suiteIds.length; i++) {
    const descriptor = Object.getOwnPropertyDescriptor(suiteIds, i);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    const suite = descriptor.value;
    const selected = findSuite('sealed', suite);
    if (typeof suite !== 'string' || admitSuite('sealed', suite, 'create') || selected.id !== floor.id || selected.rank < floor.rank) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
    }
  }
}

export function createCandidateFloorArchiveState({ historicalBytes, suiteIds, digestProvider }) {
  const historical = readArchiveState({ bytes: historicalBytes, digestProvider });
  const floorId = SUITES.sealed1.id;
  checkSealedCohort(suiteIds, floorId);
  const bytes = canonicalizeJsonToBytes({ ...historical.value, sealedCarrierSuiteFloorId: floorId });
  return readCandidateFloorArchiveState({ bytes, digestProvider });
}

export function checkCandidateFloorReseal({ bytes, expectedStateRef, suiteIds, digestProvider }) {
  const state = readCandidateFloorArchiveState({ bytes, digestProvider });
  const pin = requireTypedReference(expectedStateRef, 'archive-state');
  if (!compareTypedReferences(state.reference, pin)) failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  checkSealedCohort(suiteIds, state.value.sealedCarrierSuiteFloorId);
  return state;
}
