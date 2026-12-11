import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { V3_SUITES, admitV3Suite, findV3Suite } from '../suite-registry.js';
import {
  V3_DIGEST_PURPOSES,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import {
  V3_DISCLOSURE_PROFILE_IDS,
  V3_OPERATING_PROFILE_IDS,
} from '../disclosure/profiles.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledArchiveObjectResult,
  decodeV3ArchiveObject,
  failV3ArchiveObject,
  requireV3ExactValue,
  requireV3Hex32,
  requireV3Member,
  requireV3TypedReference,
} from './common.js';

export const V3_DEEP_ARCHIVE_PROFILE_ID = 'QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1';
export const V3_PERSONAL_THRESHOLD_PROFILE_ID = 'QV-PERSONAL-TRANSPARENT-THRESHOLD-v1';
export const V3_PERSONAL_MULTI_ENTRY_PROFILE_ID = 'QV-PERSONAL-MULTI-ENTRY-v1';
// Personal creation and personal resharing admit any threshold t of n capsules with 2 <= t < n <= 16. The wire
// admits wider cohorts; personal profiles stop where every minimal subset can still be self-checked or windowed.
export const V3_PERSONAL_MAXIMUM_CAPSULES = 16;
// The auditable variant: every capsule lists the leaf hashes of the whole cohort (QV-INNER-CAPSULE-INVENTORY-v1).
export const V3_PERSONAL_INVENTORY_PROFILE_ID = 'QV-PERSONAL-TRANSPARENT-INVENTORY-v1';
export const V3_INVENTORY_DESCRIPTOR_PROFILE_ID = 'QV-INNER-CAPSULE-INVENTORY-v1';
// Personal profiles whose recovery refuses a repeated coordinate and requires every selected capsule to authenticate.
export const V3_STRICT_PERSONAL_PROFILES = Object.freeze([V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID]);
export const V3_PINNED_TRANSPARENT_PROFILES = Object.freeze([V3_DEEP_ARCHIVE_PROFILE_ID, V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID]);
export const V3_PINNED_ARCHIVE_PROFILES = Object.freeze([...V3_PINNED_TRANSPARENT_PROFILES, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID]);
export const V3_ARCHIVE_STATE_SCHEMA = 'quantum-vault-archive-state/v3';
export const V3_ARCHIVE_STATE_VERSION = 3;
export const V3_ARCHIVE_STATE_PROFILE_ID = 'QV-ARCHIVE-STATE-v1';
export const V3_ARCHIVE_STATE_CANONICALIZATION_PROFILE_ID = 'QV-JSON-RFC8785-v1';
export const V3_ARCHIVE_STATE_CRYPTO_SUITE_ID = V3_SUITES.archive.id;
export const V3_ARCHIVE_STATE_DISCLOSURE_POLICY_ID =
  'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1';
export const V3_ARCHIVE_STATE_REPRESENTATION_PROFILE_ID = 'QV-PRIVATE-REPRESENTATION-v1';
export const V3_ARCHIVE_STATE_MAXIMUM_BYTES = 16_384;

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

const DISCLOSURE_PROFILE_IDS = Object.freeze(Object.values(V3_DISCLOSURE_PROFILE_IDS));
const OPERATING_PROFILE_IDS = Object.freeze(Object.values(V3_OPERATING_PROFILE_IDS));

function validateProfiles(state) {
  requireV3Member(
    state.archiveStateProfileId,
    [V3_ARCHIVE_STATE_PROFILE_ID, ...V3_PINNED_ARCHIVE_PROFILES],
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    state.canonicalizationProfileId,
    V3_ARCHIVE_STATE_CANONICALIZATION_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  if (admitV3Suite('archive', state.cryptoSuiteId, 'open')) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireV3ExactValue(
    state.disclosurePolicyId,
    V3_ARCHIVE_STATE_DISCLOSURE_POLICY_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    state.representationProfileId,
    V3_ARCHIVE_STATE_REPRESENTATION_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  if (state.archiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID && (state.operatingProfileId !== V3_OPERATING_PROFILE_IDS.personalBackup
    || ![V3_DISCLOSURE_PROFILE_IDS.transparentAudit, V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized].includes(state.minimumDisclosureProfileId))) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  if (V3_PINNED_TRANSPARENT_PROFILES.includes(state.archiveStateProfileId)
    && (state.minimumDisclosureProfileId !== V3_DISCLOSURE_PROFILE_IDS.transparentAudit
      || state.operatingProfileId !== V3_OPERATING_PROFILE_IDS.personalBackup)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  requireV3Member(
    state.minimumDisclosureProfileId,
    DISCLOSURE_PROFILE_IDS,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Member(
    state.operatingProfileId,
    OPERATING_PROFILE_IDS,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
}

function validateGovernanceMode(state) {
  const approvalPolicyRef = requireV3TypedReference(
    state.archiveApprovalPolicyRef,
    'archive-approval-policy',
    { nullable: true },
  );
  const governanceRootRef = requireV3TypedReference(
    state.governanceRootRef,
    'governance-root',
    { nullable: true },
  );
  const personal = state.operatingProfileId === V3_OPERATING_PROFILE_IDS.personalBackup;
  if (personal) {
    if (approvalPolicyRef !== null || governanceRootRef !== null) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    return;
  }
  if (approvalPolicyRef === null || governanceRootRef === null) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readExploratoryV3ArchiveState(args) {
  return readState(args, REQUIRED_FIELDS);
}

const FLOOR_FIELDS = Object.freeze([...REQUIRED_FIELDS, 'sealedCarrierSuiteFloorId']);

export function readCandidateV3FloorArchiveState(args) {
  return readState(args, FLOOR_FIELDS);
}

function readState({ bytes, digestProvider }, requiredFields) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: V3_ARCHIVE_STATE_MAXIMUM_BYTES,
    maximumDepth: 4,
    maximumObjectMembers: requiredFields.length,
    maximumStringUtf8Bytes: 128,
    requiredFields,
  });
  const state = decoded.value;

  requireV3ExactValue(
    state.schema,
    V3_ARCHIVE_STATE_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    state.version,
    V3_ARCHIVE_STATE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    state.formatGeneration,
    V3_ARCHIVE_STATE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3Hex32(state.archiveId);
  validateProfiles(state);
  if (requiredFields === FLOOR_FIELDS) {
    requireV3ExactValue(state.sealedCarrierSuiteFloorId, V3_SUITES.sealed1.id, V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  requireV3TypedReference(state.envelopeRef, 'envelope');
  requireV3TypedReference(state.payloadRef, 'immutable-payload');
  requireV3TypedReference(state.publicDescriptionRef, 'public-description', { nullable: true });
  requireV3TypedReference(state.representationManifestRef, 'representation-manifest');
  validateGovernanceMode(state);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.stateId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.stateId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.stateId,
  });

  return createV3DisabledArchiveObjectResult({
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
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const floor = findV3Suite('sealed', floorId);
  for (let i = 0; i < suiteIds.length; i++) {
    const descriptor = Object.getOwnPropertyDescriptor(suiteIds, i);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    const suite = descriptor.value;
    const selected = findV3Suite('sealed', suite);
    if (typeof suite !== 'string' || admitV3Suite('sealed', suite, 'create') || selected.id !== floor.id || selected.rank < floor.rank) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE);
    }
  }
}

export function createCandidateV3FloorArchiveState({ historicalBytes, suiteIds, digestProvider }) {
  const historical = readExploratoryV3ArchiveState({ bytes: historicalBytes, digestProvider });
  const floorId = V3_SUITES.sealed1.id;
  checkSealedCohort(suiteIds, floorId);
  const bytes = canonicalizeJsonToBytes({ ...historical.value, sealedCarrierSuiteFloorId: floorId });
  return readCandidateV3FloorArchiveState({ bytes, digestProvider });
}

export function checkCandidateV3FloorReseal({ bytes, expectedStateRef, suiteIds, digestProvider }) {
  const state = readCandidateV3FloorArchiveState({ bytes, digestProvider });
  const pin = requireV3TypedReference(expectedStateRef, 'archive-state');
  if (!compareV3TypedReferences(state.reference, pin)) failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  checkSealedCohort(suiteIds, state.value.sealedCarrierSuiteFloorId);
  return state;
}
