export const V3_DISCLOSURE_STATUS = 'exploratory-disabled';

export const V3_DISCLOSURE_PROFILE_IDS = Object.freeze({
  sealedMetadataMinimized: 'QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1',
  transparentAudit: 'QV-DISCLOSURE-TRANSPARENT-AUDIT-v1',
});

export const V3_OPERATING_PROFILE_IDS = Object.freeze({
  auditedArchive: 'QV-OPERATING-AUDITED-ARCHIVE-v1',
  longTermArchive: 'QV-OPERATING-LONG-TERM-ARCHIVE-v1',
  personalBackup: 'QV-OPERATING-PERSONAL-BACKUP-v1',
});

export const V3_DISCLOSURE_RESULT_VALUES = Object.freeze({
  fail: 'fail',
  locked: 'locked',
  notApplicable: 'not-applicable',
  notEstablished: 'not-established',
  notEvaluated: 'not-evaluated',
  opened: 'opened',
  pass: 'pass',
  transparent: 'transparent',
  visible: 'visible',
});

export const V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES = Object.freeze({
  governed: 'governed-successor-authorization',
  local: 'local-only-successor-selection',
});

export const V3_AUXILIARY_DISCLOSURE_CLASSES = Object.freeze([
  'archival-control-closure-export',
  'build-provenance-export',
  'governance-policy-distribution',
  'local-capability-export',
  'output-journal-completion-export',
  'public-description',
  'public-signature-evidence-export',
  'recipient-delivery',
  'recovery-catalog-export',
  'remote-timestamp-witness-request',
  'signing-request',
]);

export const V3_AUXILIARY_DISCLOSURE_AUDIENCES = Object.freeze([
  'archive-recipient',
  'diagnostic-recipient',
  'governance-participants',
  'local-operator',
  'public',
  'recipient',
  'signer',
  'witness',
]);

export const V3_AUXILIARY_DISCLOSURE_FIELD_CATEGORIES = Object.freeze([
  'artifact-existence',
  'build-and-runtime-facts',
  'delivery-timing',
  'device-capability-facts',
  'friendly-names-and-grouping',
  'governance-and-policy',
  'output-membership-and-completion',
  'public-description',
  'recipient-relationship',
  'signature-target-context',
  'snapshot-inventory-and-history',
  'storage-and-account-metadata',
  'target-and-timing-metadata',
  'witness-endpoint-account-network-metadata',
]);

export const V3_AUXILIARY_DISCLOSURE_CARRIERS = Object.freeze([
  'external-handoff',
  'fresh-recipient-sealed-export',
  'sanitized-local-export',
  'transparent-export',
]);

export const V3_AUXILIARY_DISCLOSURE_CONFIRMATIONS = Object.freeze([
  'explicit-interactive',
  'explicit-noninteractive',
]);

// ADR 003 delegates the release maximum to a later measured profile. This
// lower exploratory cap is deliberately not a wire or product limit.
export const V3_AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM = 64;

export const V3_DISCLOSURE_ERROR_CODES = Object.freeze({
  INVALID_DOWNGRADE: 'disclosure-downgrade-invalid',
  INVALID_RECORD: 'disclosure-record-invalid',
  INVALID_RESULT: 'disclosure-result-invalid',
  RESOURCE_LIMIT: 'disclosure-resource-limit',
  UNSUPPORTED_OPERATING_PROFILE: 'disclosure-operating-profile-unsupported',
  UNSUPPORTED_PROFILE: 'disclosure-profile-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE]: 'V3 disclosure downgrade is invalid',
  [V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD]: 'V3 auxiliary disclosure record is invalid',
  [V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT]: 'V3 disclosure result is invalid',
  [V3_DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT]: 'V3 disclosure resource limit exceeded',
  [V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE]: 'V3 operating profile is unsupported',
  [V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE]: 'V3 disclosure profile is unsupported',
});

const PROFILE_DEFINITIONS = Object.freeze({
  [V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized]: Object.freeze({
    disclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    intendedSemantics: 'independently-sealed-metadata-minimized',
    preOpenInspectability: 'bounded-outer-fields-only',
    recipientKeyPrivacy: V3_DISCLOSURE_RESULT_VALUES.notEstablished,
    status: V3_DISCLOSURE_STATUS,
  }),
  [V3_DISCLOSURE_PROFILE_IDS.transparentAudit]: Object.freeze({
    disclosureProfileId: V3_DISCLOSURE_PROFILE_IDS.transparentAudit,
    intendedSemantics: 'deliberately-linkable-transparent-audit',
    preOpenInspectability: 'structural-inspection-without-recipient-key',
    recipientKeyPrivacy: V3_DISCLOSURE_RESULT_VALUES.notEstablished,
    status: V3_DISCLOSURE_STATUS,
  }),
});

const OPERATING_PROFILE_KINDS = Object.freeze({
  [V3_OPERATING_PROFILE_IDS.auditedArchive]: 'governed',
  [V3_OPERATING_PROFILE_IDS.longTermArchive]: 'governed',
  [V3_OPERATING_PROFILE_IDS.personalBackup]: 'personal',
});

const AUXILIARY_RECORD_FIELDS = Object.freeze([
  'carrier',
  'confirmation',
  'disclosureClass',
  'fieldCategories',
  'format',
  'intendedAudience',
  'localTransaction',
  'status',
]);
const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const textEncoder = new TextEncoder();

export class V3DisclosureError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 disclosure error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'V3DisclosureError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3DisclosureError(code);
}

function sameKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  return JSON.stringify(actual) === JSON.stringify(wanted);
}

function requireExactKeys(value, expected, code) {
  if (!sameKeys(value, expected)) fail(code);
}

function requireMember(value, permitted, code) {
  if (!permitted.includes(value)) fail(code);
  return value;
}

function requireAsciiId(value, code) {
  if (typeof value !== 'string'
    || !ASCII_ID.test(value)
    || textEncoder.encode(value).byteLength > 128) {
    fail(code);
  }
  return value;
}

function snapshotAuxiliaryRecord(record) {
  requireExactKeys(record, AUXILIARY_RECORD_FIELDS, V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  if (record.format !== 'quantum-vault-v3-auxiliary-disclosure-record/v1'
    || record.status !== V3_DISCLOSURE_STATUS
    || record.localTransaction !== 'transaction-local-not-exported-by-default') {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }
  requireMember(
    record.disclosureClass,
    V3_AUXILIARY_DISCLOSURE_CLASSES,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.intendedAudience,
    V3_AUXILIARY_DISCLOSURE_AUDIENCES,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.carrier,
    V3_AUXILIARY_DISCLOSURE_CARRIERS,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.confirmation,
    V3_AUXILIARY_DISCLOSURE_CONFIRMATIONS,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  if (!Array.isArray(record.fieldCategories)
    || record.fieldCategories.length === 0
    || record.fieldCategories.length > V3_AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.length
    || record.fieldCategories.some((entry) => !V3_AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.includes(entry))
    || new Set(record.fieldCategories).size !== record.fieldCategories.length
    || JSON.stringify(record.fieldCategories) !== JSON.stringify([...record.fieldCategories].sort())) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }
  return Object.freeze({
    ...record,
    fieldCategories: Object.freeze([...record.fieldCategories]),
  });
}

export function getV3DisclosureProfile(profileId) {
  if (!Object.hasOwn(PROFILE_DEFINITIONS, profileId)) {
    fail(V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  return PROFILE_DEFINITIONS[profileId];
}

export function createV3AuxiliaryDisclosureRecord(input) {
  requireExactKeys(input, [
    'carrier',
    'confirmation',
    'disclosureClass',
    'fieldCategories',
    'intendedAudience',
  ], V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  requireMember(
    input.disclosureClass,
    V3_AUXILIARY_DISCLOSURE_CLASSES,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.intendedAudience,
    V3_AUXILIARY_DISCLOSURE_AUDIENCES,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.carrier,
    V3_AUXILIARY_DISCLOSURE_CARRIERS,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.confirmation,
    V3_AUXILIARY_DISCLOSURE_CONFIRMATIONS,
    V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  if (!Array.isArray(input.fieldCategories)
    || input.fieldCategories.length === 0
    || input.fieldCategories.length > V3_AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.length
    || input.fieldCategories.some((entry) => !V3_AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.includes(entry))
    || new Set(input.fieldCategories).size !== input.fieldCategories.length) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }

  const record = {
    carrier: input.carrier,
    confirmation: input.confirmation,
    disclosureClass: input.disclosureClass,
    fieldCategories: [...input.fieldCategories].sort(),
    format: 'quantum-vault-v3-auxiliary-disclosure-record/v1',
    intendedAudience: input.intendedAudience,
    localTransaction: 'transaction-local-not-exported-by-default',
    status: V3_DISCLOSURE_STATUS,
  };
  return snapshotAuxiliaryRecord(record);
}

export function createV3InitialDisclosureResult(input) {
  requireExactKeys(input, [
    'auxiliaryDisclosures',
    'observedCarrierProfile',
    'outerSchemaConformance',
    'visibleGeneration',
    'visiblePaddedSizeClass',
    'visibleSuite',
  ], V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  const profile = getV3DisclosureProfile(input.observedCarrierProfile);
  const outerSchemaConformance = requireMember(
    input.outerSchemaConformance,
    [V3_DISCLOSURE_RESULT_VALUES.pass, V3_DISCLOSURE_RESULT_VALUES.fail],
    V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  if (!Number.isSafeInteger(input.visibleGeneration)
    || input.visibleGeneration < 0
    || input.visibleGeneration > 255) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }
  requireAsciiId(input.visibleSuite, V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  if (!Array.isArray(input.auxiliaryDisclosures)) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }
  if (input.auxiliaryDisclosures.length > V3_AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM) {
    fail(V3_DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT);
  }
  const auxiliaryDisclosures = Object.freeze(
    input.auxiliaryDisclosures.map((record) => snapshotAuxiliaryRecord(record)),
  );

  const sealed = profile.disclosureProfileId
    === V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  if (sealed) {
    requireAsciiId(input.visiblePaddedSizeClass, V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  } else if (input.visiblePaddedSizeClass !== V3_DISCLOSURE_RESULT_VALUES.notApplicable) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }

  return Object.freeze({
    auxiliaryDisclosures,
    committedMinimumDisclosureFloor: V3_DISCLOSURE_RESULT_VALUES.notEvaluated,
    floorSatisfied: V3_DISCLOSURE_RESULT_VALUES.notEvaluated,
    format: 'quantum-vault-v3-disclosure-result/v1',
    noClearArchiveCohortTag: sealed
      ? outerSchemaConformance
      : V3_DISCLOSURE_RESULT_VALUES.notEvaluated,
    observedCarrierProfile: profile.disclosureProfileId,
    outerSchemaConformance,
    preOpenState: sealed
      ? V3_DISCLOSURE_RESULT_VALUES.locked
      : V3_DISCLOSURE_RESULT_VALUES.transparent,
    recipientKeyPrivacy: V3_DISCLOSURE_RESULT_VALUES.notEstablished,
    sizeCorrelation: sealed
      ? V3_DISCLOSURE_RESULT_VALUES.visible
      : V3_DISCLOSURE_RESULT_VALUES.notApplicable,
    status: V3_DISCLOSURE_STATUS,
    visibleGeneration: input.visibleGeneration,
    visiblePaddedSizeClass: input.visiblePaddedSizeClass,
    visibleSuite: input.visibleSuite,
  });
}

function disclosureStrength(profileId) {
  getV3DisclosureProfile(profileId);
  return profileId === V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized ? 1 : 0;
}

export function evaluateV3DisclosureFloor(input) {
  requireExactKeys(input, [
    'committedMinimumDisclosureProfileId',
    'observedCarrierProfileId',
  ], V3_DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  const floor = getV3DisclosureProfile(input.committedMinimumDisclosureProfileId)
    .disclosureProfileId;
  const observed = getV3DisclosureProfile(input.observedCarrierProfileId)
    .disclosureProfileId;
  const satisfied = disclosureStrength(observed) >= disclosureStrength(floor);
  const irreversibleTransparentDisclosure = !satisfied
    && observed === V3_DISCLOSURE_PROFILE_IDS.transparentAudit;

  return Object.freeze({
    committedMinimumDisclosureFloor: floor,
    floorSatisfied: satisfied
      ? V3_DISCLOSURE_RESULT_VALUES.pass
      : V3_DISCLOSURE_RESULT_VALUES.fail,
    observedCarrierProfile: observed,
    plaintextReleaseAllowedByDisclosureFloor: satisfied,
    reconstructionAllowedByDisclosureFloor: satisfied,
    shareCountingAllowedByDisclosureFloor: satisfied,
    status: V3_DISCLOSURE_STATUS,
    transparentDisclosureWarning: irreversibleTransparentDisclosure
      ? 'published-transparent-material-cannot-be-recalled'
      : V3_DISCLOSURE_RESULT_VALUES.notApplicable,
  });
}

export function getV3DisclosureDowngradeRequirements(input) {
  requireExactKeys(input, [
    'currentMinimumDisclosureProfileId',
    'operatingProfileId',
    'requestedMinimumDisclosureProfileId',
  ], V3_DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE);
  const current = getV3DisclosureProfile(input.currentMinimumDisclosureProfileId)
    .disclosureProfileId;
  const requested = getV3DisclosureProfile(input.requestedMinimumDisclosureProfileId)
    .disclosureProfileId;
  if (disclosureStrength(requested) >= disclosureStrength(current)) {
    fail(V3_DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE);
  }
  if (!Object.hasOwn(OPERATING_PROFILE_KINDS, input.operatingProfileId)) {
    fail(V3_DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE);
  }

  const personal = OPERATING_PROFILE_KINDS[input.operatingProfileId] === 'personal';
  return Object.freeze({
    carrierOnlyChangeAllowed: false,
    continuityPurpose: 'policy-change',
    currentMinimumDisclosureProfileId: current,
    decisionType: personal
      ? V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES.local
      : V3_DISCLOSURE_DOWNGRADE_DECISION_TYPES.governed,
    enabled: false,
    governanceResult: personal
      ? V3_DISCLOSURE_RESULT_VALUES.notApplicable
      : V3_DISCLOSURE_RESULT_VALUES.notEvaluated,
    inPlaceChangeAllowed: false,
    operatingProfileId: input.operatingProfileId,
    requestedMinimumDisclosureProfileId: requested,
    requiredMilestone: 'M4',
    requiresSuccessorState: true,
    status: V3_DISCLOSURE_STATUS,
  });
}
