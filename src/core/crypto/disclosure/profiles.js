export const DISCLOSURE_STATUS = 'exploratory-disabled';

export const DISCLOSURE_PROFILE_IDS = Object.freeze({
  sealedMetadataMinimized: 'QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1',
  transparentAudit: 'QV-DISCLOSURE-TRANSPARENT-AUDIT-v1',
});

export const OPERATING_PROFILE_IDS = Object.freeze({
  auditedArchive: 'QV-OPERATING-AUDITED-ARCHIVE-v1',
  longTermArchive: 'QV-OPERATING-LONG-TERM-ARCHIVE-v1',
  personalBackup: 'QV-OPERATING-PERSONAL-BACKUP-v1',
});

export const DISCLOSURE_RESULT_VALUES = Object.freeze({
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

export const DISCLOSURE_DOWNGRADE_DECISION_TYPES = Object.freeze({
  governed: 'governed-successor-authorization',
  local: 'local-only-successor-selection',
});

export const AUXILIARY_DISCLOSURE_CLASSES = Object.freeze([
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

export const AUXILIARY_DISCLOSURE_AUDIENCES = Object.freeze([
  'archive-recipient',
  'diagnostic-recipient',
  'governance-participants',
  'local-operator',
  'public',
  'recipient',
  'signer',
  'witness',
]);

export const AUXILIARY_DISCLOSURE_FIELD_CATEGORIES = Object.freeze([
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

export const AUXILIARY_DISCLOSURE_CARRIERS = Object.freeze([
  'external-handoff',
  'fresh-recipient-sealed-export',
  'sanitized-local-export',
  'transparent-export',
]);

export const AUXILIARY_DISCLOSURE_CONFIRMATIONS = Object.freeze([
  'explicit-interactive',
  'explicit-noninteractive',
]);

// ADR 003 delegates the release maximum to a later measured profile. This
// lower exploratory cap is deliberately not a wire or product limit.
export const AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM = 64;

export const DISCLOSURE_ERROR_CODES = Object.freeze({
  INVALID_DOWNGRADE: 'disclosure-downgrade-invalid',
  INVALID_RECORD: 'disclosure-record-invalid',
  INVALID_RESULT: 'disclosure-result-invalid',
  RESOURCE_LIMIT: 'disclosure-resource-limit',
  UNSUPPORTED_OPERATING_PROFILE: 'disclosure-operating-profile-unsupported',
  UNSUPPORTED_PROFILE: 'disclosure-profile-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE]: 'V3 disclosure downgrade is invalid',
  [DISCLOSURE_ERROR_CODES.INVALID_RECORD]: 'V3 auxiliary disclosure record is invalid',
  [DISCLOSURE_ERROR_CODES.INVALID_RESULT]: 'V3 disclosure result is invalid',
  [DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT]: 'V3 disclosure resource limit exceeded',
  [DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE]: 'V3 operating profile is unsupported',
  [DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE]: 'V3 disclosure profile is unsupported',
});

const PROFILE_DEFINITIONS = Object.freeze({
  [DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized]: Object.freeze({
    disclosureProfileId: DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    intendedSemantics: 'independently-sealed-metadata-minimized',
    preOpenInspectability: 'bounded-outer-fields-only',
    recipientKeyPrivacy: DISCLOSURE_RESULT_VALUES.notEstablished,
    status: DISCLOSURE_STATUS,
  }),
  [DISCLOSURE_PROFILE_IDS.transparentAudit]: Object.freeze({
    disclosureProfileId: DISCLOSURE_PROFILE_IDS.transparentAudit,
    intendedSemantics: 'deliberately-linkable-transparent-audit',
    preOpenInspectability: 'structural-inspection-without-recipient-key',
    recipientKeyPrivacy: DISCLOSURE_RESULT_VALUES.notEstablished,
    status: DISCLOSURE_STATUS,
  }),
});

const OPERATING_PROFILE_KINDS = Object.freeze({
  [OPERATING_PROFILE_IDS.auditedArchive]: 'governed',
  [OPERATING_PROFILE_IDS.longTermArchive]: 'governed',
  [OPERATING_PROFILE_IDS.personalBackup]: 'personal',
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

export class DisclosureError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 disclosure error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'DisclosureError';
    this.code = code;
  }
}

function fail(code) {
  throw new DisclosureError(code);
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
  requireExactKeys(record, AUXILIARY_RECORD_FIELDS, DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  if (record.format !== 'quantum-vault-v3-auxiliary-disclosure-record/v1'
    || record.status !== DISCLOSURE_STATUS
    || record.localTransaction !== 'transaction-local-not-exported-by-default') {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }
  requireMember(
    record.disclosureClass,
    AUXILIARY_DISCLOSURE_CLASSES,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.intendedAudience,
    AUXILIARY_DISCLOSURE_AUDIENCES,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.carrier,
    AUXILIARY_DISCLOSURE_CARRIERS,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    record.confirmation,
    AUXILIARY_DISCLOSURE_CONFIRMATIONS,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  if (!Array.isArray(record.fieldCategories)
    || record.fieldCategories.length === 0
    || record.fieldCategories.length > AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.length
    || record.fieldCategories.some((entry) => !AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.includes(entry))
    || new Set(record.fieldCategories).size !== record.fieldCategories.length
    || JSON.stringify(record.fieldCategories) !== JSON.stringify([...record.fieldCategories].sort())) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }
  return Object.freeze({
    ...record,
    fieldCategories: Object.freeze([...record.fieldCategories]),
  });
}

export function getDisclosureProfile(profileId) {
  if (!Object.hasOwn(PROFILE_DEFINITIONS, profileId)) {
    fail(DISCLOSURE_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  return PROFILE_DEFINITIONS[profileId];
}

export function createAuxiliaryDisclosureRecord(input) {
  requireExactKeys(input, [
    'carrier',
    'confirmation',
    'disclosureClass',
    'fieldCategories',
    'intendedAudience',
  ], DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  requireMember(
    input.disclosureClass,
    AUXILIARY_DISCLOSURE_CLASSES,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.intendedAudience,
    AUXILIARY_DISCLOSURE_AUDIENCES,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.carrier,
    AUXILIARY_DISCLOSURE_CARRIERS,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  requireMember(
    input.confirmation,
    AUXILIARY_DISCLOSURE_CONFIRMATIONS,
    DISCLOSURE_ERROR_CODES.INVALID_RECORD,
  );
  if (!Array.isArray(input.fieldCategories)
    || input.fieldCategories.length === 0
    || input.fieldCategories.length > AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.length
    || input.fieldCategories.some((entry) => !AUXILIARY_DISCLOSURE_FIELD_CATEGORIES.includes(entry))
    || new Set(input.fieldCategories).size !== input.fieldCategories.length) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RECORD);
  }

  const record = {
    carrier: input.carrier,
    confirmation: input.confirmation,
    disclosureClass: input.disclosureClass,
    fieldCategories: [...input.fieldCategories].sort(),
    format: 'quantum-vault-v3-auxiliary-disclosure-record/v1',
    intendedAudience: input.intendedAudience,
    localTransaction: 'transaction-local-not-exported-by-default',
    status: DISCLOSURE_STATUS,
  };
  return snapshotAuxiliaryRecord(record);
}

export function createInitialDisclosureResult(input) {
  requireExactKeys(input, [
    'auxiliaryDisclosures',
    'observedCarrierProfile',
    'outerSchemaConformance',
    'visibleGeneration',
    'visiblePaddedSizeClass',
    'visibleSuite',
  ], DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  const profile = getDisclosureProfile(input.observedCarrierProfile);
  const outerSchemaConformance = requireMember(
    input.outerSchemaConformance,
    [DISCLOSURE_RESULT_VALUES.pass, DISCLOSURE_RESULT_VALUES.fail],
    DISCLOSURE_ERROR_CODES.INVALID_RESULT,
  );
  if (!Number.isSafeInteger(input.visibleGeneration)
    || input.visibleGeneration < 0
    || input.visibleGeneration > 255) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }
  requireAsciiId(input.visibleSuite, DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  if (!Array.isArray(input.auxiliaryDisclosures)) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }
  if (input.auxiliaryDisclosures.length > AUXILIARY_DISCLOSURE_DEVELOPMENT_MAXIMUM) {
    fail(DISCLOSURE_ERROR_CODES.RESOURCE_LIMIT);
  }
  const auxiliaryDisclosures = Object.freeze(
    input.auxiliaryDisclosures.map((record) => snapshotAuxiliaryRecord(record)),
  );

  const sealed = profile.disclosureProfileId
    === DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  if (sealed) {
    requireAsciiId(input.visiblePaddedSizeClass, DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  } else if (input.visiblePaddedSizeClass !== DISCLOSURE_RESULT_VALUES.notApplicable) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  }

  return Object.freeze({
    auxiliaryDisclosures,
    committedMinimumDisclosureFloor: DISCLOSURE_RESULT_VALUES.notEvaluated,
    floorSatisfied: DISCLOSURE_RESULT_VALUES.notEvaluated,
    format: 'quantum-vault-v3-disclosure-result/v1',
    noClearArchiveCohortTag: sealed
      ? outerSchemaConformance
      : DISCLOSURE_RESULT_VALUES.notEvaluated,
    observedCarrierProfile: profile.disclosureProfileId,
    outerSchemaConformance,
    preOpenState: sealed
      ? DISCLOSURE_RESULT_VALUES.locked
      : DISCLOSURE_RESULT_VALUES.transparent,
    recipientKeyPrivacy: DISCLOSURE_RESULT_VALUES.notEstablished,
    sizeCorrelation: sealed
      ? DISCLOSURE_RESULT_VALUES.visible
      : DISCLOSURE_RESULT_VALUES.notApplicable,
    status: DISCLOSURE_STATUS,
    visibleGeneration: input.visibleGeneration,
    visiblePaddedSizeClass: input.visiblePaddedSizeClass,
    visibleSuite: input.visibleSuite,
  });
}

function disclosureStrength(profileId) {
  getDisclosureProfile(profileId);
  return profileId === DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized ? 1 : 0;
}

export function evaluateDisclosureFloor(input) {
  requireExactKeys(input, [
    'committedMinimumDisclosureProfileId',
    'observedCarrierProfileId',
  ], DISCLOSURE_ERROR_CODES.INVALID_RESULT);
  const floor = getDisclosureProfile(input.committedMinimumDisclosureProfileId)
    .disclosureProfileId;
  const observed = getDisclosureProfile(input.observedCarrierProfileId)
    .disclosureProfileId;
  const satisfied = disclosureStrength(observed) >= disclosureStrength(floor);
  const irreversibleTransparentDisclosure = !satisfied
    && observed === DISCLOSURE_PROFILE_IDS.transparentAudit;

  return Object.freeze({
    committedMinimumDisclosureFloor: floor,
    floorSatisfied: satisfied
      ? DISCLOSURE_RESULT_VALUES.pass
      : DISCLOSURE_RESULT_VALUES.fail,
    observedCarrierProfile: observed,
    plaintextReleaseAllowedByDisclosureFloor: satisfied,
    reconstructionAllowedByDisclosureFloor: satisfied,
    shareCountingAllowedByDisclosureFloor: satisfied,
    status: DISCLOSURE_STATUS,
    transparentDisclosureWarning: irreversibleTransparentDisclosure
      ? 'published-transparent-material-cannot-be-recalled'
      : DISCLOSURE_RESULT_VALUES.notApplicable,
  });
}

export function getDisclosureDowngradeRequirements(input) {
  requireExactKeys(input, [
    'currentMinimumDisclosureProfileId',
    'operatingProfileId',
    'requestedMinimumDisclosureProfileId',
  ], DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE);
  const current = getDisclosureProfile(input.currentMinimumDisclosureProfileId)
    .disclosureProfileId;
  const requested = getDisclosureProfile(input.requestedMinimumDisclosureProfileId)
    .disclosureProfileId;
  if (disclosureStrength(requested) >= disclosureStrength(current)) {
    fail(DISCLOSURE_ERROR_CODES.INVALID_DOWNGRADE);
  }
  if (!Object.hasOwn(OPERATING_PROFILE_KINDS, input.operatingProfileId)) {
    fail(DISCLOSURE_ERROR_CODES.UNSUPPORTED_OPERATING_PROFILE);
  }

  const personal = OPERATING_PROFILE_KINDS[input.operatingProfileId] === 'personal';
  return Object.freeze({
    carrierOnlyChangeAllowed: false,
    continuityPurpose: 'policy-change',
    currentMinimumDisclosureProfileId: current,
    decisionType: personal
      ? DISCLOSURE_DOWNGRADE_DECISION_TYPES.local
      : DISCLOSURE_DOWNGRADE_DECISION_TYPES.governed,
    enabled: false,
    governanceResult: personal
      ? DISCLOSURE_RESULT_VALUES.notApplicable
      : DISCLOSURE_RESULT_VALUES.notEvaluated,
    inPlaceChangeAllowed: false,
    operatingProfileId: input.operatingProfileId,
    requestedMinimumDisclosureProfileId: requested,
    requiredMilestone: 'M4',
    requiresSuccessorState: true,
    status: DISCLOSURE_STATUS,
  });
}
