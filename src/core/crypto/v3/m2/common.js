export const V3_M2_STATUS = 'exploratory-disabled';
export const V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES = 64 * 1024 * 1024;

export const V3_M2_ERROR_CODES = Object.freeze({
  CANCELLED: 'cancelled',
  CONTEXT_MISMATCH: 'context-mismatch',
  FIXITY_FAILED: 'fixity-failed',
  FORMAT_INVALID: 'format-invalid',
  INSUFFICIENT_FRAGMENT_COVERAGE: 'insufficient-fragment-coverage',
  INSUFFICIENT_SHARE_COVERAGE: 'insufficient-share-coverage',
  LOCKED_OR_CORRUPT: 'locked-or-corrupt',
  OPERATION_FAILED: 'operation-failed',
  PAYLOAD_AUTHENTICATION_FAILED: 'payload-authentication-failed',
  POLICY_INELIGIBLE: 'policy-ineligible',
  PROVIDER_FAILURE: 'provider-failure',
  RESOURCE_LIMIT: 'resource-limit',
  SLOT_AUTHENTICATION_FAILED: 'slot-authentication-failed',
  STAGING_FAILED: 'staging-failed',
  UNANCHORED: 'unanchored',
  UNSUPPORTED_GENERATION: 'unsupported-generation',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const MESSAGES = Object.freeze({
  [V3_M2_ERROR_CODES.CANCELLED]: 'V3 M2 work was cancelled',
  [V3_M2_ERROR_CODES.CONTEXT_MISMATCH]: 'V3 M2 authenticated context does not match',
  [V3_M2_ERROR_CODES.FIXITY_FAILED]: 'V3 M2 authenticated bytes are inconsistent',
  [V3_M2_ERROR_CODES.FORMAT_INVALID]: 'V3 M2 format is invalid',
  [V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE]:
    'V3 M2 fragment coverage is insufficient',
  [V3_M2_ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE]: 'V3 M2 share coverage is insufficient',
  [V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT]: 'V3 M2 sealed input is locked or corrupt',
  [V3_M2_ERROR_CODES.OPERATION_FAILED]: 'V3 M2 cryptographic operation failed',
  [V3_M2_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED]:
    'V3 M2 payload authentication failed',
  [V3_M2_ERROR_CODES.POLICY_INELIGIBLE]: 'V3 M2 recovery is not policy eligible',
  [V3_M2_ERROR_CODES.PROVIDER_FAILURE]: 'V3 M2 provider preflight failed',
  [V3_M2_ERROR_CODES.RESOURCE_LIMIT]: 'V3 M2 resource limit exceeded',
  [V3_M2_ERROR_CODES.SLOT_AUTHENTICATION_FAILED]: 'V3 M2 slot authentication failed',
  [V3_M2_ERROR_CODES.STAGING_FAILED]: 'V3 M2 plaintext staging failed',
  [V3_M2_ERROR_CODES.UNANCHORED]: 'V3 M2 recovery distribution is not independently anchored',
  [V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION]: 'V3 M2 generation is unsupported',
  [V3_M2_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 M2 suite is unsupported',
});

export class V3M2Error extends Error {
  constructor(code, detail) {
    if (!Object.hasOwn(MESSAGES, code)) throw new TypeError('unknown V3 M2 error code');
    super(MESSAGES[code]);
    this.name = 'V3M2Error';
    this.code = code;
    if (detail !== undefined) this.detail = detail;
  }
}

export function failV3M2(code, detail) {
  throw new V3M2Error(code, detail);
}

export function checkV3M2Cancellation(signal) {
  if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
}

export function requireUnsharedBytes(value, expectedLength = undefined) {
  const shared = typeof SharedArrayBuffer === 'function' && value?.buffer instanceof SharedArrayBuffer;
  if (!(value instanceof Uint8Array)
    || shared
    || (expectedLength !== undefined && value.byteLength !== expectedLength)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function disabledV3M2Result(fields) {
  const result = Object.defineProperties({}, Object.getOwnPropertyDescriptors(fields));
  Object.assign(result, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    plaintextReleaseEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_M2_STATUS,
  });
  return Object.freeze(result);
}

export function checkedV3M2Add(left, right, maximum) {
  const sum = BigInt(left) + BigInt(right);
  if (sum > BigInt(maximum)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  return sum;
}
