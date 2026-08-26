export const V3_PROVIDER_ERROR_CODES = Object.freeze({
  AUTHENTICATION_FAILED: 'provider-authentication-failed',
  CANCELLED: 'provider-cancelled',
  INVALID_CONTRACT: 'provider-contract-invalid',
  INVALID_INPUT: 'provider-input-invalid',
  KEY_WRAP_INTEGRITY_FAILED: 'provider-key-wrap-integrity-failed',
  OPERATION_FAILED: 'provider-operation-failed',
  PROBE_FAILED: 'provider-probe-failed',
  UNSUPPORTED: 'provider-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_PROVIDER_ERROR_CODES.AUTHENTICATION_FAILED]: 'V3 provider authentication failed',
  [V3_PROVIDER_ERROR_CODES.CANCELLED]: 'V3 provider work was cancelled',
  [V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT]: 'V3 provider contract is invalid',
  [V3_PROVIDER_ERROR_CODES.INVALID_INPUT]: 'V3 provider input is invalid',
  [V3_PROVIDER_ERROR_CODES.KEY_WRAP_INTEGRITY_FAILED]: 'V3 provider key-wrap integrity failed',
  [V3_PROVIDER_ERROR_CODES.OPERATION_FAILED]: 'V3 provider operation failed',
  [V3_PROVIDER_ERROR_CODES.PROBE_FAILED]: 'V3 provider capability probe failed',
  [V3_PROVIDER_ERROR_CODES.UNSUPPORTED]: 'V3 provider operation is unsupported',
});

export class V3ProviderBoundaryError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 provider error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'V3ProviderBoundaryError';
    this.code = code;
  }
}

export function createV3ProviderBoundaryError(code) {
  return new V3ProviderBoundaryError(code);
}

export function normalizeV3ProviderProbeFailure(error) {
  if (error instanceof V3ProviderBoundaryError) return error;
  return createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.PROBE_FAILED);
}

export function normalizeV3ProviderOperationFailure(error, fallbackCode = V3_PROVIDER_ERROR_CODES.OPERATION_FAILED) {
  if (error instanceof V3ProviderBoundaryError) return error;
  return createV3ProviderBoundaryError(fallbackCode);
}
