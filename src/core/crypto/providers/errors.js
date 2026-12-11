export const PROVIDER_ERROR_CODES = Object.freeze({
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
  [PROVIDER_ERROR_CODES.AUTHENTICATION_FAILED]: 'V3 provider authentication failed',
  [PROVIDER_ERROR_CODES.CANCELLED]: 'V3 provider work was cancelled',
  [PROVIDER_ERROR_CODES.INVALID_CONTRACT]: 'V3 provider contract is invalid',
  [PROVIDER_ERROR_CODES.INVALID_INPUT]: 'V3 provider input is invalid',
  [PROVIDER_ERROR_CODES.KEY_WRAP_INTEGRITY_FAILED]: 'V3 provider key-wrap integrity failed',
  [PROVIDER_ERROR_CODES.OPERATION_FAILED]: 'V3 provider operation failed',
  [PROVIDER_ERROR_CODES.PROBE_FAILED]: 'V3 provider capability probe failed',
  [PROVIDER_ERROR_CODES.UNSUPPORTED]: 'V3 provider operation is unsupported',
});

export class ProviderBoundaryError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 provider error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'ProviderBoundaryError';
    this.code = code;
  }
}

export function createProviderBoundaryError(code) {
  return new ProviderBoundaryError(code);
}

export function normalizeProviderProbeFailure(error) {
  if (error instanceof ProviderBoundaryError) return error;
  return createProviderBoundaryError(PROVIDER_ERROR_CODES.PROBE_FAILED);
}

export function normalizeProviderOperationFailure(error, fallbackCode = PROVIDER_ERROR_CODES.OPERATION_FAILED) {
  if (error instanceof ProviderBoundaryError) return error;
  return createProviderBoundaryError(fallbackCode);
}
