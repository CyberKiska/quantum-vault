import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';
import {
  bytesFromProviderTestHex,
  hexFromProviderTestBytes,
} from './public-test-vectors.js';

export const V3_NODE_EXACT_RUNTIME = 'v24.19.0';

export function passedPublicTest(id, operationId, evidence) {
  return {
    evidence,
    id,
    operationId,
    result: 'passed',
  };
}

export function unsupportedPublicTest(id, operationId, evidence) {
  return {
    evidence,
    id,
    operationId,
    result: 'unsupported',
  };
}

export function unsupportedUnlessExactNodeRuntime(runtimeVersion, id, operationId) {
  if (runtimeVersion === V3_NODE_EXACT_RUNTIME) return null;
  return unsupportedPublicTest(id, operationId, ['exact-node-24.19.0-required']);
}

export function assertNotCancelled(signal) {
  if (signal?.aborted === true) {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.CANCELLED);
  }
}

export function equalPublicTestBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.byteLength !== right.byteLength) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

export function assertPublicTestHex(actual, expectedHex) {
  const expected = bytesFromProviderTestHex(expectedHex);
  if (!equalPublicTestBytes(actual, expected)) throw new Error('provider public KAT mismatch');
}

export function assertPublicTestLength(value, expected) {
  if (!(value instanceof Uint8Array) || value.byteLength !== expected) {
    throw new Error('provider public KAT output length mismatch');
  }
}

export function wipeProviderTestBytes(...values) {
  for (const value of values) {
    if (value instanceof Uint8Array) {
      try { value.fill(0); } catch { /* detached or immutable test view */ }
    }
  }
}

export function publicTestHex(value) {
  return hexFromProviderTestBytes(value);
}
