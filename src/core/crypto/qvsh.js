import { timingSafeEqual } from './bytes.js';
import {
  DIGEST_PURPOSES,
  createTypedReference,
  digestHashFrame,
} from './digest-profile.js';
import {
  ERROR_CODES,
  checkCancellation,
  disabledResult,
  failQv,
  requireUnsharedBytes,
} from './common.js';

export const QVSH_BYTES = 41;
export const QVSH_PROFILE_ID = 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1';
const MAGIC = new Uint8Array([0x51, 0x56, 0x53, 0x48]);
const RETAINED_SHARES = new WeakMap();

// Branch-free on both operands: masks replace the tests on secret bits. Constant-flow in the source, not a
// constant-time claim: the JavaScript engine's code generation is not controlled here.
export function multiplyShamirField(left, right) {
  let a = left;
  let b = right;
  let result = 0;
  for (let index = 0; index < 8; index += 1) {
    result ^= a & -(b & 1);
    a = ((a << 1) & 0xff) ^ (0x1b & -(a >>> 7));
    b >>>= 1;
  }
  return result;
}
const multiply = multiplyShamirField;

function power(value, exponent) {
  let result = 1;
  let base = value;
  let remaining = exponent;
  while (remaining > 0) {
    if (remaining & 1) result = multiply(result, base);
    base = multiply(base, base);
    remaining >>>= 1;
  }
  return result;
}

function inverse(value) {
  if (value === 0) failQv(ERROR_CODES.FORMAT_INVALID);
  return power(value, 254);
}

function commitment(bytes, coordinate, digestProvider, signal) {
  checkCancellation(signal);
  const digest = digestHashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: QVSH_PROFILE_ID }),
      Object.freeze({ id: 2, type: 'UINT64', value: coordinate }),
      Object.freeze({ id: 3, type: 'UINT64', value: QVSH_BYTES }),
      Object.freeze({ id: 4, type: 'OCTETS', value: bytes }),
    ]),
    purpose: DIGEST_PURPOSES.shareCommitment,
    signal,
  });
  return createTypedReference({ digest, purpose: DIGEST_PURPOSES.shareCommitment });
}

export function writeQvsh({ coordinate, digestProvider, evaluations, signal }) {
  checkCancellation(signal);
  if (!Number.isSafeInteger(coordinate) || coordinate < 1 || coordinate > 255) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  const snapshot = Uint8Array.from(requireUnsharedBytes(evaluations, 32));
  const bytes = new Uint8Array(QVSH_BYTES);
  bytes.set(MAGIC);
  new DataView(bytes.buffer).setUint16(4, 1, false);
  bytes[8] = coordinate;
  bytes.set(snapshot, 9);
  snapshot.fill(0);
  try {
    return readQvsh({ bytes, digestProvider, signal });
  } finally { bytes.fill(0); }
}

export function readQvsh({ bytes, digestProvider, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes, QVSH_BYTES);
  const input = Uint8Array.from(bytes);
  let evaluations;
  try {
    const view = new DataView(input.buffer);
    if (!timingSafeEqual(input.subarray(0, 4), MAGIC)
      || view.getUint16(4, false) !== 1
      || view.getUint16(6, false) !== 0
      || input[8] === 0) failQv(ERROR_CODES.FORMAT_INVALID);
    evaluations = input.slice(9);
    const shareCommitment = digestProvider
      ? commitment(input, input[8], digestProvider, signal) : null;
    const result = disabledResult({
      get bytes() { return Uint8Array.from(input); },
      coordinate: input[8],
      get evaluations() { return Uint8Array.from(evaluations); },
      shareCommitment,
    });
    RETAINED_SHARES.set(result, { evaluations, input });
    return result;
  } catch (error) {
    input.fill(0);
    evaluations?.fill(0);
    throw error;
  }
}

export function disposeQvsh({ share }) {
  const retained = RETAINED_SHARES.get(share);
  if (!retained) failQv(ERROR_CODES.FORMAT_INVALID);
  retained.evaluations.fill(0);
  retained.input.fill(0);
  RETAINED_SHARES.delete(share);
  return true;
}

export async function writeQvshSet({
  digestProvider,
  randomBytes,
  secret,
  shareCount,
  signal,
  threshold,
}) {
  checkCancellation(signal);
  if (typeof randomBytes !== 'function'
    || !Number.isSafeInteger(threshold)
    || !Number.isSafeInteger(shareCount)
    || threshold < 2
    || threshold >= shareCount
    || shareCount > 255) failQv(ERROR_CODES.FORMAT_INVALID);
  const secretSnapshot = Uint8Array.from(requireUnsharedBytes(secret, 32));
  let coefficients;
  let coefficientOutput;
  const evaluations = [];
  try {
    coefficientOutput = await randomBytes({ bytes: 32 * (threshold - 1), signal });
    checkCancellation(signal);
    coefficients = Uint8Array.from(requireUnsharedBytes(
      coefficientOutput, 32 * (threshold - 1),
    ));
    for (let coordinate = 1; coordinate <= shareCount; coordinate += 1) {
      const values = new Uint8Array(32);
      for (let byteIndex = 0; byteIndex < 32; byteIndex += 1) {
        let value = secretSnapshot[byteIndex];
        let coordinatePower = coordinate;
        for (let degree = 1; degree < threshold; degree += 1) {
          checkCancellation(signal);
          value ^= multiply(coefficients[((degree - 1) * 32) + byteIndex], coordinatePower);
          coordinatePower = multiply(coordinatePower, coordinate);
        }
        values[byteIndex] = value;
      }
      evaluations.push(values);
    }
    return Object.freeze(evaluations.map((values, index) => writeQvsh({
      coordinate: index + 1,
      digestProvider,
      evaluations: values,
      signal,
    })));
  } finally {
    secretSnapshot.fill(0);
    coefficientOutput?.fill(0);
    coefficients?.fill(0);
    for (const values of evaluations) values.fill(0);
  }
}

function evaluate(basis, target, byteIndex, signal) {
  let result = 0;
  for (let index = 0; index < basis.length; index += 1) {
    checkCancellation(signal);
    let coefficient = 1;
    for (let other = 0; other < basis.length; other += 1) {
      if (other === index) continue;
      checkCancellation(signal);
      coefficient = multiply(
        coefficient,
        multiply(target ^ basis[other].coordinate, inverse(basis[index].coordinate ^ basis[other].coordinate)),
      );
    }
    result ^= multiply(basis[index].evaluations[byteIndex], coefficient);
  }
  return result;
}

export function withReconstructedSecret({
  authenticatedShares,
  consume,
  shareCount,
  signal,
  testOnlyWorkCounter,
  threshold,
}) {
  checkCancellation(signal);
  if (!Array.isArray(authenticatedShares)
    || typeof consume !== 'function'
    || !Number.isSafeInteger(threshold)
    || !Number.isSafeInteger(shareCount)
    || threshold < 2
    || threshold >= shareCount
    || shareCount > 255
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter
        || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) failQv(ERROR_CODES.FORMAT_INVALID);
  const unique = new Map();
  try {
    for (const candidate of authenticatedShares) {
      checkCancellation(signal);
      const parsed = candidate?.coordinate === undefined
        ? readQvsh({ bytes: candidate, signal }) : candidate;
      if (!Number.isSafeInteger(parsed.coordinate)
        || parsed.coordinate < 1
        || parsed.coordinate > shareCount) failQv(ERROR_CODES.CONTEXT_MISMATCH);
      const evaluations = Uint8Array.from(requireUnsharedBytes(parsed.evaluations, 32));
      const existing = unique.get(parsed.coordinate);
      if (existing && !timingSafeEqual(existing.evaluations, evaluations)) {
        evaluations.fill(0);
        failQv(ERROR_CODES.CONTEXT_MISMATCH);
      }
      if (existing) evaluations.fill(0);
      else unique.set(parsed.coordinate, { coordinate: parsed.coordinate, evaluations });
    }
    const ordered = [...unique.values()].sort((left, right) => left.coordinate - right.coordinate);
    if (ordered.length < threshold) failQv(ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE);
    const basis = ordered.slice(0, threshold);
    const secret = new Uint8Array(32);
    for (let byteIndex = 0; byteIndex < secret.byteLength; byteIndex += 1) {
      secret[byteIndex] = evaluate(basis, 0, byteIndex, signal);
    }
    let mismatch = 0;
    let extraEvaluations = 0;
    let extraByteComparisons = 0;
    for (const extra of ordered.slice(threshold)) {
      checkCancellation(signal);
      extraEvaluations += 1;
      for (let byteIndex = 0; byteIndex < 32; byteIndex += 1) {
        mismatch |= evaluate(basis, extra.coordinate, byteIndex, signal)
          ^ extra.evaluations[byteIndex];
        extraByteComparisons += 1;
      }
    }
    if (testOnlyWorkCounter !== undefined) {
      testOnlyWorkCounter.extraEvaluations = extraEvaluations;
      testOnlyWorkCounter.extraByteComparisons = extraByteComparisons;
    }
    if (mismatch !== 0) {
      secret.fill(0);
      failQv(ERROR_CODES.FIXITY_FAILED);
    }
    checkCancellation(signal);
    try {
      return consume(secret, Object.freeze({
        basisCoordinates: Object.freeze(basis.map((share) => share.coordinate)),
        extraByteComparisons,
        extraEvaluations,
      }));
    } finally {
      secret.fill(0);
    }
  } finally {
    for (const share of unique.values()) share.evaluations.fill(0);
  }
}

export const QVSH_TEST_ONLY_FIELD = Object.freeze({ inverse, multiply });
