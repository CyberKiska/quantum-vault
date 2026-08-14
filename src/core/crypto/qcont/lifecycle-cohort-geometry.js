const AES_GCM_TAG_SIZE = 16;
const RS_MAX_CODEWORD = 255;
const MAX_UINT32 = 0xffffffff;

export const MAX_RECONSTRUCTED_CIPHERTEXT_BYTES = (1024 * 1024 * 1024) + (1024 * 1024);

export function normalizeHexString(value) {
  return String(value || '').trim().toLowerCase();
}

export function ensureSafeInteger(value, field, min = 0) {
  if (!Number.isSafeInteger(value) || value < min) throw new Error(`Invalid ${field}`);
  return value;
}

export function checkedAdd(left, right, field) {
  ensureSafeInteger(left, field, 0);
  ensureSafeInteger(right, field, 0);
  if (left > Number.MAX_SAFE_INTEGER - right) throw new Error(`${field} overflow`);
  return left + right;
}

function checkedMultiply(left, right, field) {
  ensureSafeInteger(left, field, 0);
  ensureSafeInteger(right, field, 0);
  if (left !== 0 && right > Math.floor(Number.MAX_SAFE_INTEGER / left)) {
    throw new Error(`${field} overflow`);
  }
  return left * right;
}

export function allocateBytes(length, field) {
  ensureSafeInteger(length, field, 0);
  try {
    return new Uint8Array(length);
  } catch {
    throw new Error(`Unable to allocate ${field}`);
  }
}

export function encryptedChunkLength(geometry, chunkIndex) {
  if (!geometry.isPerChunk) return geometry.ciphertextLength;
  const chunkStart = checkedMultiply(chunkIndex, geometry.chunkSize, 'QENC per-chunk offset');
  if (chunkStart >= geometry.payloadLength) {
    throw new Error('QENC per-chunk framing exceeds payloadLength');
  }
  const plainLength = Math.min(geometry.chunkSize, geometry.payloadLength - chunkStart);
  return checkedAdd(plainLength, AES_GCM_TAG_SIZE, 'QENC encrypted chunk length');
}

export function expectedFragmentLength(cipherLength, n, k) {
  if (n <= 0 || k <= 0 || n > RS_MAX_CODEWORD) throw new Error('RS parameters too large');
  const encodeSize = checkedMultiply(Math.floor(RS_MAX_CODEWORD / n), n, 'RS encode layout');
  const scaledInputSize = checkedMultiply(encodeSize, k, 'RS input layout');
  const inputSize = scaledInputSize / n;
  const symbolSize = inputSize / k;
  if (
    encodeSize === 0 ||
    !Number.isSafeInteger(inputSize) ||
    inputSize <= 0 ||
    !Number.isSafeInteger(symbolSize) ||
    symbolSize <= 0
  ) {
    throw new Error('Invalid RS layout');
  }
  const blocks = Math.ceil(cipherLength / inputSize);
  const fragmentLength = checkedMultiply(blocks, symbolSize, 'RS fragment length');
  if (fragmentLength > MAX_UINT32) throw new Error('RS fragment length exceeds len32 framing');
  return fragmentLength;
}

export function parseExactFragmentStream(bytes, geometry, n, k) {
  if (!(bytes instanceof Uint8Array)) throw new Error('Fragment stream must be Uint8Array');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fragments = [];
  let offset = 0;
  for (let chunkIndex = 0; chunkIndex < geometry.chunkCount; chunkIndex += 1) {
    const lengthEnd = checkedAdd(offset, 4, 'Fragment stream offset');
    if (lengthEnd > bytes.length) throw new Error('Fragment stream underflow');
    const fragmentLength = view.getUint32(offset, false);
    offset = lengthEnd;
    const fragmentEnd = checkedAdd(offset, fragmentLength, 'Fragment stream offset');
    if (fragmentEnd > bytes.length) throw new Error('Fragment length overflow');
    const expectedLength = expectedFragmentLength(encryptedChunkLength(geometry, chunkIndex), n, k);
    if (fragmentLength !== expectedLength) {
      throw new Error('Shard fragment length does not match authenticated RS layout');
    }
    fragments.push(bytes.subarray(offset, fragmentEnd));
    offset = fragmentEnd;
  }
  if (offset !== bytes.length) throw new Error('Fragment stream has trailing data');
  return fragments;
}

export function expectedFragmentStreamLength(geometry, n, k) {
  let total = 0;
  for (let chunkIndex = 0; chunkIndex < geometry.chunkCount; chunkIndex += 1) {
    const fragmentLength = expectedFragmentLength(encryptedChunkLength(geometry, chunkIndex), n, k);
    total = checkedAdd(total, 4, 'Fragment stream length');
    total = checkedAdd(total, fragmentLength, 'Fragment stream length');
  }
  return total;
}
