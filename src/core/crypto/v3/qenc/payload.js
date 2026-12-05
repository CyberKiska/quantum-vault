import { fromHex, timingSafeEqual, toHex } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { compareV3TypedReferences, createExploratoryV3TypedReference, digestExploratoryV3HashFrameStreaming,
  V3_DIGEST_PURPOSES } from '../digest-profile.js';
import {
  assertV3ExploratoryDigestProvider,
} from '../providers/digest-operation.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  failV3M2,
} from '../m2/common.js';
import { isExploratoryV3ImmutableByteSource, readExploratoryV3ByteSource } from '../m2/byte-source.js';
import {
  createExploratoryV3BoundedPrivateBufferTracker,
  createExploratoryV3EncryptedTransactionalSpool,
  rollbackExploratoryV3EncryptedTransactionalSpool,
} from '../m2/transactional-spool.js';
import { createExploratoryV3QvrpValidationSink } from '../m2/qvrp.js';
import { V3_QENC_CONTEXTS, encodeExploratoryV3QencContext } from './contexts.js';
import {
  V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
  V3_QENC_ERROR_CODES,
  V3QencError,
  encodeExploratoryV3PayloadFrame,
  encodeExploratoryV3PayloadFramePrefix,
  V3_PAYLOAD_FRAME_PROFILE_ID,
  isExploratoryV3PayloadFrameSource,
  payloadRecordAadFields,
  readExploratoryV3PayloadFrame,
} from './framing.js';

export const V3_PAYLOAD_OPERATIONS_STATUS = 'exploratory-disabled';
export const V3_PAYLOAD_RECORD_MAXIMUM_BYTES = 1024 * 1024;
export const V3_PAYLOAD_TWO_PASS_MINIMUM_BYTES =
  V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES + 1;
export const V3_PAYLOAD_QVRP_SPOOL_PURPOSE = 'validated-qvrp-before-stage12-release';

export const V3_PAYLOAD_ERROR_CODES = Object.freeze({
  CANCELLED: 'cancelled',
  FIXITY_FAILED: 'fixity-failed',
  FORMAT_INVALID: 'format-invalid',
  OPERATION_FAILED: 'operation-failed',
  PAYLOAD_AUTHENTICATION_FAILED: 'payload-authentication-failed',
  POLICY_INELIGIBLE: 'policy-ineligible',
  REPRESENTATION_INVALID: 'representation-invalid',
  RESOURCE_LIMIT: 'resource-limit',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_PAYLOAD_ERROR_CODES.CANCELLED]: 'V3 payload work was cancelled',
  [V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED]: 'V3 payload identity did not match',
  [V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID]: 'V3 payload input is invalid',
  [V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED]: 'V3 payload operation failed',
  [V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED]: 'V3 payload did not authenticate',
  [V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE]: 'V3 plaintext release is not authorized',
  [V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID]: 'V3 representation validation failed',
  [V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT]: 'V3 payload resource limit exceeded',
});

export class V3PayloadError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 payload error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3PayloadError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3PayloadError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
}

function requireBytes(value, length) {
  const shared = typeof SharedArrayBuffer === 'function'
    && value?.buffer instanceof SharedArrayBuffer;
  if (!(value instanceof Uint8Array)
    || shared
    || (length !== undefined && value.byteLength !== length)) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

function lowerHex(value, length) {
  if (typeof value !== 'string'
    || value.length !== length * 2
    || !/^[0-9a-f]+$/.test(value)) fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  return value;
}

function wipe(...values) {
  for (const value of values) {
    if (value instanceof Uint8Array) {
      try { value.fill(0); } catch { /* detached provider or caller view */ }
    }
  }
}

function normalizeOperations(operations) {
  exactKeys(operations, [
    'conformingBytesEnabled',
    'decryptRecord',
    'encryptRecord',
    'kmac256',
    'operationallyEnabled',
    'productionEligible',
    'releaseEligible',
    'status',
  ]);
  if (operations.status !== V3_PAYLOAD_OPERATIONS_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || typeof operations.decryptRecord !== 'function'
    || typeof operations.encryptRecord !== 'function'
    || typeof operations.kmac256 !== 'function') fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  return operations;
}

function normalizeTransactionalSpoolOperations(operations) {
  exactKeys(operations, [
    'conformingBytesEnabled', 'createStore', 'decryptRecord', 'encryptRecord', 'finishStore',
    'operationallyEnabled', 'productionEligible', 'quarantineStore', 'randomBytes',
    'readStore', 'releaseEligible', 'removeStore', 'status', 'writeStore',
  ]);
  if (operations.status !== 'exploratory-disabled'
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || [
      operations.createStore, operations.decryptRecord, operations.encryptRecord,
      operations.finishStore, operations.quarantineStore, operations.randomBytes,
      operations.readStore, operations.removeStore, operations.writeStore,
    ].some((operation) => typeof operation !== 'function')) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

export function defineExploratoryV3PayloadOperations({ decryptRecord, encryptRecord, kmac256 }) {
  if (typeof decryptRecord !== 'function'
    || typeof encryptRecord !== 'function'
    || typeof kmac256 !== 'function') throw new TypeError('payload operations must be functions');
  return Object.freeze({
    conformingBytesEnabled: false,
    decryptRecord,
    encryptRecord,
    kmac256,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_PAYLOAD_OPERATIONS_STATUS,
  });
}

async function kmac(operations, key, input, outputBytes, customization, signal) {
  checkCancelled(signal);
  const keyInput = Uint8Array.from(key);
  const messageInput = Uint8Array.from(input);
  const expectedKey = Uint8Array.from(keyInput);
  const expectedMessage = Uint8Array.from(messageInput);
  let output;
  let snapshot;
  try {
    output = await operations.kmac256({
      customization,
      input: messageInput,
      key: keyInput,
      outputBytes,
      signal,
    });
    checkCancelled(signal);
    if (!timingSafeEqual(keyInput, expectedKey)
      || !timingSafeEqual(messageInput, expectedMessage)) {
      fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
    }
    requireBytes(output, outputBytes);
    snapshot = Uint8Array.from(output);
  } catch (error) {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    if (error instanceof V3PayloadError) throw error;
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } finally {
    wipe(expectedKey, expectedMessage, keyInput, messageInput, output);
  }
  checkCancelled(signal);
  return snapshot;
}

async function derivePayloadKeys({ dek, header, operations, signal }) {
  const context = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadKey, [
    header.cryptoSuiteId,
    header.payloadSuiteId,
    fromHex(header.archiveId),
    fromHex(header.payloadDomain),
    header,
  ]);
  let encryptionKey;
  let ivKey;
  let noncePrefix;
  try {
    encryptionKey = await kmac(
      operations, dek, context, 32, 'QV-v3 payload encryption key', signal,
    );
    ivKey = await kmac(operations, dek, context, 32, 'QV-v3 payload IV key', signal);
    noncePrefix = await kmac(
      operations,
      ivKey,
      fromHex(header.payloadDomain),
      8,
      'QV-v3 payload nonce prefix',
      signal,
    );
    return Object.freeze({ encryptionKey, ivKey, noncePrefix });
  } catch (error) {
    wipe(encryptionKey, ivKey, noncePrefix);
    throw error;
  }
}

function recordNonce(prefix, index) {
  requireBytes(prefix, 8);
  if (!Number.isSafeInteger(index) || index < 0 || index > 16_383) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  const nonce = new Uint8Array(12);
  nonce.set(prefix);
  new DataView(nonce.buffer).setUint32(8, index, false);
  return nonce;
}

function recordAad(header, index, recordLength, recordCount) {
  return encodeExploratoryV3QencContext(
    V3_QENC_CONTEXTS.payloadChunkAad,
    payloadRecordAadFields({
      ciphertextLength: recordLength,
      header,
      index,
      plaintextLength: recordLength,
      recordCount,
    }).map(({ value }) => value),
  );
}

function buildHeader({ archiveId, payloadDomain, plaintextLength, representationRootRef }) {
  lowerHex(archiveId, 32);
  requireBytes(payloadDomain, 32);
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < 0) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  exactKeys(representationRootRef, ['digestAlgorithm', 'digestValue', 'objectType']);
  if (representationRootRef.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || representationRootRef.objectType !== 'representation-manifest'
    || !/^[0-9a-f]{128}$/.test(representationRootRef.digestValue)) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  const chunkCount = plaintextLength === 0
    ? 1
    : Math.ceil(plaintextLength / V3_PAYLOAD_RECORD_MAXIMUM_BYTES);
  if (chunkCount > 16_384) fail(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT);
  const representationReference = Object.freeze({
    digestAlgorithm: representationRootRef.digestAlgorithm,
    digestValue: representationRootRef.digestValue,
    objectType: representationRootRef.objectType,
  });
  return Object.freeze({
    archiveId,
    chunkCount,
    chunkPlaintextMaximumBytes: V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: toHex(payloadDomain),
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength,
    representationRootRef: representationReference,
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  });
}

function assertInMemoryFrameFits(header) {
  const headerBytes = canonicalizeJsonToBytes(header).byteLength;
  const total = 24 + headerBytes + header.plaintextLength + (header.chunkCount * 24);
  if (!Number.isSafeInteger(total)
    || total > V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES) {
    fail(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT);
  }
}

function mapFramingError(error) {
  if (!(error instanceof V3QencError)) throw error;
  if (error.code === V3_QENC_ERROR_CODES.CANCELLED) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
  if (error.code === V3_QENC_ERROR_CODES.RESOURCE_LIMIT) fail(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT);
  fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
}

function createRawSha3Stream(digestProvider, signal) {
  checkCancelled(signal);
  try {
    assertV3ExploratoryDigestProvider(digestProvider);
    return digestProvider.createStream({ signal });
  } catch {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  }
}

function updateRawSha3(stream, bytes, signal) {
  checkCancelled(signal);
  if (bytes.byteLength === 0) return;
  const input = Uint8Array.from(bytes);
  const expected = Uint8Array.from(input);
  try {
    stream.update(input);
    checkCancelled(signal);
    if (!timingSafeEqual(input, expected)) fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } catch (error) {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    if (error instanceof V3PayloadError) throw error;
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } finally { wipe(expected, input); }
}

function finalizeRawSha3(stream, signal) {
  checkCancelled(signal);
  let output;
  try {
    output = stream.finalize();
    checkCancelled(signal);
    requireBytes(output, 64);
    return Uint8Array.from(output);
  } catch (error) {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    if (error instanceof V3PayloadError) throw error;
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } finally { wipe(output); }
}

async function readPayloadSourcePart({ length, offset, signal, source }) {
  try {
    return await readExploratoryV3ByteSource({ length, offset, signal, source });
  } catch (error) {
    if (signal?.aborted
      || (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.CANCELLED)) {
      fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    }
    if (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT) {
      fail(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT);
    }
    fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
  }
}

async function readExpectedPayloadSourcePart({
  expected,
  length,
  offset,
  rawSha3,
  signal,
  source,
}) {
  const bytes = await readPayloadSourcePart({ length, offset, signal, source });
  try {
    if (expected !== undefined && !timingSafeEqual(bytes, expected)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    updateRawSha3(rawSha3, bytes, signal);
    return Uint8Array.from(bytes);
  } finally { wipe(bytes); }
}

function payloadRecordPrefix(record) {
  const bytes = new Uint8Array(8);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, record.index, false);
  view.setUint32(4, record.ciphertextLength, false);
  return bytes;
}

async function decryptPayloadSourceRecord({
  keys,
  parsed,
  passState,
  rawSha3,
  record,
  operations,
  signal,
}) {
  const expectedPrefix = payloadRecordPrefix(record);
  let aad;
  let ciphertext;
  let ciphertextInput;
  let expectedAad;
  let expectedCiphertext;
  let expectedKey;
  let expectedNonce;
  let expectedTag;
  let keyInput;
  let nonce;
  let output;
  let plaintext;
  let prefix;
  let tag;
  let tagInput;
  try {
    prefix = await readExpectedPayloadSourcePart({
      expected: expectedPrefix,
      length: expectedPrefix.byteLength,
      offset: record.prefixOffset,
      rawSha3,
      signal,
      source: parsed.source,
    });
    ciphertext = record.ciphertextLength === 0
      ? new Uint8Array(0)
      : await readExpectedPayloadSourcePart({
        length: record.ciphertextLength,
        offset: record.ciphertextOffset,
        rawSha3,
        signal,
        source: parsed.source,
      });
    tag = await readExpectedPayloadSourcePart({
      length: 16,
      offset: record.tagOffset,
      rawSha3,
      signal,
      source: parsed.source,
    });
    keyInput = Uint8Array.from(keys.encryptionKey);
    ciphertextInput = Uint8Array.from(ciphertext);
    tagInput = Uint8Array.from(tag);
    nonce = recordNonce(keys.noncePrefix, record.index);
    aad = recordAad(
      parsed.header,
      record.index,
      record.ciphertextLength,
      parsed.records.length,
    );
    expectedAad = Uint8Array.from(aad);
    expectedCiphertext = Uint8Array.from(ciphertextInput);
    expectedKey = Uint8Array.from(keyInput);
    expectedNonce = Uint8Array.from(nonce);
    expectedTag = Uint8Array.from(tagInput);
    try {
      passState.decryptions += 1;
      output = await operations.decryptRecord({
        aad,
        ciphertext: ciphertextInput,
        key: keyInput,
        nonce,
        signal,
        tag: tagInput,
      });
      checkCancelled(signal);
      if (!timingSafeEqual(aad, expectedAad)
        || !timingSafeEqual(ciphertextInput, expectedCiphertext)
        || !timingSafeEqual(keyInput, expectedKey)
        || !timingSafeEqual(nonce, expectedNonce)
        || !timingSafeEqual(tagInput, expectedTag)) {
        fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
      }
      requireBytes(output, record.ciphertextLength);
      plaintext = Uint8Array.from(output);
      return plaintext;
    } catch (error) {
      wipe(plaintext);
      if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
      if (error instanceof V3PayloadError) throw error;
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
  } finally {
    wipe(aad, ciphertext, ciphertextInput, expectedAad, expectedCiphertext, expectedKey,
      expectedNonce, expectedPrefix, expectedTag, keyInput, nonce, output, prefix, tag, tagInput);
  }
}

async function* authenticatedPayloadSourceRecords({
  keys,
  parsed,
  passState,
  operations,
  signal,
  tee,
  transferPlaintextOwnership = false,
}) {
  const rawSha3 = createRawSha3Stream(passState.digestProvider, signal);
  let header;
  let prefix;
  let plaintextOffset = 0;
  try {
    prefix = await readExpectedPayloadSourcePart({
      expected: parsed.prefixBytes,
      length: parsed.prefixBytes.byteLength,
      offset: 0n,
      rawSha3,
      signal,
      source: parsed.source,
    });
    header = await readExpectedPayloadSourcePart({
      expected: parsed.headerBytes,
      length: parsed.headerBytes.byteLength,
      offset: BigInt(parsed.prefixBytes.byteLength),
      rawSha3,
      signal,
      source: parsed.source,
    });
    for (const record of parsed.records) {
      checkCancelled(signal);
      let plaintext = await decryptPayloadSourceRecord({
        keys,
        operations,
        parsed,
        passState,
        rawSha3,
        record,
        signal,
      });
      let yieldedPlaintext;
      try {
        if (tee !== undefined) {
          const teeInput = Uint8Array.from(plaintext);
          try {
            await tee({ bytes: teeInput, offset: plaintextOffset, signal });
            checkCancelled(signal);
            if (!timingSafeEqual(teeInput, plaintext)) {
              fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
            }
          } finally { wipe(teeInput); }
        }
        plaintextOffset += plaintext.byteLength;
        if (transferPlaintextOwnership) {
          yieldedPlaintext = plaintext;
          plaintext = undefined;
        } else {
          yieldedPlaintext = Uint8Array.from(plaintext);
          wipe(plaintext);
        }
        yield yieldedPlaintext;
      } finally {
        wipe(plaintext);
        if (!transferPlaintextOwnership) wipe(yieldedPlaintext);
      }
    }
    if (plaintextOffset !== parsed.header.plaintextLength) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    passState.rawSha3_512 = finalizeRawSha3(rawSha3, signal);
    passState.complete = true;
  } finally { wipe(header, prefix); }
}

async function authenticateAndDiscardPayloadSource(options) {
  for await (const plaintext of authenticatedPayloadSourceRecords(options)) {
    checkCancelled(options.signal);
    if (!(plaintext instanceof Uint8Array)) fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  }
}

function latentDrainSource(source) {
  const iterator = source[Symbol.asyncIterator]();
  let done = false;
  let sourceError;

  async function next() {
    if (done) return Object.freeze({ done: true, value: undefined });
    try {
      const step = await iterator.next();
      if (!step || typeof step !== 'object') {
        fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
      }
      if (step.done === true) done = true;
      return step;
    } catch (error) {
      sourceError ??= error;
      done = true;
      throw error;
    }
  }

  async function drain() {
    while (!done) {
      try { await next(); } catch { break; }
    }
  }

  const iterable = Object.freeze({
    [Symbol.asyncIterator]() {
      return Object.freeze({
        next,
        async return() {
          await drain();
          return Object.freeze({ done: true, value: undefined });
        },
      });
    },
  });
  return Object.freeze({
    drain,
    get sourceError() { return sourceError; },
    iterable,
  });
}

// Each read returns private owned bytes. Record views are borrowed through the
// current iteration only. No partially emitted record can authorize publication.
async function* encryptedRecords({ header, keys, operations, readRecord, signal }) {
  for (let index = 0; index < header.chunkCount; index++) {
    checkCancelled(signal);
    const start = index * V3_PAYLOAD_RECORD_MAXIMUM_BYTES;
    const length = Math.min(V3_PAYLOAD_RECORD_MAXIMUM_BYTES, header.plaintextLength - start);
    let plainInput, keyInput, nonce, aad, encrypted;
    try {
      plainInput = requireBytes(await readRecord(start, length), length);
      checkCancelled(signal);
      keyInput = Uint8Array.from(keys.encryptionKey);
      nonce = recordNonce(keys.noncePrefix, index);
      aad = recordAad(header, index, length, header.chunkCount);
      encrypted = await operations.encryptRecord({ aad, key: keyInput, nonce, plaintext: plainInput, signal });
      checkCancelled(signal);
      exactKeys(encrypted, ['ciphertext', 'tag']);
      requireBytes(encrypted.ciphertext, length);
      requireBytes(encrypted.tag, 16);
      yield { index, ciphertext: encrypted.ciphertext, tag: encrypted.tag };
    } catch (error) {
      if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
      if (error instanceof V3PayloadError) throw error;
      fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
    } finally { wipe(aad, keyInput, nonce, plainInput, encrypted?.ciphertext, encrypted?.tag); }
  }
}

// The sink is private tentative storage and owns rollback on every failure.
// The returned reference commits every emitted byte. Callers must read back
// that reference before using the staged frame in a kit.
export async function stageExploratoryV3PayloadSource({ archiveId, dek, digestProvider,
  expectedPlaintextSha3_512, operations: candidateOperations, payloadDomain, source,
  representationRootRef, signal, write }) {
  checkCancelled(signal);
  requireBytes(dek, 32);
  requireBytes(expectedPlaintextSha3_512, 64);
  if (!isExploratoryV3ImmutableByteSource(source) || typeof write !== 'function') fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  if (source.byteLength > 2n ** 30n) fail(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT);
  const operations = normalizeOperations(candidateOperations);
  const header = buildHeader({ archiveId, payloadDomain, plaintextLength: Number(source.byteLength), representationRootRef });
  const { prefix, headerBytes } = encodeExploratoryV3PayloadFramePrefix(header);
  const frameBytes = prefix.length + headerBytes.length + header.plaintextLength + 24 * header.chunkCount;
  const hash = createRawSha3Stream(digestProvider, signal);
  const expected = Uint8Array.from(expectedPlaintextSha3_512);
  let keys, dekCopy, complete = false, recordError;
  async function readRecord(start, length) {
    const bytes = length === 0 ? new Uint8Array() : await readExploratoryV3ByteSource({
      length, offset: BigInt(start), signal, source });
    try { updateRawSha3(hash, bytes, signal); return bytes; }
    catch (error) { wipe(bytes); throw error; }
  }
  async function* encoded() {
    yield prefix;
    yield headerBytes;
    for await (const { index, ciphertext, tag } of encryptedRecords({ header, keys, operations, readRecord, signal })) {
      yield payloadRecordPrefix({ index, ciphertextLength: ciphertext.length });
      if (ciphertext.length) yield ciphertext;
      yield tag;
    }
    const observed = finalizeRawSha3(hash, signal);
    try {
      if (!timingSafeEqual(observed, expected)) fail(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED);
    } finally { wipe(observed); }
  }
  async function* staged() {
    try {
      for await (const chunk of encoded()) {
        checkCancelled(signal);
        const copy = Uint8Array.from(chunk);
        try {
          if (await write(copy) !== true || !timingSafeEqual(copy, chunk)) fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
        } finally { wipe(copy); }
        yield chunk;
      }
      complete = true;
    } catch (error) { recordError = error; throw error; }
  }
  try {
    dekCopy = Uint8Array.from(dek);
    keys = await derivePayloadKeys({ dek: dekCopy, header, operations, signal });
    const purpose = V3_DIGEST_PURPOSES.payloadId;
    const digest = await digestExploratoryV3HashFrameStreaming({ digestProvider, purpose, signal,
      fields: [{ id: 1, type: 'ASCII_ID', value: V3_PAYLOAD_FRAME_PROFILE_ID },
        { id: 2, type: 'OCTETS', byteLength: BigInt(frameBytes), chunks: staged() }] });
    if (!complete) fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
    return Object.freeze({ frameBytes, header, reference: createExploratoryV3TypedReference({ digest, purpose }),
      status: V3_PAYLOAD_OPERATIONS_STATUS, operationallyEnabled: false, conformingBytesEnabled: false,
      productionEligible: false, releaseEligible: false });
  } catch (error) {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    if (recordError instanceof V3PayloadError) throw recordError;
    if (error instanceof V3PayloadError) throw error;
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } finally { wipe(expected, dekCopy, keys?.encryptionKey, keys?.ivKey, keys?.noncePrefix); }
}

export async function encryptExploratoryV3Payload({
  archiveId,
  dek,
  digestProvider,
  operations: candidateOperations,
  payloadDomain,
  plaintext,
  representationRootRef,
  signal,
}) {
  checkCancelled(signal);
  requireBytes(dek, 32);
  requireBytes(plaintext);
  const operations = normalizeOperations(candidateOperations);
  const header = buildHeader({
    archiveId,
    payloadDomain,
    plaintextLength: plaintext.byteLength,
    representationRootRef,
  });
  assertInMemoryFrameFits(header);
  let dekSnapshot, plaintextSnapshot, keys;
  const records = [];
  try {
    dekSnapshot = Uint8Array.from(dek);
    plaintextSnapshot = Uint8Array.from(plaintext);
    keys = await derivePayloadKeys({ dek: dekSnapshot, header, operations, signal });
    for await (const { ciphertext, tag } of encryptedRecords({ header, keys, operations, signal,
      readRecord: (start, length) => Uint8Array.from(plaintextSnapshot.subarray(start, start + length)) })) {
      records.push({ ciphertext: Uint8Array.from(ciphertext), tag: Uint8Array.from(tag) });
    }
    let frame;
    let parsed;
    try {
      frame = encodeExploratoryV3PayloadFrame({ header, records, signal });
      parsed = readExploratoryV3PayloadFrame({ bytes: frame, digestProvider, signal });
    } catch (error) {
      mapFramingError(error);
    }
    return Object.freeze({
      conformingBytesEnabled: false,
      get frameBytes() { return parsed.bytes; },
      header,
      operationallyEnabled: false,
      productionEligible: false,
      reference: parsed.reference,
      releaseEligible: false,
      status: V3_PAYLOAD_OPERATIONS_STATUS,
    });
  } finally {
    wipe(dekSnapshot, keys?.encryptionKey, keys?.ivKey, keys?.noncePrefix, plaintextSnapshot);
    for (const record of records) wipe(record.ciphertext, record.tag);
  }
}

export async function withExploratoryV3AuthenticatedPayload({
  authorizePlaintextRelease,
  consume,
  dek,
  digestProvider,
  expectedPayloadRef,
  operations: candidateOperations,
  payloadFrame,
  signal,
  validateRepresentation,
}) {
  checkCancelled(signal);
  requireBytes(dek, 32);
  if (typeof validateRepresentation !== 'function'
    || typeof authorizePlaintextRelease !== 'function'
    || typeof consume !== 'function') fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  let parsed;
  try {
    parsed = readExploratoryV3PayloadFrame({ bytes: payloadFrame, digestProvider, signal });
  } catch (error) {
    mapFramingError(error);
  }
  let identityMatches = false;
  try {
    identityMatches = compareV3TypedReferences(parsed.reference, expectedPayloadRef);
  } catch {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  if (!identityMatches) {
    fail(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED);
  }
  const operations = normalizeOperations(candidateOperations);
  const dekSnapshot = Uint8Array.from(dek);
  let keys;
  const staged = new Uint8Array(parsed.header.plaintextLength);
  try {
    keys = await derivePayloadKeys({
      dek: dekSnapshot,
      header: parsed.header,
      operations,
      signal,
    });
    let offset = 0;
    for (const record of parsed.records) {
      checkCancelled(signal);
      const keyInput = Uint8Array.from(keys.encryptionKey);
      const ciphertextInput = Uint8Array.from(record.ciphertext);
      const tagInput = Uint8Array.from(record.tag);
      const nonce = recordNonce(keys.noncePrefix, record.index);
      const aad = recordAad(
        parsed.header,
        record.index,
        record.ciphertext.byteLength,
        parsed.records.length,
      );
      let plaintext;
      try {
        plaintext = await operations.decryptRecord({
          aad,
          ciphertext: ciphertextInput,
          key: keyInput,
          nonce,
          signal,
          tag: tagInput,
        });
        checkCancelled(signal);
        requireBytes(plaintext, record.ciphertext.byteLength);
        staged.set(plaintext, offset);
        offset += plaintext.byteLength;
      } catch (error) {
        if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
        if (error instanceof V3PayloadError) throw error;
        fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
      } finally {
        wipe(aad, ciphertextInput, keyInput, nonce, plaintext, tagInput);
      }
    }
    checkCancelled(signal);
    let validation;
    const validationInput = Uint8Array.from(staged);
    try {
      validation = await validateRepresentation(validationInput, parsed.header);
    } catch {
      fail(V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID);
    } finally {
      wipe(validationInput);
    }
    if (validation?.valid !== true) fail(V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID);
    checkCancelled(signal);
    let authorized = false;
    try {
      authorized = await authorizePlaintextRelease(Object.freeze({
        header: parsed.header,
        payloadReference: parsed.reference,
        representation: validation.result ?? null,
      }));
    } catch {
      fail(V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE);
    }
    if (authorized !== true) fail(V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE);
    checkCancelled(signal);
    return await consume(staged, Object.freeze({
      payloadAuthenticated: true,
      payloadReference: parsed.reference,
      representationValidated: true,
    }));
  } finally {
    wipe(dekSnapshot, keys?.encryptionKey, keys?.ivKey, keys?.noncePrefix, staged);
  }
}

export async function withExploratoryV3AuthenticatedPayloadSource({
  authorizePlaintextRelease,
  consume,
  dek,
  digestProvider,
  expectedPayloadRef,
  expectedRepresentationReference,
  operations: candidateOperations,
  parsedPayload,
  signal,
  testOnlyWorkCounter,
}) {
  checkCancelled(signal);
  requireBytes(dek, 32);
  if (typeof authorizePlaintextRelease !== 'function'
    || typeof consume !== 'function'
    || !isExploratoryV3PayloadFrameSource(parsedPayload)
    || parsedPayload.header.plaintextLength > V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  let identityMatches = false;
  try { identityMatches = compareV3TypedReferences(parsedPayload.reference, expectedPayloadRef); }
  catch { fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID); }
  if (!identityMatches) fail(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED);
  const operations = normalizeOperations(candidateOperations);
  try { assertV3ExploratoryDigestProvider(digestProvider); } catch {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  const dekSnapshot = Uint8Array.from(dek);
  const pass = {
    complete: false,
    decryptions: 0,
    digestProvider,
    rawSha3_512: undefined,
  };
  const staged = [];
  let keys;
  let parsedSourceSha3_512;
  let qvrp;
  let qvrpControlBytes;
  let qvrpControlByteLength = 0;
  let sink;
  const privateBufferTracker = createExploratoryV3BoundedPrivateBufferTracker();
  let workCounterAttempted = false;

  function releaseBufferedQvrpControl({ byteLength }) {
    if (qvrpControlByteLength !== 0
      || !Number.isSafeInteger(byteLength)
      || byteLength < 1
      || byteLength > parsedPayload.header.plaintextLength) {
      fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
    }
    let remaining = byteLength;
    for (const chunk of staged) {
      const take = Math.min(chunk.byteLength, remaining);
      privateBufferTracker.releasePrefix(chunk, take);
      remaining -= take;
      if (remaining === 0) break;
    }
    if (remaining !== 0) fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
    qvrpControlByteLength = byteLength;
    return true;
  }

  function holdRebuiltQvrpControl(bytes) {
    if (qvrpControlBytes !== undefined) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    privateBufferTracker.hold(bytes);
    qvrpControlBytes = bytes;
    return true;
  }

  function publishWorkCounter() {
    if (testOnlyWorkCounter === undefined || workCounterAttempted) return;
    workCounterAttempted = true;
    try {
      testOnlyWorkCounter.passOnePayloadDecryptions = pass.decryptions;
      testOnlyWorkCounter.passTwoPayloadDecryptions = 0;
      testOnlyWorkCounter.qvrpSpoolCreated = 0;
      testOnlyWorkCounter.qvrpValidationCompleted = qvrp === undefined ? 0 : 1;
      testOnlyWorkCounter.retainedPlaintextChunkCount = staged.length;
      testOnlyWorkCounter.maximumRetainedPlaintextChunkBytes = staged.reduce(
        (maximum, chunk) => Math.max(maximum, chunk.byteLength),
        0,
      );
      testOnlyWorkCounter.privateBufferAccounting = privateBufferTracker.diagnostics;
    } catch { failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED); }
  }

  try {
    keys = await derivePayloadKeys({
      dek: dekSnapshot,
      header: parsedPayload.header,
      operations,
      signal,
    });
    let offset = 0;
    for await (const plaintext of authenticatedPayloadSourceRecords({
      keys,
      operations,
      parsed: parsedPayload,
      passState: pass,
      signal,
      transferPlaintextOwnership: true,
    })) {
      let accepted = false;
      try {
        if (plaintext.byteLength < 1
          || plaintext.byteLength > V3_PAYLOAD_RECORD_MAXIMUM_BYTES
          || plaintext.byteLength > parsedPayload.header.plaintextLength - offset) {
          fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
        }
        privateBufferTracker.hold(plaintext);
        staged.push(plaintext);
        accepted = true;
        offset += plaintext.byteLength;
      } finally {
        if (!accepted) wipe(plaintext);
      }
    }
    if (offset !== parsedPayload.header.plaintextLength
      || !pass.complete
      || !(pass.rawSha3_512 instanceof Uint8Array)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    parsedSourceSha3_512 = parsedPayload.sourceSha3_512;
    requireBytes(parsedSourceSha3_512, 64);
    if (!timingSafeEqual(pass.rawSha3_512, parsedSourceSha3_512)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    sink = createExploratoryV3QvrpValidationSink({
      digestProvider,
      metadataOnly: {
        expectedRepresentationReference,
        onControlBuffered: releaseBufferedQvrpControl,
        onControlRebuilt: holdRebuiltQvrpControl,
      },
      signal,
      totalByteLength: parsedPayload.header.plaintextLength,
    });
    offset = 0;
    for (const bytes of staged) {
      if (await sink.write({ bytes, offset, signal }) !== true) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      offset += bytes.byteLength;
    }
    qvrp = await sink.finish({ signal });
    if (!(qvrpControlBytes instanceof Uint8Array)
      || qvrpControlBytes.byteLength !== qvrpControlByteLength) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    if (await sink.rollback() !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    sink = undefined;
    let representationMatches = false;
    try {
      representationMatches = compareV3TypedReferences(
        qvrp.representationReference,
        parsedPayload.header.representationRootRef,
      );
    } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
    if (!representationMatches) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    let authorized = false;
    try {
      authorized = await authorizePlaintextRelease(Object.freeze({
        header: parsedPayload.header,
        payloadReference: parsedPayload.reference,
        representation: Object.freeze({
          metrics: qvrp.metrics,
          representationReference: qvrp.representationReference,
        }),
      }));
    } catch {
      if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
      fail(V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkCancelled(signal);
    if (authorized !== true) fail(V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE);
    publishWorkCounter();
    checkCancelled(signal);
    return await consume(Object.freeze(Array.from(staged)), Object.freeze({
      payloadAuthenticated: true,
      payloadReference: parsedPayload.reference,
      privateBufferTracker,
      qvrp,
      qvrpControlBytes,
      qvrpValidated: true,
      representationValidated: true,
      sourceIdentityRevalidated: true,
    }));
  } finally {
    if (!workCounterAttempted) {
      try { publishWorkCounter(); } catch { /* diagnostic-only failure */ }
    }
    try { await sink?.rollback(); } catch { /* parser buffers are best-effort wiped */ }
    for (const bytes of staged) privateBufferTracker.release(bytes);
    privateBufferTracker.release(qvrpControlBytes);
    let trackerFinishError;
    try { privateBufferTracker.finish(); } catch (error) { trackerFinishError = error; }
    wipe(dekSnapshot, keys?.encryptionKey, keys?.ivKey, keys?.noncePrefix,
      parsedSourceSha3_512, pass.rawSha3_512);
    if (trackerFinishError !== undefined && signal?.aborted !== true) {
      throw trackerFinishError;
    }
  }
}

export async function withExploratoryV3TwoPassAuthenticatedPayloadSpool({
  consume,
  dek,
  digestProvider,
  expectedPayloadRef,
  operations: candidateOperations,
  parsedPayload,
  signal,
  testOnlyWorkCounter,
  transactionalSpoolOperations,
}) {
  checkCancelled(signal);
  requireBytes(dek, 32);
  if (typeof consume !== 'function'
    || !isExploratoryV3PayloadFrameSource(parsedPayload)
    || parsedPayload.header.plaintextLength < V3_PAYLOAD_TWO_PASS_MINIMUM_BYTES
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) {
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  let identityMatches = false;
  try { identityMatches = compareV3TypedReferences(parsedPayload.reference, expectedPayloadRef); }
  catch { fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID); }
  if (!identityMatches) fail(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED);
  const operations = normalizeOperations(candidateOperations);
  normalizeTransactionalSpoolOperations(transactionalSpoolOperations);
  try { assertV3ExploratoryDigestProvider(digestProvider); } catch {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    fail(V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID);
  }
  const dekSnapshot = Uint8Array.from(dek);
  const passOne = {
    complete: false,
    decryptions: 0,
    digestProvider,
    rawSha3_512: undefined,
  };
  const passTwo = {
    complete: false,
    decryptions: 0,
    digestProvider,
    rawSha3_512: undefined,
  };
  let keys;
  let primaryError;
  let qvrp;
  let result;
  let sink;
  let spool;
  let spoolError;
  let parsedSourceSha3_512;
  let cleanupFailed = false;
  let consumeSourceBinding;
  let workCounterAttempted = false;
  let workCounterPublished = false;

  function publishWorkCounter() {
    if (testOnlyWorkCounter === undefined || workCounterAttempted) return;
    workCounterAttempted = true;
    testOnlyWorkCounter.passOnePayloadDecryptions = passOne.decryptions;
    testOnlyWorkCounter.passTwoPayloadDecryptions = passTwo.decryptions;
    testOnlyWorkCounter.qvrpSpoolCreated = spool === undefined ? 0 : 1;
    testOnlyWorkCounter.qvrpValidationCompleted = qvrp === undefined ? 0 : 1;
    workCounterPublished = true;
  }

  try {
    keys = await derivePayloadKeys({
      dek: dekSnapshot,
      header: parsedPayload.header,
      operations,
      signal,
    });
    await authenticateAndDiscardPayloadSource({
      keys,
      operations,
      parsed: parsedPayload,
      passState: passOne,
      signal,
    });
    if (!passOne.complete || !(passOne.rawSha3_512 instanceof Uint8Array)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    parsedSourceSha3_512 = parsedPayload.sourceSha3_512;
    requireBytes(parsedSourceSha3_512, 64);
    if (!timingSafeEqual(passOne.rawSha3_512, parsedSourceSha3_512)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    sink = createExploratoryV3QvrpValidationSink({
      digestProvider,
      signal,
      totalByteLength: parsedPayload.header.plaintextLength,
    });
    const drainable = latentDrainSource(authenticatedPayloadSourceRecords({
      keys,
      operations,
      parsed: parsedPayload,
      passState: passTwo,
      signal,
      tee: async ({ bytes, offset, signal: teeSignal }) => {
        const written = await sink.write({ bytes, offset, signal: teeSignal });
        if (written !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      },
    }));
    try {
      spool = await createExploratoryV3EncryptedTransactionalSpool({
        digestProvider,
        maximumTotalPlaintextBytes: parsedPayload.header.plaintextLength,
        operations: transactionalSpoolOperations,
        signal,
        source: drainable.iterable,
        sourceBindingSha3_512: passOne.rawSha3_512,
        spoolPurpose: V3_PAYLOAD_QVRP_SPOOL_PURPOSE,
        totalPlaintextLength: parsedPayload.header.plaintextLength,
      });
    } catch (error) {
      spoolError = error;
      await drainable.drain();
    }
    if (drainable.sourceError !== undefined) throw drainable.sourceError;
    if (!passTwo.complete
      || !(passTwo.rawSha3_512 instanceof Uint8Array)
      || !timingSafeEqual(passOne.rawSha3_512, passTwo.rawSha3_512)) {
      fail(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    }
    qvrp = await sink.finish({ signal });
    let representationMatches = false;
    try {
      representationMatches = compareV3TypedReferences(
        qvrp.representationReference,
        parsedPayload.header.representationRootRef,
      );
    } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
    if (!representationMatches) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    if (spoolError !== undefined) throw spoolError;
    consumeSourceBinding = Uint8Array.from(passOne.rawSha3_512);
    publishWorkCounter();
    checkCancelled(signal);
    result = await consume(spool, Object.freeze({
      payloadAuthenticated: true,
      payloadReference: parsedPayload.reference,
      qvrpValidated: true,
      representationReference: qvrp.representationReference,
      sourceIdentityRevalidated: true,
      get validatedManifestBytes() { return qvrp.manifestBytes; },
      get validatedQvrpSpoolSourceBindingSha3_512() {
        return Uint8Array.from(consumeSourceBinding);
      },
    }));
  } catch (error) { primaryError = error; }
  if (spool !== undefined) {
    try {
      const rolledBack = await rollbackExploratoryV3EncryptedTransactionalSpool({ spool });
      if (rolledBack.rolledBack !== true) cleanupFailed = true;
    } catch { cleanupFailed = true; }
  }
  if (sink !== undefined) {
    try {
      if (await sink.rollback() !== true) cleanupFailed = true;
    } catch { cleanupFailed = true; }
  }
  if (!workCounterPublished && !workCounterAttempted) {
    try { publishWorkCounter(); } catch (error) { primaryError ??= error; }
  }
  wipe(consumeSourceBinding, dekSnapshot, keys?.encryptionKey, keys?.ivKey, keys?.noncePrefix,
    parsedSourceSha3_512, passOne.rawSha3_512, passTwo.rawSha3_512);
  if (cleanupFailed) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  if (primaryError) {
    if (signal?.aborted
      || (primaryError instanceof V3PayloadError
        && primaryError.code === V3_PAYLOAD_ERROR_CODES.CANCELLED)
      || (primaryError instanceof V3M2Error
        && primaryError.code === V3_M2_ERROR_CODES.CANCELLED)) {
      fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    }
    if (primaryError instanceof V3PayloadError || primaryError instanceof V3M2Error) {
      throw primaryError;
    }
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  return result;
}
