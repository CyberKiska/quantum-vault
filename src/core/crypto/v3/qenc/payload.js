import { fromHex, timingSafeEqual, toHex } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { compareV3TypedReferences } from '../digest-profile.js';
import { V3_QENC_CONTEXTS, encodeExploratoryV3QencContext } from './contexts.js';
import {
  V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
  V3_QENC_ERROR_CODES,
  V3QencError,
  encodeExploratoryV3PayloadFrame,
  payloadRecordAadFields,
  readExploratoryV3PayloadFrame,
} from './framing.js';

export const V3_PAYLOAD_OPERATIONS_STATUS = 'exploratory-disabled';
export const V3_PAYLOAD_RECORD_MAXIMUM_BYTES = 1024 * 1024;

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
  if (!(value instanceof Uint8Array) || (length !== undefined && value.byteLength !== length)) {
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
  for (const value of values) if (value instanceof Uint8Array) value.fill(0);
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
  let output;
  try {
    output = await operations.kmac256({
      customization,
      input: messageInput,
      key: keyInput,
      outputBytes,
      signal,
    });
  } catch (error) {
    if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
    if (error instanceof V3PayloadError) throw error;
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  } finally {
    wipe(keyInput, messageInput);
  }
  checkCancelled(signal);
  if (!(output instanceof Uint8Array) || output.byteLength !== outputBytes) {
    wipe(output);
    fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
  }
  return output;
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
  const dekSnapshot = Uint8Array.from(dek);
  const operations = normalizeOperations(candidateOperations);
  const header = buildHeader({
    archiveId,
    payloadDomain,
    plaintextLength: plaintext.byteLength,
    representationRootRef,
  });
  assertInMemoryFrameFits(header);
  const plaintextSnapshot = Uint8Array.from(plaintext);
  let keys;
  const records = [];
  try {
    keys = await derivePayloadKeys({ dek: dekSnapshot, header, operations, signal });
    for (let index = 0; index < header.chunkCount; index += 1) {
      checkCancelled(signal);
      const start = index * V3_PAYLOAD_RECORD_MAXIMUM_BYTES;
      const end = Math.min(plaintextSnapshot.byteLength, start + V3_PAYLOAD_RECORD_MAXIMUM_BYTES);
      const plainInput = Uint8Array.from(plaintextSnapshot.subarray(start, end));
      const keyInput = Uint8Array.from(keys.encryptionKey);
      const nonce = recordNonce(keys.noncePrefix, index);
      const aad = recordAad(header, index, plainInput.byteLength, header.chunkCount);
      let encrypted;
      try {
        encrypted = await operations.encryptRecord({
          aad,
          key: keyInput,
          nonce,
          plaintext: plainInput,
          signal,
        });
        checkCancelled(signal);
        exactKeys(encrypted, ['ciphertext', 'tag']);
        requireBytes(encrypted.ciphertext, plainInput.byteLength);
        requireBytes(encrypted.tag, 16);
        records.push(Object.freeze({
          ciphertext: Uint8Array.from(encrypted.ciphertext),
          tag: Uint8Array.from(encrypted.tag),
        }));
      } catch (error) {
        if (signal?.aborted) fail(V3_PAYLOAD_ERROR_CODES.CANCELLED);
        if (error instanceof V3PayloadError) throw error;
        fail(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED);
      } finally {
        wipe(aad, keyInput, nonce, plainInput, encrypted?.ciphertext, encrypted?.tag);
      }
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
