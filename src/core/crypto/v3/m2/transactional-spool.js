import { timingSafeEqual } from '../../bytes.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';
import {
  V3_LOCAL_ROLLBACK_SPOOL_LIMITS,
  V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES,
  encodeExploratoryV3LocalRollbackSpoolRecordAad,
} from '../qenc/contexts.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import { defineExploratoryV3MonotonicByteSource } from './byte-source.js';

export const V3_TRANSACTIONAL_SPOOL_STATUS = 'exploratory-disabled';
export const V3_TRANSACTIONAL_SPOOL_RECORD_BYTES = Number(
  V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES,
);
const RECONSTRUCTED_QVPL_SPOOL_PURPOSE =
  'reconstructed-qvpl-before-payload-authentication';

const SPOOL_OPERATION_FIELDS = Object.freeze([
  'conformingBytesEnabled', 'createStore', 'decryptRecord', 'encryptRecord', 'finishStore',
  'operationallyEnabled', 'productionEligible', 'quarantineStore', 'randomBytes', 'readStore',
  'releaseEligible', 'removeStore', 'status', 'writeStore',
]);
const PUBLICATION_OPERATION_FIELDS = Object.freeze([
  'begin', 'commit', 'conformingBytesEnabled', 'finish', 'operationallyEnabled',
  'productionEligible', 'releaseEligible', 'rollback', 'status', 'write',
]);
const SPOOLS = new WeakMap();

function exactKeys(value, expected, code = V3_M2_ERROR_CODES.FORMAT_INVALID) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3M2(code);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3M2(code);
  }
}

function wipe(...values) {
  for (const value of values) {
    if (value instanceof Uint8Array) {
      try { value.fill(0); } catch { /* detached provider/store view */ }
    }
  }
}

function equal(left, right) {
  try { return timingSafeEqual(left, right); } catch { return false; }
}

function disabledContract(fields) {
  return Object.freeze({
    ...fields,
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_TRANSACTIONAL_SPOOL_STATUS,
  });
}

export function defineExploratoryV3TransactionalSpoolOperations({
  createStore,
  decryptRecord,
  encryptRecord,
  finishStore,
  quarantineStore,
  randomBytes,
  readStore,
  removeStore,
  writeStore,
}) {
  const functions = [
    createStore, decryptRecord, encryptRecord, finishStore, quarantineStore, randomBytes,
    readStore, removeStore, writeStore,
  ];
  if (functions.some((operation) => typeof operation !== 'function')) {
    throw new TypeError('V3 transactional spool operations must be functions');
  }
  return disabledContract({
    createStore,
    decryptRecord,
    encryptRecord,
    finishStore,
    quarantineStore,
    randomBytes,
    readStore,
    removeStore,
    writeStore,
  });
}

export function defineExploratoryV3StagedPublicationOperations({
  begin,
  commit,
  finish,
  rollback,
  write,
}) {
  if ([begin, commit, finish, rollback, write]
    .some((operation) => typeof operation !== 'function')) {
    throw new TypeError('V3 staged publication operations must be functions');
  }
  return disabledContract({ begin, commit, finish, rollback, write });
}

export function defineExploratoryV3StagedPublicationFromOutputSink({ createSink }) {
  if (typeof createSink !== 'function') {
    throw new TypeError('V3 staged output sink creator must be a function');
  }
  return defineExploratoryV3StagedPublicationOperations({
    begin: async ({ expectedByteLength, signal }) => {
      const sink = await createSink({ expectedByteLength, signal });
      if (!sink || typeof sink !== 'object'
        || typeof sink.write !== 'function'
        || typeof sink.commit !== 'function'
        || typeof sink.rollback !== 'function') {
        throw new TypeError('V3 staged output sink is invalid');
      }
      return { expectedByteLength, offset: 0n, sink };
    },
    write: async ({ bytes, signal, transaction }) => {
      if (BigInt(bytes.byteLength) > transaction.expectedByteLength - transaction.offset) {
        return false;
      }
      const result = await transaction.sink.write({
        bytes,
        offset: Number(transaction.offset),
        signal,
      });
      if (result !== true) return false;
      transaction.offset += BigInt(bytes.byteLength);
      return true;
    },
    finish: async ({ expectedByteLength, transaction }) => (
      transaction.offset === expectedByteLength
    ),
    commit: async ({ signal, transaction }) => transaction.sink.commit(Object.freeze({
      expectedByteLength: Number(transaction.expectedByteLength),
      signal,
    })),
    rollback: async ({ transaction }) => transaction.sink.rollback(),
  });
}

function normalizeSpoolOperations(operations) {
  exactKeys(operations, SPOOL_OPERATION_FIELDS);
  if (operations.status !== V3_TRANSACTIONAL_SPOOL_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || [
      operations.createStore, operations.decryptRecord, operations.encryptRecord,
      operations.finishStore, operations.quarantineStore, operations.randomBytes,
      operations.readStore, operations.removeStore, operations.writeStore,
    ].some((operation) => typeof operation !== 'function')) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

function normalizePublicationOperations(operations) {
  exactKeys(operations, PUBLICATION_OPERATION_FIELDS);
  if (operations.status !== V3_TRANSACTIONAL_SPOOL_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || [operations.begin, operations.commit, operations.finish, operations.rollback,
      operations.write].some((operation) => typeof operation !== 'function')) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

function normalizeUnsigned(value) {
  if (typeof value === 'bigint') {
    if (value < 0n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return BigInt(value);
}

function snapshotBytes(value, expectedLength, code = V3_M2_ERROR_CODES.FORMAT_INVALID) {
  try {
    requireUnsharedBytes(value, expectedLength);
    return Uint8Array.from(value);
  } catch {
    failV3M2(code);
  }
}

function purposeGeometry(spoolPurpose, totalPlaintextLength, maximumTotalPlaintextBytes) {
  const limits = typeof spoolPurpose === 'string'
    && Object.hasOwn(V3_LOCAL_ROLLBACK_SPOOL_LIMITS, spoolPurpose)
    ? V3_LOCAL_ROLLBACK_SPOOL_LIMITS[spoolPurpose]
    : undefined;
  if (!limits) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const total = normalizeUnsigned(totalPlaintextLength);
  if (total < 1n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const localMaximum = maximumTotalPlaintextBytes === undefined
    ? limits.maximumTotalBytes : normalizeUnsigned(maximumTotalPlaintextBytes);
  if (localMaximum < 1n || localMaximum > limits.maximumTotalBytes) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (total > limits.maximumTotalBytes || total > localMaximum) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const count = (
    total + V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES - 1n
  ) / V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES;
  if (count > limits.maximumCount || count > 0xffff_ffffn) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  return Object.freeze({
    ciphertextBytes: total + (24n * count),
    recordCount: Number(count),
    totalPlaintextLength: total,
  });
}

function recordLength(total, recordCount, recordIndex) {
  return recordIndex + 1 < recordCount
    ? V3_TRANSACTIONAL_SPOOL_RECORD_BYTES
    : Number(total - (BigInt(recordIndex) * V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES));
}

function recordNonce(prefix, recordIndex) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix);
  new DataView(nonce.buffer).setUint32(8, recordIndex, false);
  return nonce;
}

function recordHeader(recordIndex, plaintextLength) {
  const header = new Uint8Array(8);
  const view = new DataView(header.buffer);
  view.setUint32(0, recordIndex, false);
  view.setUint32(4, plaintextLength, false);
  return header;
}

function recordAad(state, recordIndex, plaintextLength) {
  try {
    return encodeExploratoryV3LocalRollbackSpoolRecordAad([
      state.spoolPurpose,
      state.sourceBindingSha3_512,
      recordIndex,
      state.recordCount,
      plaintextLength,
      state.totalPlaintextLength,
    ]);
  } catch {
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

async function callStaging(operation, signal) {
  checkV3M2Cancellation(signal);
  try {
    const result = await operation();
    checkV3M2Cancellation(signal);
    return result;
  } catch (error) {
    if (signal?.aborted === true
      || (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.CANCELLED)) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

function createDigestStream(digestProvider, signal) {
  try {
    return digestProvider.createStream({ signal });
  } catch (error) {
    if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

function digestUpdate(stream, bytes, signal) {
  checkV3M2Cancellation(signal);
  try { stream.update(bytes); } catch {
    if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  checkV3M2Cancellation(signal);
}

function digestFinalize(stream, signal) {
  checkV3M2Cancellation(signal);
  let digest;
  try {
    digest = stream.finalize();
    requireUnsharedBytes(digest, 64);
    return Uint8Array.from(digest);
  } catch {
    if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  } finally { wipe(digest); }
}

async function cleanupStore(operations, store) {
  let removed = false;
  try {
    removed = await operations.removeStore({ store }) === true;
  } catch { /* quarantine below */ }
  if (removed) return;
  let quarantined = false;
  try {
    quarantined = await operations.quarantineStore({ store }) === true;
  } catch { /* fail below */ }
  if (!quarantined) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
}

async function cleanupState(state) {
  if (state.destroyed) return;
  let cleanupError;
  try { await cleanupStore(state.operations, state.store); } catch (error) { cleanupError = error; }
  state.destroyed = true;
  wipe(state.frozenCiphertextSha3_512, state.key, state.noncePrefix,
    state.sourceBindingSha3_512);
  if (cleanupError) throw cleanupError;
}

async function writeStoredBytes(state, bytes, digestStream, signal) {
  const expected = Uint8Array.from(bytes);
  const input = Uint8Array.from(expected);
  try {
    const result = await callStaging(
      () => state.operations.writeStore({ bytes: input, signal, store: state.store }),
      signal,
    );
    if (result !== true || !equal(input, expected)) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    digestUpdate(digestStream, expected, signal);
  } finally {
    wipe(expected, input);
  }
}

async function encryptAndStoreRecord(state, plaintext, recordIndex, digestStream, signal) {
  const expectedPlaintext = Uint8Array.from(plaintext);
  const plaintextInput = Uint8Array.from(expectedPlaintext);
  const keyInput = Uint8Array.from(state.key);
  const nonce = recordNonce(state.noncePrefix, recordIndex);
  const expectedNonce = Uint8Array.from(nonce);
  const aad = recordAad(state, recordIndex, plaintext.byteLength);
  const expectedAad = Uint8Array.from(aad);
  let encrypted;
  let ciphertext;
  let tag;
  try {
    encrypted = await callStaging(() => state.operations.encryptRecord({
      aad,
      key: keyInput,
      nonce,
      plaintext: plaintextInput,
      signal,
    }), signal);
    exactKeys(encrypted, ['ciphertext', 'tag'], V3_M2_ERROR_CODES.STAGING_FAILED);
    ciphertext = snapshotBytes(
      encrypted.ciphertext,
      plaintext.byteLength,
      V3_M2_ERROR_CODES.STAGING_FAILED,
    );
    tag = snapshotBytes(encrypted.tag, 16, V3_M2_ERROR_CODES.STAGING_FAILED);
    if (!equal(plaintextInput, expectedPlaintext)
      || !equal(keyInput, state.key)
      || !equal(nonce, expectedNonce)
      || !equal(aad, expectedAad)) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    const header = recordHeader(recordIndex, plaintext.byteLength);
    try {
      await writeStoredBytes(state, header, digestStream, signal);
      await writeStoredBytes(state, ciphertext, digestStream, signal);
      await writeStoredBytes(state, tag, digestStream, signal);
    } finally { wipe(header); }
  } finally {
    wipe(aad, ciphertext, encrypted?.ciphertext, encrypted?.tag, expectedAad, expectedNonce,
      expectedPlaintext, keyInput, nonce, plaintextInput, tag);
  }
}

function sourceIterator(source) {
  try {
    const iterator = source?.[Symbol.asyncIterator]?.() ?? source?.[Symbol.iterator]?.();
    if (!iterator || typeof iterator.next !== 'function') {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    return iterator;
  } catch (error) {
    if (error instanceof V3M2Error) throw error;
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

async function stagePlaintextSource(state, source, digestStream, signal) {
  const iterator = sourceIterator(source);
  let done = false;
  let input;
  let record = new Uint8Array(recordLength(
    state.totalPlaintextLength, state.recordCount, 0,
  ));
  let recordOffset = 0;
  let recordIndex = 0;
  let total = 0n;
  try {
    while (true) {
      const step = await callStaging(() => iterator.next(), signal);
      if (!step || typeof step !== 'object') failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      if (step.done === true) { done = true; break; }
      input = snapshotBytes(step.value, undefined, V3_M2_ERROR_CODES.STAGING_FAILED);
      if (input.byteLength < 1 || input.byteLength > V3_TRANSACTIONAL_SPOOL_RECORD_BYTES
        || total + BigInt(input.byteLength) > state.totalPlaintextLength) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      let inputOffset = 0;
      while (inputOffset < input.byteLength) {
        checkV3M2Cancellation(signal);
        const length = Math.min(record.byteLength - recordOffset, input.byteLength - inputOffset);
        record.set(input.subarray(inputOffset, inputOffset + length), recordOffset);
        inputOffset += length;
        recordOffset += length;
        total += BigInt(length);
        if (recordOffset === record.byteLength) {
          await encryptAndStoreRecord(state, record, recordIndex, digestStream, signal);
          wipe(record);
          recordIndex += 1;
          recordOffset = 0;
          record = recordIndex < state.recordCount
            ? new Uint8Array(recordLength(
              state.totalPlaintextLength, state.recordCount, recordIndex,
            )) : new Uint8Array(0);
        }
      }
      wipe(input);
      input = undefined;
    }
    if (total !== state.totalPlaintextLength
      || recordIndex !== state.recordCount
      || recordOffset !== 0) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  } finally {
    wipe(input, record);
    if (!done && typeof iterator.return === 'function') {
      try { await iterator.return(); } catch { /* best-effort source close */ }
    }
  }
}

export async function createExploratoryV3EncryptedTransactionalSpool({
  digestProvider,
  maximumTotalPlaintextBytes,
  operations: candidateOperations,
  signal,
  source,
  sourceBindingSha3_512: sourceBindingInput,
  spoolPurpose,
  totalPlaintextLength,
}) {
  checkV3M2Cancellation(signal);
  const geometry = purposeGeometry(
    spoolPurpose, totalPlaintextLength, maximumTotalPlaintextBytes,
  );
  const sourceBindingSha3_512 = snapshotBytes(sourceBindingInput, 64);
  const operations = normalizeSpoolOperations(candidateOperations);
  try { assertV3ExploratoryDigestProvider(digestProvider); } catch {
    wipe(sourceBindingSha3_512);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source instanceof Uint8Array
    || (typeof source?.[Symbol.asyncIterator] !== 'function'
      && typeof source?.[Symbol.iterator] !== 'function')) {
    wipe(sourceBindingSha3_512);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  let randomOutput;
  let randomMaterial;
  let store;
  let state;
  try {
    randomOutput = await callStaging(() => operations.randomBytes({ bytes: 40, signal }), signal);
    randomMaterial = snapshotBytes(randomOutput, 40, V3_M2_ERROR_CODES.STAGING_FAILED);
    store = await callStaging(() => operations.createStore({ signal }), signal);
    if ((typeof store !== 'object' && typeof store !== 'function') || store === null) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    state = {
      ...geometry,
      destroyed: false,
      frozenCiphertextSha3_512: null,
      inUse: false,
      key: randomMaterial.slice(0, 32),
      noncePrefix: randomMaterial.slice(32),
      operations,
      digestProvider,
      sourceBindingSha3_512,
      spoolPurpose,
      store,
    };
    const digestStream = createDigestStream(digestProvider, signal);
    await stagePlaintextSource(state, source, digestStream, signal);
    const finishResult = await callStaging(
      () => operations.finishStore({
        expectedByteLength: state.ciphertextBytes,
        signal,
        store,
      }),
      signal,
    );
    if (finishResult !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    state.frozenCiphertextSha3_512 = digestFinalize(digestStream, signal);
    const spool = disabledV3M2Result({
      ciphertextOnly: true,
      recordCount: state.recordCount,
      spoolPurpose,
      totalPlaintextLength: Number(state.totalPlaintextLength),
      transactionLocal: true,
    });
    SPOOLS.set(spool, state);
    return spool;
  } catch (error) {
    let cleanupError;
    if (store !== undefined) {
      try { await cleanupStore(operations, store); } catch (failure) { cleanupError = failure; }
    }
    wipe(state?.frozenCiphertextSha3_512, state?.key, state?.noncePrefix,
      sourceBindingSha3_512);
    if (cleanupError) throw cleanupError;
    throw error;
  } finally {
    wipe(randomMaterial, randomOutput);
  }
}

function spoolState(spool, allowDestroyed = false) {
  const state = SPOOLS.get(spool);
  if (!state || (!allowDestroyed && state.destroyed)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return state;
}

async function readStoreExactly(state, offset, length, signal) {
  if (!Number.isSafeInteger(length) || length < 0
    || length > V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  const output = new Uint8Array(length);
  let copied = 0;
  while (copied < length) {
    const chunk = await callStaging(() => state.operations.readStore({
      length: length - copied,
      offset: offset + BigInt(copied),
      signal,
      store: state.store,
    }), signal);
    let snapshot;
    try {
      snapshot = snapshotBytes(chunk, undefined, V3_M2_ERROR_CODES.STAGING_FAILED);
      if (snapshot.byteLength < 1 || snapshot.byteLength > length - copied) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      output.set(snapshot, copied);
      copied += snapshot.byteLength;
    } finally { wipe(snapshot); }
  }
  return output;
}

async function requireStoreEof(state, offset, signal) {
  const value = await callStaging(() => state.operations.readStore({
    length: 1,
    offset,
    signal,
    store: state.store,
  }), signal);
  const snapshot = snapshotBytes(value, undefined, V3_M2_ERROR_CODES.STAGING_FAILED);
  try {
    if (snapshot.byteLength !== 0) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  } finally { wipe(snapshot); }
}

async function scanStoredSource(state, { consume, decrypt, signal }) {
  const digestStream = createDigestStream(state.digestProvider, signal);
  let offset = 0n;
  for (let recordIndex = 0; recordIndex < state.recordCount; recordIndex += 1) {
    checkV3M2Cancellation(signal);
    const expectedLength = recordLength(
      state.totalPlaintextLength, state.recordCount, recordIndex,
    );
    const header = await readStoreExactly(state, offset, 8, signal);
    offset += 8n;
    digestUpdate(digestStream, header, signal);
    const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
    if (view.getUint32(0, false) !== recordIndex
      || view.getUint32(4, false) !== expectedLength) {
      wipe(header);
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    const ciphertext = await readStoreExactly(state, offset, expectedLength, signal);
    offset += BigInt(expectedLength);
    digestUpdate(digestStream, ciphertext, signal);
    const tag = await readStoreExactly(state, offset, 16, signal);
    offset += 16n;
    digestUpdate(digestStream, tag, signal);
    try {
      if (decrypt) {
        const aad = recordAad(state, recordIndex, expectedLength);
        const expectedAad = Uint8Array.from(aad);
        const ciphertextInput = Uint8Array.from(ciphertext);
        const expectedCiphertext = Uint8Array.from(ciphertext);
        const keyInput = Uint8Array.from(state.key);
        const nonce = recordNonce(state.noncePrefix, recordIndex);
        const expectedNonce = Uint8Array.from(nonce);
        const tagInput = Uint8Array.from(tag);
        const expectedTag = Uint8Array.from(tag);
        let decryptedOutput;
        let plaintext;
        let consumeInput;
        try {
          decryptedOutput = await callStaging(() => state.operations.decryptRecord({
            aad,
            ciphertext: ciphertextInput,
            key: keyInput,
            nonce,
            signal,
            tag: tagInput,
          }), signal);
          plaintext = snapshotBytes(
            decryptedOutput, expectedLength, V3_M2_ERROR_CODES.STAGING_FAILED,
          );
          if (!equal(aad, expectedAad)
            || !equal(ciphertextInput, expectedCiphertext)
            || !equal(keyInput, state.key)
            || !equal(nonce, expectedNonce)
            || !equal(tagInput, expectedTag)) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
          consumeInput = Uint8Array.from(plaintext);
          await callStaging(() => consume(consumeInput, Object.freeze({
            currentRecordPlaintextLength: expectedLength,
            recordCount: state.recordCount,
            recordIndex,
            totalPlaintextLength: Number(state.totalPlaintextLength),
          })), signal);
        } finally {
          wipe(aad, ciphertextInput, consumeInput, decryptedOutput, expectedAad,
            expectedCiphertext, expectedNonce, expectedTag, keyInput, nonce, plaintext,
            tagInput);
        }
      }
    } finally { wipe(ciphertext, header, tag); }
  }
  if (offset !== state.ciphertextBytes) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  await requireStoreEof(state, offset, signal);
  const identity = digestFinalize(digestStream, signal);
  try {
    if (!equal(identity, state.frozenCiphertextSha3_512)) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  } finally { wipe(identity); }
}

function verifyReadContext(state, expectedSourceBindingSha3_512, expectedSpoolPurpose) {
  const expected = snapshotBytes(expectedSourceBindingSha3_512, 64);
  try {
    if (expectedSpoolPurpose !== state.spoolPurpose
      || !equal(expected, state.sourceBindingSha3_512)) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  } finally { wipe(expected); }
}

export async function withExploratoryV3ReconstructedQvplSpoolRecords({
  consume,
  expectedSourceBindingSha3_512,
  expectedSpoolPurpose,
  signal,
  spool,
}) {
  checkV3M2Cancellation(signal);
  if (typeof consume !== 'function'
    || expectedSpoolPurpose !== RECONSTRUCTED_QVPL_SPOOL_PURPOSE) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const state = spoolState(spool);
  if (state.inUse) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  state.inUse = true;
  try {
    verifyReadContext(state, expectedSourceBindingSha3_512, expectedSpoolPurpose);
    await scanStoredSource(state, { consume: null, decrypt: false, signal });
    await scanStoredSource(state, { consume, decrypt: true, signal });
    return disabledV3M2Result({
      authenticated: true,
      recordCount: state.recordCount,
      sourceIdentityRevalidated: true,
      totalPlaintextLength: Number(state.totalPlaintextLength),
    });
  } catch (error) {
    let cleanupError;
    try { await cleanupState(state); } catch (failure) { cleanupError = failure; }
    if (cleanupError) throw cleanupError;
    throw error;
  } finally { state.inUse = false; }
}

const QVPL_MONOTONIC_SOURCE_PASSES = 3;

function deferred() {
  let settled = false;
  let resolvePromise;
  const promise = new Promise((resolve) => { resolvePromise = resolve; });
  return Object.freeze({
    promise,
    resolve() {
      if (!settled) {
        settled = true;
        resolvePromise();
      }
    },
  });
}

function createSpoolMonotonicSource({
  expectedSourceBindingSha3_512,
  expectedSpoolPurpose,
  signal,
  spool,
}) {
  const spoolInternal = spoolState(spool);
  const binding = snapshotBytes(expectedSourceBindingSha3_512, 64);
  const controller = new AbortController();
  const state = {
    activePass: undefined,
    binding,
    controller,
    cursor: 0n,
    passesCompleted: 0,
    protocolError: undefined,
    reading: false,
    stopped: false,
  };

  function notify(pass) {
    pass.change.resolve();
    pass.change = deferred();
  }

  function stopProducer(error) {
    state.protocolError ??= error;
    controller.abort();
    state.activePass?.current?.consumed.resolve();
    if (state.activePass) notify(state.activePass);
  }

  const baseAbort = () => stopProducer(new V3M2Error(V3_M2_ERROR_CODES.CANCELLED));
  if (signal?.aborted === true) baseAbort();
  else signal?.addEventListener?.('abort', baseAbort, { once: true });

  function startPass() {
    if (state.stopped
      || state.activePass !== undefined
      || state.passesCompleted >= QVPL_MONOTONIC_SOURCE_PASSES) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    const pass = {
      change: deferred(),
      current: undefined,
      done: false,
      error: undefined,
      nextRecordIndex: 0,
      producer: undefined,
    };
    state.activePass = pass;
    state.cursor = 0n;
    pass.producer = (async () => {
      try {
        await withExploratoryV3ReconstructedQvplSpoolRecords({
          consume: async (bytes, context) => {
            checkV3M2Cancellation(controller.signal);
            if (pass.current !== undefined
              || context.recordIndex !== pass.nextRecordIndex
              || context.currentRecordPlaintextLength !== bytes.byteLength
              || context.totalPlaintextLength !== Number(spoolInternal.totalPlaintextLength)) {
              failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
            }
            const consumed = deferred();
            pass.current = { bytes, consumed, offset: 0 };
            pass.nextRecordIndex += 1;
            notify(pass);
            try {
              await consumed.promise;
              checkV3M2Cancellation(controller.signal);
            } finally {
              pass.current = undefined;
              notify(pass);
            }
          },
          expectedSourceBindingSha3_512: binding,
          expectedSpoolPurpose,
          signal: controller.signal,
          spool,
        });
        if (pass.nextRecordIndex !== spoolInternal.recordCount) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
      } catch (error) {
        pass.error = error;
      } finally {
        pass.done = true;
        notify(pass);
      }
    })();
    return pass;
  }

  async function nextRecord(pass) {
    while (true) {
      checkV3M2Cancellation(controller.signal);
      if (pass.error !== undefined) throw pass.error;
      if (pass.current !== undefined
        && pass.current.offset < pass.current.bytes.byteLength) return pass.current;
      if (pass.done) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      const changed = pass.change.promise;
      await changed;
    }
  }

  async function read({ length, offset, signal: readSignal }) {
    if (state.reading || state.stopped || state.protocolError !== undefined) {
      const error = state.protocolError ?? new V3M2Error(V3_M2_ERROR_CODES.STAGING_FAILED);
      stopProducer(error);
      throw error;
    }
    if (readSignal?.aborted === true) {
      const error = new V3M2Error(V3_M2_ERROR_CODES.CANCELLED);
      stopProducer(error);
      throw error;
    }
    const readAbort = () => stopProducer(new V3M2Error(V3_M2_ERROR_CODES.CANCELLED));
    readSignal?.addEventListener?.('abort', readAbort, { once: true });
    state.reading = true;
    let output;
    try {
      let pass = state.activePass;
      if (pass === undefined) {
        if (offset !== 0n || state.passesCompleted >= QVPL_MONOTONIC_SOURCE_PASSES) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
        pass = startPass();
      } else if (offset !== state.cursor) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      output = new Uint8Array(length);
      let copied = 0;
      while (copied < output.byteLength) {
        const current = await nextRecord(pass);
        const take = Math.min(
          output.byteLength - copied,
          current.bytes.byteLength - current.offset,
        );
        output.set(current.bytes.subarray(current.offset, current.offset + take), copied);
        copied += take;
        current.offset += take;
        state.cursor += BigInt(take);
        if (current.offset === current.bytes.byteLength) current.consumed.resolve();
      }
      if (state.cursor === spoolInternal.totalPlaintextLength) {
        await pass.producer;
        if (pass.error !== undefined) throw pass.error;
        if (!pass.done || pass.current !== undefined) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
        state.passesCompleted += 1;
        state.activePass = undefined;
      }
      return output;
    } catch (error) {
      wipe(output);
      stopProducer(error);
      throw error;
    } finally {
      state.reading = false;
      readSignal?.removeEventListener?.('abort', readAbort);
    }
  }

  const source = defineExploratoryV3MonotonicByteSource({
    byteLength: spoolInternal.totalPlaintextLength,
    read,
  });

  async function destroy() {
    state.stopped = true;
    controller.abort();
    const pass = state.activePass;
    state.activePass?.current?.consumed.resolve();
    if (pass) {
      notify(pass);
      await pass.producer;
    }
    try { signal?.removeEventListener?.('abort', baseAbort); }
    finally { wipe(binding); }
    if (pass?.error instanceof V3M2Error
      && pass.error.code !== V3_M2_ERROR_CODES.CANCELLED) throw pass.error;
  }

  return Object.freeze({
    destroy,
    get passesCompleted() { return state.passesCompleted; },
    get protocolError() { return state.protocolError ?? state.activePass?.error; },
    source,
  });
}

export async function withExploratoryV3ReconstructedQvplSpoolSource({
  consume,
  expectedSourceBindingSha3_512,
  expectedSpoolPurpose,
  signal,
  spool,
}) {
  spoolState(spool);
  let adapter;
  let primaryError;
  let result;
  try {
    if (typeof consume !== 'function'
      || expectedSpoolPurpose !== RECONSTRUCTED_QVPL_SPOOL_PURPOSE) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    adapter = createSpoolMonotonicSource({
      expectedSourceBindingSha3_512,
      expectedSpoolPurpose,
      signal,
      spool,
    });
    checkV3M2Cancellation(signal);
    result = await consume(adapter.source);
    if (adapter.protocolError !== undefined) throw adapter.protocolError;
    if (adapter.passesCompleted !== QVPL_MONOTONIC_SOURCE_PASSES) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  } catch (error) { primaryError = error; }
  let cleanupFailed = false;
  try { await adapter?.destroy(); } catch { cleanupFailed = true; }
  try {
    const rolledBack = await rollbackExploratoryV3EncryptedTransactionalSpool({ spool });
    if (rolledBack.rolledBack !== true) cleanupFailed = true;
  } catch { cleanupFailed = true; }
  if (cleanupFailed) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  if (signal?.aborted === true
    || (primaryError instanceof V3M2Error
      && primaryError.code === V3_M2_ERROR_CODES.CANCELLED)) {
    failV3M2(V3_M2_ERROR_CODES.CANCELLED);
  }
  if (primaryError !== undefined) throw primaryError;
  return result;
}

export async function rollbackExploratoryV3EncryptedTransactionalSpool({ spool }) {
  const state = spoolState(spool, true);
  if (state.inUse) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  await cleanupState(state);
  return disabledV3M2Result({ rolledBack: true });
}

async function rollbackPublication(operations, transaction) {
  try {
    return await operations.rollback({ transaction }) === true;
  } catch { return false; }
}

async function commitPublication(operations, transaction, signal) {
  checkV3M2Cancellation(signal);
  let result;
  try {
    // Atomic commit is the final, non-cancellable boundary once invoked.
    result = await operations.commit({ signal, transaction });
  } catch {
    if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  if (result !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
}

export async function publishExploratoryV3ReconstructedQvplSpool({
  authorizePublication,
  expectedSourceBindingSha3_512,
  expectedSpoolPurpose,
  operations: candidateOperations,
  signal,
  spool,
}) {
  checkV3M2Cancellation(signal);
  if (typeof authorizePublication !== 'function'
    || expectedSpoolPurpose !== RECONSTRUCTED_QVPL_SPOOL_PURPOSE) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const operations = normalizePublicationOperations(candidateOperations);
  const state = spoolState(spool);
  if (state.inUse) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  state.inUse = true;
  let transaction;
  let committed = false;
  try {
    verifyReadContext(state, expectedSourceBindingSha3_512, expectedSpoolPurpose);
    await scanStoredSource(state, { consume: null, decrypt: false, signal });
    let authorized = false;
    try {
      authorized = await authorizePublication(Object.freeze({
        recordCount: state.recordCount,
        spoolPurpose: state.spoolPurpose,
        totalPlaintextLength: Number(state.totalPlaintextLength),
      }));
    } catch { failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE); }
    checkV3M2Cancellation(signal);
    if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    transaction = await callStaging(() => operations.begin({
      expectedByteLength: state.totalPlaintextLength,
      signal,
    }), signal);
    if ((typeof transaction !== 'object' && typeof transaction !== 'function')
      || transaction === null) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    await scanStoredSource(state, {
      consume: async (bytes, context) => {
        const result = await callStaging(
          () => operations.write({ bytes, context, signal, transaction }), signal,
        );
        if (result !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      },
      decrypt: true,
      signal,
    });
    const finishResult = await callStaging(() => operations.finish({
      expectedByteLength: state.totalPlaintextLength,
      signal,
      transaction,
    }), signal);
    if (finishResult !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    await cleanupState(state);
    await commitPublication(operations, transaction, signal);
    committed = true;
    return disabledV3M2Result({
      cleanupCompletedBeforeCommit: true,
      committed: true,
      totalPlaintextLength: Number(state.totalPlaintextLength),
    });
  } catch (error) {
    let cleanupFailed = false;
    let rollbackFailed = false;
    if (transaction !== undefined && !committed) {
      rollbackFailed = !(await rollbackPublication(operations, transaction));
    }
    if (!state.destroyed) {
      try { await cleanupState(state); } catch { cleanupFailed = true; }
    }
    if (cleanupFailed || rollbackFailed) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    throw error;
  } finally { state.inUse = false; }
}
