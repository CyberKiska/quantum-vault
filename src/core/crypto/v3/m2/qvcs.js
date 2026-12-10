import { sourceRecoveryLimits } from './recovery-resource-limits.js';
import { V3_SUITES, admitV3Suite } from '../suite-registry.js';
import { V3_ARCHIVE_STATE_PROFILE_ID } from '../archive-objects/archive-state.js';
import { fromHex, timingSafeEqual, toHex } from '../../bytes.js';
import {
  V3_DIGEST_PURPOSES,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
  validateV3TypedReference,
} from '../digest-profile.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';
import {
  V3_QENC_CONTEXTS,
  encodeExploratoryV3SealedCarrierContext,
} from '../qenc/contexts.js';
import {
  V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  createExploratoryV3QvicStreamRouter,
  disposeExploratoryV3QvicStreamedControl,
  disposeExploratoryV3QvicStreamedShare,
  disposeExploratoryV3VerifiedQvic,
  exploratoryV3VerifiedQvicIdentity,
  isExploratoryV3VerifiedQvic,
  verifyExploratoryV3Qvic,
  withExploratoryV3QvicCreationSource,
  verifyExploratoryV3QvicStreamedControl,
} from './qvic.js';
import {
  createExploratoryV3QvspCreationSource,
  createExploratoryV3QvspStreamCollector,
  createExploratoryV3QvspStreamRouter,
  writeExploratoryV3Qvsp,
} from './qvsp.js';
import {
  V3_BYTE_SOURCE_READ_MAXIMUM_BYTES,
  createExploratoryV3VerifiedSnapshotByteSource,
  withExploratoryV3PrefixedByteSource,
  isExploratoryV3SeekableImmutableByteSource,
  isExploratoryV3StableSnapshotByteSource,
  readExploratoryV3ByteSource,
} from './byte-source.js';
import {
  V3_AUTHENTICATED_QVFR_SPOOL_PURPOSE,
  createExploratoryV3AuthenticatedQvfrSpoolHandoff,
  createExploratoryV3EncryptedTransactionalSpool,
  rollbackExploratoryV3AuthenticatedQvfrSpoolHandoff,
  rollbackExploratoryV3EncryptedTransactionalSpool,
} from './transactional-spool.js';
import { V3_QVFR_PROFILE_ID } from './qvfr.js';
import {
  bindExploratoryV3RecoveryDigestProvider,
  bindExploratoryV3RecoveryProviderOperationRole,
  bindExploratoryV3RecoveryProviderPlanOperationRole,
  bindExploratoryV3RecoveryProviderPreflightReceipt,
  createExploratoryV3RecoveryProviderPlan,
  isExploratoryV3RecoveryProviderPreflightReceipt,
  runExploratoryV3QvcsRecoveryProviderPreflight,
} from './recovery-provider-preflight.js';

import { V3_QVCS_HEADER_BYTES, V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES, V3_QVCS_PADDING_CAPACITIES } from './qvcs-geometry.js';
export { V3_QVCS_HEADER_BYTES, V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES, V3_QVCS_PADDING_CAPACITIES };
export const V3_QVCS_OUTER_CORE_BYTES = 1_636;
export const V3_QVCS_RECORD_MAXIMUM_COUNT = 12_288;
export const V3_QVCS_WIRE_MAXIMUM_BYTES = 12_885_198_468n;
export const V3_QVCS_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;
export const V3_QVCS_CANDIDATE_MAXIMUM_COUNT = 64;
export const V3_QVCS_TWO_PASS_THRESHOLD_BYTES = 8 * 1024 * 1024;
export const V3_QVCS_OPERATIONS_STATUS = 'exploratory-disabled';


const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x53]);
const PRIVATE_DER_PREFIX = fromHex('3054020100300b060960864801650304040304428040');
const CANDIDATE_FIELDS = Object.freeze([
  'claimedPublicKeyRef', 'kemSuiteId', 'keyObjectGeneration', 'privateKeyDer',
  'privateKeyEncodingId',
]);
const OPERATION_FIELDS = Object.freeze([
  'conformingBytesEnabled', 'decapsulate', 'decryptRecord', 'encryptRecord', 'encapsulate', 'kmac256',
  'operationallyEnabled', 'preflight', 'productionEligible', 'releaseEligible', 'seedExpand',
  'status', 'randomBytes', 'unwrapDek',
]);
const CREATION_TRANSACTIONS = new WeakMap();
const SOURCE_STRUCTURES = new WeakMap();
const SOURCE_BACKED_VERIFIED_CAPSULES = new WeakMap();
const SOURCE_BACKED_PENDING_SHARES = new WeakSet();
const RECOVERY_BATCHES = new WeakMap();

export function createExploratoryV3QvcsCreationTransaction() {
  const transaction = Object.freeze({
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_QVCS_OPERATIONS_STATUS,
  });
  CREATION_TRANSACTIONS.set(transaction, new Set());
  return transaction;
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function wipe(...values) {
  for (const value of values) if (value instanceof Uint8Array) value.fill(0);
}

function bump(counter, key) {
  if (counter !== undefined) counter[key] = (counter[key] ?? 0) + 1;
}

function normalizeOperations(operations) {
  exactKeys(operations, OPERATION_FIELDS);
  if (operations.status !== V3_QVCS_OPERATIONS_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || ['decapsulate', 'decryptRecord', 'encryptRecord', 'encapsulate', 'kmac256', 'preflight',
      'randomBytes', 'seedExpand', 'unwrapDek']
      .some((name) => typeof operations[name] !== 'function')) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

function snapshotNormalizedOperations(operations) {
  exactKeys(operations, OPERATION_FIELDS);
  try {
    const snapshot = Object.freeze(Object.fromEntries(
      OPERATION_FIELDS.map((field) => [field, operations[field]]),
    ));
    normalizeOperations(snapshot);
    return snapshot;
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

export function defineExploratoryV3QvcsOperations({
  decapsulate,
  decryptRecord,
  encryptRecord,
  encapsulate,
  kmac256,
  preflight,
  randomBytes,
  seedExpand,
  unwrapDek,
}) {
  for (const operation of [decapsulate, decryptRecord, encryptRecord, encapsulate, kmac256,
    preflight, randomBytes, seedExpand, unwrapDek]) {
    if (typeof operation !== 'function') throw new TypeError('QVCS operations must be functions');
  }
  return Object.freeze({
    conformingBytesEnabled: false,
    decapsulate,
    decryptRecord,
    encryptRecord,
    encapsulate,
    kmac256,
    operationallyEnabled: false,
    preflight,
    productionEligible: false,
    releaseEligible: false,
    randomBytes,
    seedExpand,
    status: V3_QVCS_OPERATIONS_STATUS,
    unwrapDek,
  });
}

function publicKeyReference(publicKey, digestProvider, signal) {
  const digest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-KEY-OBJECT-GENERATION-1' }),
      Object.freeze({ id: 2, type: 'ASCII_ID', value: 'ML-KEM-1024-FIPS203-v1' }),
      Object.freeze({ id: 3, type: 'ASCII_ID', value: 'ML-KEM-1024-RAW-EK-v1' }),
      Object.freeze({ id: 4, type: 'OCTETS', value: publicKey }),
    ]),
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
    signal,
  });
  return createExploratoryV3TypedReference({ digest, purpose: V3_DIGEST_PURPOSES.publicKeyRef });
}

export function deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  validatePublicKey(publicKey);
  return publicKeyReference(publicKey, digestProvider, signal);
}

function validatePublicKey(publicKey) {
  requireUnsharedBytes(publicKey, 1_568);
  for (let offset = 0; offset < 1_536; offset += 3) {
    const first = publicKey[offset] | ((publicKey[offset + 1] & 0x0f) << 8);
    const second = (publicKey[offset + 1] >>> 4) | (publicKey[offset + 2] << 4);
    if (first >= 3_329 || second >= 3_329) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function parseSeed(privateKeyDer) {
  requireUnsharedBytes(privateKeyDer, 86);
  if (!timingSafeEqual(privateKeyDer.subarray(0, PRIVATE_DER_PREFIX.byteLength),
    PRIVATE_DER_PREFIX)) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  return privateKeyDer.slice(PRIVATE_DER_PREFIX.byteLength);
}

// The sole portable private interchange: transient and unprotected, so callers
// hold it in memory only and release nothing but a protected export of it.
export function encodeExploratoryV3RecipientSeedKey(seed) {
  requireUnsharedBytes(seed, 64);
  const privateKeyDer = new Uint8Array(86);
  privateKeyDer.set(PRIVATE_DER_PREFIX);
  privateKeyDer.set(seed, PRIVATE_DER_PREFIX.byteLength);
  return privateKeyDer;
}

function referenceOrder(left, right) {
  const leftKey = `${left.objectType}\0${left.digestAlgorithm}\0${left.digestValue}`;
  const rightKey = `${right.objectType}\0${right.digestAlgorithm}\0${right.digestValue}`;
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
}

function snapshotCandidates(candidates) {
  if (!Array.isArray(candidates)) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  if (candidates.length > V3_QVCS_CANDIDATE_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const snapshots = [];
  try {
    for (const candidate of candidates) {
      exactKeys(candidate, CANDIDATE_FIELDS);
      if (candidate.keyObjectGeneration !== 'QV-KEY-OBJECT-GENERATION-1'
        || candidate.kemSuiteId !== 'ML-KEM-1024-FIPS203-v1'
        || candidate.privateKeyEncodingId
          !== 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1') {
        failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
      }
      const claimedPublicKeyRef = validateV3TypedReference(candidate.claimedPublicKeyRef);
      if (claimedPublicKeyRef.objectType !== 'public-key') {
        failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
      }
      const candidateDer = requireUnsharedBytes(candidate.privateKeyDer, 86);
      parseSeed(candidateDer).fill(0);
      const privateKeyDer = Uint8Array.from(candidateDer);
      snapshots.push(Object.freeze({
        claimedPublicKeyRef: Object.freeze({ ...claimedPublicKeyRef }),
        kemSuiteId: candidate.kemSuiteId,
        keyObjectGeneration: candidate.keyObjectGeneration,
        privateKeyDer,
        privateKeyEncodingId: candidate.privateKeyEncodingId,
      }));
    }
  } catch (error) {
    for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
    if (error?.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT) throw error;
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  snapshots.sort((left, right) => referenceOrder(
    left.claimedPublicKeyRef, right.claimedPublicKeyRef,
  ));
  for (let index = 1; index < snapshots.length; index += 1) {
    if (referenceOrder(
      snapshots[index - 1].claimedPublicKeyRef,
      snapshots[index].claimedPublicKeyRef,
    ) === 0) {
      for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
      failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    }
  }
  return snapshots;
}

function validatePreflight(value) {
  try {
    exactKeys(value, ['ciphertext', 'publicKey', 'seed', 'sharedSecret']);
    requireUnsharedBytes(value.ciphertext, 1_568);
    validatePublicKey(value.publicKey);
    requireUnsharedBytes(value.seed, 64);
    requireUnsharedBytes(value.sharedSecret, 32);
    return Object.freeze({
      ciphertext: Uint8Array.from(value.ciphertext),
      publicKey: Uint8Array.from(value.publicKey),
      seed: Uint8Array.from(value.seed),
      sharedSecret: Uint8Array.from(value.sharedSecret),
    });
  } finally {
    wipe(value?.ciphertext, value?.publicKey, value?.seed, value?.sharedSecret);
  }
}

async function kmac({ customization, input, key, operations, outputBytes, signal, workCounter }) {
  const keyInput = Uint8Array.from(key);
  const messageInput = Uint8Array.from(input);
  let output;
  try {
    bump(workCounter, 'kmac256Calls');
    output = await operations.kmac256({
      customization,
      input: messageInput,
      key: keyInput,
      outputBytes,
      signal,
    });
    checkV3M2Cancellation(signal);
    requireUnsharedBytes(output, outputBytes);
    return Uint8Array.from(output);
  } finally {
    wipe(keyInput, messageInput, output);
  }
}

function keyContext(structure, claimedPublicKeyRef) {
  return encodeExploratoryV3SealedCarrierContext('sealedCarrierKeyContext', [
    3,
    V3_SUITES.sealed1.id,
    'QV-SEALED-CAPSULE-CONTEXT-v1',
    structure.outerCoreBytes,
    claimedPublicKeyRef,
  ]);
}

async function normalizeCandidates({ candidates, digestProvider, operations, preflight,
  signal, workCounter }) {
  let failed = false;
  let completed = false;
  const normalized = [];
  try {
    for (const candidate of candidates) {
    checkV3M2Cancellation(signal);
    let seed = parseSeed(candidate.privateKeyDer);
    let expanded;
    let publicKey;
    let pairwise;
    let recovered;
    let seedInput;
    let pairwisePublicInput;
    let pairwiseCiphertextInput;
    let pairwiseSeedInput;
    try {
      try {
        bump(workCounter, 'seedExpandCalls');
        seedInput = Uint8Array.from(seed);
        expanded = await operations.seedExpand({ seed: seedInput, signal });
        checkV3M2Cancellation(signal);
        exactKeys(expanded, ['publicKey']);
        publicKey = Uint8Array.from(requireUnsharedBytes(expanded.publicKey, 1_568));
        validatePublicKey(publicKey);
        if (!compareV3TypedReferences(
          publicKeyReference(publicKey, digestProvider, signal),
          candidate.claimedPublicKeyRef,
        )) failed = true;
      } catch (error) {
        if (signal?.aborted) throw error;
        failed = true;
        wipe(publicKey, seed);
        publicKey = Uint8Array.from(preflight.publicKey);
        seed = Uint8Array.from(preflight.seed);
      }
      try {
        bump(workCounter, 'pairwiseEncapsulationCalls');
        pairwisePublicInput = Uint8Array.from(publicKey);
        pairwise = await operations.encapsulate({ publicKey: pairwisePublicInput, signal });
        checkV3M2Cancellation(signal);
        exactKeys(pairwise, ['ciphertext', 'sharedSecret']);
        requireUnsharedBytes(pairwise.ciphertext, 1_568);
        requireUnsharedBytes(pairwise.sharedSecret, 32);
      } catch (error) {
        if (signal?.aborted) throw error;
        failed = true;
        pairwise = {
          ciphertext: Uint8Array.from(preflight.ciphertext),
          sharedSecret: Uint8Array.from(preflight.sharedSecret),
        };
      }
      try {
        bump(workCounter, 'pairwiseDecapsulationCalls');
        pairwiseCiphertextInput = Uint8Array.from(pairwise.ciphertext);
        pairwiseSeedInput = Uint8Array.from(seed);
        recovered = await operations.decapsulate({
          ciphertext: pairwiseCiphertextInput,
          seed: pairwiseSeedInput,
          signal,
        });
        checkV3M2Cancellation(signal);
        requireUnsharedBytes(recovered, 32);
      } catch (error) {
        if (signal?.aborted) throw error;
        failed = true;
        wipe(recovered);
        recovered = new Uint8Array(32);
      }
      if (!timingSafeEqual(recovered, pairwise.sharedSecret)) failed = true;
      normalized.push(Object.freeze({ candidate, seed: Uint8Array.from(seed) }));
    } finally {
      wipe(seed, expanded?.publicKey, publicKey,
        pairwise?.ciphertext, pairwise?.sharedSecret, recovered, seedInput, pairwisePublicInput,
        pairwiseCiphertextInput, pairwiseSeedInput);
    }
    }
    if (failed) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    completed = true;
    return normalized;
  } finally {
    if (!completed) {
      for (const candidate of normalized) candidate.seed.fill(0);
    }
  }
}

async function createRecoveryBatch({
  candidates,
  digestProvider,
  operations: candidateOperations,
  recoveryProviderPlan,
  signal,
  workCounter,
}) {
  const snapshots = snapshotCandidates(candidates);
  if (snapshots.length === 0) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  let bindingOperations;
  let operations;
  let normalized = [];
  let preflight;
  let preflightReceipt;
  let stableDigestProvider;
  try {
    bindingOperations = candidateOperations;
    operations = snapshotNormalizedOperations(bindingOperations);
    if (recoveryProviderPlan !== undefined) {
      try {
        bindExploratoryV3RecoveryProviderPlanOperationRole({
          carrierKind: 'qvcs',
          operations: bindingOperations,
          recoveryProviderPlan,
          role: 'carrier',
        });
      } catch {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
    }
    try {
      bump(workCounter, 'preflightCalls');
      const result = await runExploratoryV3QvcsRecoveryProviderPreflight({
        digestProvider,
        operationSnapshot: operations,
        operations: bindingOperations,
        recoveryProviderPlan,
        signal,
        testOnlyWorkCounter: workCounter,
      });
      if (!isExploratoryV3RecoveryProviderPreflightReceipt({
        carrierKind: 'qvcs', digestProvider,
        operationSnapshot: operations,
        operations: bindingOperations, receipt: result?.receipt,
      })) failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
      preflightReceipt = result.receipt;
      stableDigestProvider = bindExploratoryV3RecoveryDigestProvider({
        digestProvider, receipt: preflightReceipt,
      });
      preflight = validatePreflight(result.retained);
      checkV3M2Cancellation(signal);
    } catch (error) {
      if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
    }
    normalized = await normalizeCandidates({
      candidates: snapshots,
      digestProvider: stableDigestProvider,
      operations,
      preflight,
      signal,
      workCounter,
    });
    const batch = Object.freeze({});
    RECOVERY_BATCHES.set(batch, {
      bindingDigestProvider: digestProvider,
      bindingOperations,
      digestProvider: stableDigestProvider,
      normalized,
      operations,
      preflightReceipt,
      snapshots,
    });
    return batch;
  } catch (error) {
    for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
    for (const candidate of normalized) candidate.seed.fill(0);
    throw error;
  } finally {
    wipe(preflight?.ciphertext, preflight?.seed, preflight?.publicKey,
      preflight?.sharedSecret);
  }
}

function disposeRecoveryBatch(batch) {
  const retained = RECOVERY_BATCHES.get(batch);
  if (!retained) return false;
  RECOVERY_BATCHES.delete(batch);
  for (const candidate of retained.snapshots) candidate.privateKeyDer.fill(0);
  for (const candidate of retained.normalized) candidate.seed.fill(0);
  return true;
}

// The external key adapter reuses the exact carrier admission checks. The
// callback borrows owned seed wrappers; they are wiped on every exit.
export async function withExploratoryV3ValidatedRecipientCandidates({ consume, ...options }) {
  if (typeof consume !== 'function') throw new TypeError('key consumer required');
  const batch = await createRecoveryBatch(options);
  try {
    return await consume(Object.freeze([...RECOVERY_BATCHES.get(batch).snapshots]));
  } finally { disposeRecoveryBatch(batch); }
}

function recoveryBatchContext(batch, digestProvider, candidateOperations) {
  const retained = RECOVERY_BATCHES.get(batch);
  if (!retained
    || retained.bindingDigestProvider !== digestProvider
    || retained.bindingOperations !== candidateOperations) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return retained;
}

// Only a completed key trial with zero matches may exclude a sealed source.
// The pinned GCM provider cannot distinguish a damaged tag from an internal
// decryption failure. Either aborts the selection before publication.
const UNOPENED_SOURCES = new WeakSet();
function failUnopenedSource() {
  const error = new V3M2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  UNOPENED_SOURCES.add(error);
  throw error;
}

async function selectCandidate({ normalized, operations, signal, structure, workCounter }) {
  let failure = false;
  let matches = 0;
  let selected = null;
  for (const entry of normalized) {
    checkV3M2Cancellation(signal);
    let sharedSecret;
    let check;
    let ciphertextInput;
    let seedCopy;
    const context = keyContext(structure, entry.candidate.claimedPublicKeyRef);
    try {
      try {
        bump(workCounter, 'carrierDecapsulationCalls');
        ciphertextInput = structure.mlKem1024Ciphertext;
        seedCopy = Uint8Array.from(entry.seed);
        sharedSecret = await operations.decapsulate({
          ciphertext: ciphertextInput,
          seed: seedCopy,
          signal,
        });
        checkV3M2Cancellation(signal);
        requireUnsharedBytes(sharedSecret, 32);
      } catch (error) {
        if (signal?.aborted) throw error;
        failure = true;
        wipe(sharedSecret);
        sharedSecret = new Uint8Array(32);
      }
      try {
        check = await kmac({
          customization: 'QV-v3 sealed carrier key check',
          input: context,
          key: sharedSecret,
          operations,
          outputBytes: 32,
          signal,
          workCounter,
        });
      } catch (error) {
        if (signal?.aborted) throw error;
        failure = true;
        wipe(check);
        check = new Uint8Array(32);
      }
      const matched = timingSafeEqual(check, structure.keyCheck);
      if (!failure && matched) {
        matches += 1;
        wipe(selected?.sharedSecret);
        selected = { entry, keyContext: context, sharedSecret: Uint8Array.from(sharedSecret) };
      }
    } finally {
      wipe(sharedSecret, check, ciphertextInput, seedCopy);
    }
  }
  if (failure || matches !== 1 || selected === null) {
    wipe(selected?.sharedSecret);
    if (!failure && matches === 0) failUnopenedSource();
    failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  return selected;
}

function recordContext(structure, record, contextId) {
  return encodeExploratoryV3SealedCarrierContext(contextId, [
    structure.headerBytes,
    record.index,
    record.ciphertextLength,
    record.ciphertextLength,
    structure.recordCount,
  ]);
}

function nonce(prefix, index) {
  const output = new Uint8Array(12);
  output.set(prefix);
  new DataView(output.buffer).setUint32(8, index, false);
  return output;
}

async function deriveCarrierKeys({ keyContextBytes, operations, sharedSecret, signal, workCounter }) {
  const recordRootKey = await kmac({ customization: 'QV-v3 sealed carrier record root',
    input: keyContextBytes, key: sharedSecret, operations, outputBytes: 32, signal, workCounter });
  let ivKey;
  let noncePrefix;
  try {
    ivKey = await kmac({ customization: 'QV-v3 sealed carrier IV key', input: keyContextBytes,
      key: sharedSecret, operations, outputBytes: 32, signal, workCounter });
    noncePrefix = await kmac({ customization: 'QV-v3 sealed carrier nonce prefix',
      input: keyContextBytes, key: ivKey, operations, outputBytes: 8, signal, workCounter });
    return { noncePrefix, recordRootKey };
  } catch (error) {
    wipe(recordRootKey, noncePrefix);
    throw error;
  } finally {
    wipe(ivKey);
  }
}

async function decryptPass({ collector, operations, retain, signal, structure, keys, workCounter }) {
  const retained = [];
  try {
    for (const record of structure.records) {
      checkV3M2Cancellation(signal);
      const keyInput = recordContext(structure, record, 'sealedCarrierRecordKeyContext');
      let recordKey;
      let plaintext;
      let recordKeyInput;
      const recordNonce = nonce(keys.noncePrefix, record.index);
      const aad = recordContext(structure, record, 'sealedCarrierRecordAad');
      try {
        recordKey = await kmac({ customization: 'QV-v3 sealed carrier record key',
          input: keyInput, key: keys.recordRootKey, operations, outputBytes: 32, signal,
          workCounter });
        bump(workCounter, 'gcmDecryptCalls');
        recordKeyInput = Uint8Array.from(recordKey);
        plaintext = await operations.decryptRecord({
          aad,
          ciphertext: record.ciphertext,
          key: recordKeyInput,
          nonce: recordNonce,
          signal,
          tag: record.tag,
        });
        checkV3M2Cancellation(signal);
        requireUnsharedBytes(plaintext, record.ciphertextLength);
        if (collector) collector.push(plaintext);
        else if (retain) retained.push(Uint8Array.from(plaintext));
      } catch (error) {
        if (signal?.aborted) throw error;
        failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
      } finally {
        wipe(aad, keyInput, plaintext, recordKey, recordKeyInput, recordNonce);
      }
    }
    return retained;
  } catch (error) {
    for (const chunk of retained) chunk.fill(0);
    throw error;
  }
}

async function* decryptSourceRecords({
  digestProvider,
  operations,
  passResult,
  signal,
  structure,
  keys,
  workCounter,
}) {
  const internal = SOURCE_STRUCTURES.get(structure);
  if (!internal) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  checkV3M2Cancellation(signal);
  const digestStream = digestProvider.createStream({ signal });
  checkV3M2Cancellation(signal);
  const header = await readExploratoryV3ByteSource({
    length: V3_QVCS_HEADER_BYTES,
    offset: 0n,
    signal,
    source: internal.source,
  });
  try {
    if (!timingSafeEqual(header, internal.headerBytes)) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    checkV3M2Cancellation(signal);
    digestStream.update(header);
    checkV3M2Cancellation(signal);
  } finally { header.fill(0); }
  for (const record of internal.records) {
    checkV3M2Cancellation(signal);
    const recordHeader = await readExploratoryV3ByteSource({
      length: 8,
      offset: record.headerOffset,
      signal,
      source: internal.source,
    });
    const ciphertext = await readExploratoryV3ByteSource({
      length: record.ciphertextLength,
      offset: record.bodyOffset,
      signal,
      source: internal.source,
    });
    const tag = await readExploratoryV3ByteSource({
      length: 16,
      offset: record.tagOffset,
      signal,
      source: internal.source,
    });
    const view = new DataView(
      recordHeader.buffer, recordHeader.byteOffset, recordHeader.byteLength,
    );
    if (view.getUint32(0, false) !== record.index
      || view.getUint32(4, false) !== record.ciphertextLength) {
      wipe(recordHeader, ciphertext, tag);
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    checkV3M2Cancellation(signal);
    digestStream.update(recordHeader);
    checkV3M2Cancellation(signal);
    digestStream.update(ciphertext);
    checkV3M2Cancellation(signal);
    digestStream.update(tag);
    checkV3M2Cancellation(signal);
    const keyInput = recordContext(structure, record, 'sealedCarrierRecordKeyContext');
    let recordKey;
    let recordKeyInput;
    let plaintext;
    const recordNonce = nonce(keys.noncePrefix, record.index);
    const aad = recordContext(structure, record, 'sealedCarrierRecordAad');
    const expectedAad = Uint8Array.from(aad);
    const expectedCiphertext = Uint8Array.from(ciphertext);
    const expectedNonce = Uint8Array.from(recordNonce);
    const expectedTag = Uint8Array.from(tag);
    try {
      recordKey = await kmac({
        customization: 'QV-v3 sealed carrier record key',
        input: keyInput,
        key: keys.recordRootKey,
        operations,
        outputBytes: 32,
        signal,
        workCounter,
      });
      bump(workCounter, 'gcmDecryptCalls');
      recordKeyInput = Uint8Array.from(recordKey);
      plaintext = await operations.decryptRecord({
        aad, ciphertext, key: recordKeyInput, nonce: recordNonce, signal, tag,
      });
      checkV3M2Cancellation(signal);
      requireUnsharedBytes(plaintext, record.ciphertextLength);
      if (!timingSafeEqual(aad, expectedAad)
        || !timingSafeEqual(ciphertext, expectedCiphertext)
        || !timingSafeEqual(recordKeyInput, recordKey)
        || !timingSafeEqual(recordNonce, expectedNonce)
        || !timingSafeEqual(tag, expectedTag)) {
        failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
      }
      try { yield plaintext; } finally { wipe(plaintext); }
    } catch (error) {
      if (signal?.aborted) throw error;
      failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    } finally {
      wipe(aad, ciphertext, expectedAad, expectedCiphertext, expectedNonce, expectedTag,
        keyInput, plaintext, recordHeader, recordKey, recordKeyInput, recordNonce, tag);
    }
  }
  checkV3M2Cancellation(signal);
  passResult.identity = digestStream.finalize();
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(passResult.identity, 64);
  passResult.completed = true;
}

function carrierIdentity(bytes, digestProvider, signal) {
  checkV3M2Cancellation(signal);
  const stream = digestProvider.createStream({ signal });
  checkV3M2Cancellation(signal);
  for (let offset = 0; offset < bytes.byteLength; offset += 1_048_576) {
    checkV3M2Cancellation(signal);
    stream.update(bytes.subarray(offset, Math.min(bytes.byteLength, offset + 1_048_576)));
    checkV3M2Cancellation(signal);
  }
  let digest;
  try {
    checkV3M2Cancellation(signal);
    digest = stream.finalize();
    checkV3M2Cancellation(signal);
    requireUnsharedBytes(digest, 64);
    return digest;
  } catch (error) {
    digest?.fill(0);
    throw error;
  }
}

function coarsen(error, signal) {
  if (signal?.aborted || error?.code === V3_M2_ERROR_CODES.CANCELLED) {
    failV3M2(V3_M2_ERROR_CODES.CANCELLED);
  }
  if (error?.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT) throw error;
  failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
}

function parseHeader(bytes, {
  enforceLocalMaximum = true,
  totalBytes = BigInt(bytes.byteLength),
} = {}) {
  if (bytes.byteLength < V3_QVCS_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (enforceLocalMaximum && totalBytes > BigInt(V3_QVCS_LOCAL_MAXIMUM_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const generation = view.getUint16(4, false);
  const flags = view.getUint16(6, false);
  const suiteCode = view.getUint16(8, false);
  const paddedSizeClassId = view.getUint16(10, false);
  const recordCount = view.getUint32(12, false);
  const recordPlaintextMaximum = view.getUint32(16, false);
  const paddedPlaintextLength = view.getBigUint64(20, false);
  const recordAreaLength = view.getBigUint64(28, false);
  const total = BigInt(V3_QVCS_HEADER_BYTES) + recordAreaLength;
  if (recordCount > V3_QVCS_RECORD_MAXIMUM_COUNT
    || paddedPlaintextLength > 12_884_901_888n
    || recordAreaLength > 12_885_196_800n
    || total > V3_QVCS_WIRE_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC) || flags !== 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (generation !== 3) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION);
  const refusal = admitV3Suite('sealed', suiteCode, 'open');
  if (refusal) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_SUITE, refusal);
  const capacity = V3_QVCS_PADDING_CAPACITIES[paddedSizeClassId - 1];
  if (capacity === undefined
    || paddedPlaintextLength !== capacity
    || recordCount < 1
    || recordPlaintextMaximum !== V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const maximum = BigInt(V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
  const expectedCount = Number((paddedPlaintextLength + maximum - 1n) / maximum);
  if (recordCount !== expectedCount
    || recordAreaLength !== paddedPlaintextLength + (24n * BigInt(recordCount))
    || total !== totalBytes) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({
    paddedPlaintextLength: Number(paddedPlaintextLength),
    paddedSizeClassId,
    recordAreaLength: Number(recordAreaLength),
    recordCount,
    view,
  });
}

export function readExploratoryV3QvcsStructure({ bytes, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const header = parseHeader(bytes);
  const headerBytes = bytes.slice(0, V3_QVCS_HEADER_BYTES);
  const outerCoreBytes = headerBytes.slice(0, V3_QVCS_OUTER_CORE_BYTES);
  const mlKem1024Ciphertext = headerBytes.slice(36, 1_604);
  const carrierSalt = headerBytes.slice(1_604, 1_636);
  const keyCheck = headerBytes.slice(1_636, 1_668);
  const records = [];
  let offset = V3_QVCS_HEADER_BYTES;
  try {
    for (let index = 0; index < header.recordCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset > bytes.byteLength - 8) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const recordIndex = header.view.getUint32(offset, false);
      const ciphertextLength = header.view.getUint32(offset + 4, false);
      offset += 8;
      const expectedLength = index + 1 < header.recordCount
        ? V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        : header.paddedPlaintextLength
          - (index * V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
      if (recordIndex !== index
        || ciphertextLength !== expectedLength
        || ciphertextLength < 1
        || ciphertextLength > V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        || ciphertextLength > bytes.byteLength - offset - 16) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const ciphertext = bytes.slice(offset, offset + ciphertextLength);
      offset += ciphertextLength;
      const tag = bytes.slice(offset, offset + 16);
      offset += 16;
      records.push({ ciphertext, ciphertextLength, index, tag });
    }
    if (offset !== bytes.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  } catch (error) {
    headerBytes.fill(0);
    outerCoreBytes.fill(0);
    mlKem1024Ciphertext.fill(0);
    carrierSalt.fill(0);
    keyCheck.fill(0);
    for (const record of records) {
      record.ciphertext.fill(0);
      record.tag.fill(0);
    }
    throw error;
  }
  return disabledV3M2Result({
    authenticated: false,
    get carrierSalt() { return Uint8Array.from(carrierSalt); },
    get headerBytes() { return Uint8Array.from(headerBytes); },
    get keyCheck() { return Uint8Array.from(keyCheck); },
    get mlKem1024Ciphertext() { return Uint8Array.from(mlKem1024Ciphertext); },
    get outerCoreBytes() { return Uint8Array.from(outerCoreBytes); },
    paddedPlaintextLength: header.paddedPlaintextLength,
    paddedSizeClassId: header.paddedSizeClassId,
    plaintextParsed: false,
    providerCalls: 0,
    recordAreaLength: header.recordAreaLength,
    recordCount: header.recordCount,
    get records() { return Object.freeze(records.map((record) => Object.freeze({
      ciphertext: Uint8Array.from(record.ciphertext),
      ciphertextLength: record.ciphertextLength,
      index: record.index,
      tag: Uint8Array.from(record.tag),
    }))); },
    standaloneFramingValidated: true,
  });
}

export async function readExploratoryV3QvcsStructureSource({ source, signal }) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(V3_QVCS_HEADER_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVCS_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const headerBytes = await readExploratoryV3ByteSource({
    length: V3_QVCS_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  const outerCoreBytes = headerBytes.slice(0, V3_QVCS_OUTER_CORE_BYTES);
  const mlKem1024Ciphertext = headerBytes.slice(36, 1_604);
  const carrierSalt = headerBytes.slice(1_604, 1_636);
  const keyCheck = headerBytes.slice(1_636, 1_668);
  const records = [];
  try {
    const header = parseHeader(headerBytes, {
      enforceLocalMaximum: false,
      totalBytes: source.byteLength,
    });
    let offset = BigInt(V3_QVCS_HEADER_BYTES);
    for (let index = 0; index < header.recordCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset > source.byteLength - 8n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const recordHeader = await readExploratoryV3ByteSource({
        length: 8,
        offset,
        signal,
        source,
      });
      const view = new DataView(
        recordHeader.buffer, recordHeader.byteOffset, recordHeader.byteLength,
      );
      const recordIndex = view.getUint32(0, false);
      const ciphertextLength = view.getUint32(4, false);
      const expectedLength = index + 1 < header.recordCount
        ? V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        : header.paddedPlaintextLength
          - (index * V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
      const bodyOffset = offset + 8n;
      const end = bodyOffset + BigInt(ciphertextLength) + 16n;
      recordHeader.fill(0);
      if (recordIndex !== index
        || ciphertextLength !== expectedLength
        || ciphertextLength < 1
        || ciphertextLength > V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        || end > source.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      records.push(Object.freeze({
        bodyOffset,
        ciphertextLength,
        headerOffset: offset,
        index,
        tagOffset: bodyOffset + BigInt(ciphertextLength),
      }));
      offset = end;
    }
    if (offset !== source.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    const result = disabledV3M2Result({
      authenticated: false,
      get carrierSalt() { return Uint8Array.from(carrierSalt); },
      get headerBytes() { return Uint8Array.from(headerBytes); },
      get keyCheck() { return Uint8Array.from(keyCheck); },
      get mlKem1024Ciphertext() { return Uint8Array.from(mlKem1024Ciphertext); },
      get outerCoreBytes() { return Uint8Array.from(outerCoreBytes); },
      paddedPlaintextLength: header.paddedPlaintextLength,
      paddedSizeClassId: header.paddedSizeClassId,
      plaintextParsed: false,
      providerCalls: 0,
      recordAreaLength: header.recordAreaLength,
      recordCount: header.recordCount,
      get records() { return Object.freeze(records.map((record) => Object.freeze({
        ciphertextLength: record.ciphertextLength,
        index: record.index,
      }))); },
      sourceNative: true,
      standaloneFramingValidated: true,
    });
    SOURCE_STRUCTURES.set(result, Object.freeze({
      headerBytes: Uint8Array.from(headerBytes),
      records,
      source,
    }));
    return result;
  } catch (error) {
    headerBytes.fill(0);
    outerCoreBytes.fill(0);
    mlKem1024Ciphertext.fill(0);
    carrierSalt.fill(0);
    keyCheck.fill(0);
    throw error;
  }
}

function admitQvcsCreationSuite(suiteId = V3_SUITES.sealed1.id) {
  const refusal = admitV3Suite('sealed', suiteId, 'create');
  if (refusal) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_SUITE, refusal);
}

export function createExploratoryV3Qvcs(options) { return createQvcs(options); }

export async function withExploratoryV3QvcsCreationSource(options, consume) {
  admitQvcsCreationSuite(options.suiteId);
  if (typeof options.openCarrierStore !== 'function' || typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const { participantBindingKind, participantId, participantSetReferenceDigest } = options;
  const participantBinding = { participantBindingKind, participantId, participantSetReferenceDigest };
  return withExploratoryV3QvicCreationSource({ ...options, carrierKind: 'qvcs', participantBinding },
    inner => createQvcs(options, { inner, open: options.openCarrierStore, consume }));
}

async function createQvcs({
  authorizeCreation,
  creationTransaction,
  digestProvider,
  suiteId = V3_SUITES.sealed1.id,
  innerCapsuleBytes,
  operations: candidateOperations,
  paddedSizeClassId,
  participantBindingKind,
  participantId,
  participantSetReferenceDigest,
  recipientPublicKey,
  recipientPublicKeyRef,
  signal,
  testOnlyWorkCounter,
}, streamed) {
  checkV3M2Cancellation(signal);
  admitQvcsCreationSuite(suiteId);
  if (typeof authorizeCreation !== 'function'
    || !CREATION_TRANSACTIONS.has(creationTransaction)) {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  if (!streamed) requireUnsharedBytes(innerCapsuleBytes);
  const publicKey = Uint8Array.from(requireUnsharedBytes(recipientPublicKey, 1_568));
  validatePublicKey(publicKey);
  let publicReference;
  try {
    publicReference = validateV3TypedReference(recipientPublicKeyRef);
    if (publicReference.objectType !== 'public-key'
      || !compareV3TypedReferences(
        publicKeyReference(publicKey, digestProvider, signal), publicReference,
      )) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  } catch (error) {
    if (error instanceof TypeError) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    throw error;
  }
  let authorized = false;
  try {
    authorized = await authorizeCreation(Object.freeze({
      recipientPublicKeyRef: Object.freeze({ ...publicReference }),
      suiteId: V3_SUITES.sealed1.id,
    }));
  } catch {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  checkV3M2Cancellation(signal);
  if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  assertV3ExploratoryDigestProvider(digestProvider);
  const operations = normalizeOperations(candidateOperations);
  let preflight;
  let carrierSalt;
  let encapsulated;
  let plaintext;
  let keyCheck;
  let keys;
  let carrierPublicKeyInput;
  const encryptedRecords = [];
  let qvsp, store, emitted;
  async function stage(bytes) {
    checkV3M2Cancellation(signal);
    emitted.update(bytes);
    const copy = Uint8Array.from(bytes);
    try {
      if (await store.write(copy) !== true || !timingSafeEqual(copy, bytes)) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    } finally { copy.fill(0); }
  }
  try {
    try {
      bump(testOnlyWorkCounter, 'preflightCalls');
      preflight = validatePreflight(await operations.preflight({ signal }));
      checkV3M2Cancellation(signal);
    } catch (error) {
      if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
    }
    if (!streamed) {
      const checkedInner = await verifyExploratoryV3Qvic({
        bytes: innerCapsuleBytes,
        carrierKind: 'qvcs',
        digestProvider,
        participantBinding: {
          participantBindingKind,
          participantId,
          participantSetReferenceDigest,
        },
        signal,
      });
      disposeExploratoryV3VerifiedQvic({ verifiedCapsule: checkedInner });
    }
    const qvspOptions = {
      paddedSizeClassId,
      participantBindingKind,
      participantId,
      participantSetReferenceDigest,
      recipientPublicKeyReferenceDigest: fromHex(publicReference.digestValue),
      signal,
    };
    if (streamed) qvsp = createExploratoryV3QvspCreationSource({ ...qvspOptions, innerCapsuleSource: streamed.inner });
    else {
      qvsp = writeExploratoryV3Qvsp({ ...qvspOptions, innerCapsuleBytes });
      try { plaintext = qvsp.bytes; } finally { qvsp.dispose(); }
    }
    const paddedLength = streamed ? Number(qvsp.source.byteLength) : plaintext.length;
    const readPlain = (start, length) => streamed
      ? readExploratoryV3ByteSource({ source: qvsp.source, offset: BigInt(start), length, signal })
      : plaintext.slice(start, start + length);
    bump(testOnlyWorkCounter, 'randomBytesCalls');
    carrierSalt = await operations.randomBytes({ bytes: 32, signal });
    checkV3M2Cancellation(signal);
    requireUnsharedBytes(carrierSalt, 32);
    carrierSalt = Uint8Array.from(carrierSalt);
    const salts = CREATION_TRANSACTIONS.get(creationTransaction);
    const saltKey = toHex(carrierSalt);
    if (salts.has(saltKey)) failV3M2(V3_M2_ERROR_CODES.OPERATION_FAILED);
    salts.add(saltKey);
    bump(testOnlyWorkCounter, 'carrierEncapsulationCalls');
    carrierPublicKeyInput = Uint8Array.from(publicKey);
    encapsulated = await operations.encapsulate({ publicKey: carrierPublicKeyInput, signal });
    checkV3M2Cancellation(signal);
    exactKeys(encapsulated, ['ciphertext', 'sharedSecret']);
    requireUnsharedBytes(encapsulated.ciphertext, 1_568);
    requireUnsharedBytes(encapsulated.sharedSecret, 32);
    const recordCount = Math.ceil(paddedLength / V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
    const recordAreaLength = paddedLength + (24 * recordCount);
    const headerBytes = new Uint8Array(V3_QVCS_HEADER_BYTES);
    const view = new DataView(headerBytes.buffer);
    headerBytes.set(MAGIC);
    view.setUint16(4, 3, false);
    view.setUint16(8, 1, false);
    view.setUint16(10, qvsp.paddedSizeClassId, false);
    view.setUint32(12, recordCount, false);
    view.setUint32(16, V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES, false);
    view.setBigUint64(20, BigInt(paddedLength), false);
    view.setBigUint64(28, BigInt(recordAreaLength), false);
    headerBytes.set(encapsulated.ciphertext, 36);
    headerBytes.set(carrierSalt, 1_604);
    const contextStructure = {
      get headerBytes() { return Uint8Array.from(headerBytes); },
      get outerCoreBytes() { return headerBytes.slice(0, V3_QVCS_OUTER_CORE_BYTES); },
      recordCount,
    };
    const keyContextBytes = keyContext(contextStructure, publicReference);
    keyCheck = await kmac({ customization: 'QV-v3 sealed carrier key check',
      input: keyContextBytes, key: encapsulated.sharedSecret, operations, outputBytes: 32,
      signal, workCounter: testOnlyWorkCounter });
    headerBytes.set(keyCheck, V3_QVCS_OUTER_CORE_BYTES);
    keys = await deriveCarrierKeys({ keyContextBytes, operations,
      sharedSecret: encapsulated.sharedSecret, signal, workCounter: testOnlyWorkCounter });
    if (streamed) {
      store = await streamed.open({ byteLength: V3_QVCS_HEADER_BYTES + recordAreaLength, signal });
      emitted = digestProvider.createStream({ signal });
      await stage(headerBytes);
    }
    for (let index = 0; index < recordCount; index += 1) {
      const start = index * V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES;
      const plainInput = await readPlain(start, Math.min(paddedLength - start, V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES));
      const record = { ciphertextLength: plainInput.byteLength, index };
      const keyInput = recordContext(contextStructure, record, 'sealedCarrierRecordKeyContext');
      const aad = recordContext(contextStructure, record, 'sealedCarrierRecordAad');
      const recordNonce = nonce(keys.noncePrefix, index);
      let recordKey;
      let encrypted;
      let recordKeyInput;
      try {
        recordKey = await kmac({ customization: 'QV-v3 sealed carrier record key',
          input: keyInput, key: keys.recordRootKey, operations, outputBytes: 32, signal,
          workCounter: testOnlyWorkCounter });
        bump(testOnlyWorkCounter, 'gcmEncryptCalls');
        recordKeyInput = Uint8Array.from(recordKey);
        encrypted = await operations.encryptRecord({
          aad,
          key: recordKeyInput,
          nonce: recordNonce,
          plaintext: plainInput,
          signal,
        });
        checkV3M2Cancellation(signal);
        exactKeys(encrypted, ['ciphertext', 'tag']);
        requireUnsharedBytes(encrypted.ciphertext, plainInput.byteLength);
        requireUnsharedBytes(encrypted.tag, 16);
        if (streamed) {
          const prefix = new Uint8Array(8), view = new DataView(prefix.buffer);
          view.setUint32(0, index, false);
          view.setUint32(4, encrypted.ciphertext.length, false);
          await stage(prefix);
          await stage(encrypted.ciphertext);
          await stage(encrypted.tag);
        } else encryptedRecords.push({
          ciphertext: Uint8Array.from(encrypted.ciphertext),
          index,
          tag: Uint8Array.from(encrypted.tag),
        });
      } finally {
        wipe(aad, encrypted?.ciphertext, encrypted?.tag, keyInput, plainInput, recordKey,
          recordKeyInput, recordNonce);
      }
    }
    if (streamed) {
      const stored = await store.finish();
      if (stored.byteLength !== BigInt(V3_QVCS_HEADER_BYTES + recordAreaLength)) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      const snapshot = await createExploratoryV3VerifiedSnapshotByteSource({ source: stored, digestProvider, resourceProfile: 'large', signal });
      if (snapshot.sha3_512 !== toHex(requireUnsharedBytes(emitted.finalize(), 64))) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      const structure = await readExploratoryV3QvcsStructureSource({ source: snapshot.source, signal });
      if (!timingSafeEqual(structure.headerBytes, headerBytes)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      let position = 0;
      const passResult = {};
      for await (const plain of decryptSourceRecords({ digestProvider, operations, passResult, signal, structure, keys, workCounter: testOnlyWorkCounter })) {
        const expected = await readPlain(position, plain.length);
        try { if (!timingSafeEqual(plain, expected)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED); }
        finally { expected.fill(0); }
        position += plain.length;
      }
      if (!passResult.completed || position !== paddedLength || toHex(passResult.identity) !== snapshot.sha3_512) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
      return await withExploratoryV3PrefixedByteSource({ prefix: new Uint8Array(), source: snapshot.source, signal },
        source => streamed.consume(Object.freeze({ source, sha3_512: snapshot.sha3_512 })));
    }
    const output = new Uint8Array(V3_QVCS_HEADER_BYTES + recordAreaLength);
    output.set(headerBytes);
    let offset = V3_QVCS_HEADER_BYTES;
    const outputView = new DataView(output.buffer);
    for (const record of encryptedRecords) {
      outputView.setUint32(offset, record.index, false);
      outputView.setUint32(offset + 4, record.ciphertext.byteLength, false);
      offset += 8;
      output.set(record.ciphertext, offset);
      offset += record.ciphertext.byteLength;
      output.set(record.tag, offset);
      offset += record.tag.byteLength;
    }
    const selfChecked = readExploratoryV3QvcsStructure({ bytes: output, signal });
    if (!timingSafeEqual(selfChecked.keyCheck, keyCheck)) {
      output.fill(0);
      failV3M2(V3_M2_ERROR_CODES.OPERATION_FAILED);
    }
    const retained = await decryptPass({
      operations,
      retain: true,
      signal,
      structure: selfChecked,
      keys,
      workCounter: testOnlyWorkCounter,
    });
    let selfCheckCollector;
    let selfCheckQvsp;
    let selfCheckInner;
    let selfCheckVerified;
    try {
      selfCheckCollector = createExploratoryV3QvspStreamCollector({
        signal,
        totalBytes: selfChecked.paddedPlaintextLength,
      });
      for (const chunk of retained) selfCheckCollector.push(chunk);
      selfCheckQvsp = selfCheckCollector.finish();
      if (!timingSafeEqual(
        selfCheckQvsp.participantBinding.recipientPublicKeyReferenceDigest,
        fromHex(publicReference.digestValue),
      )) failV3M2(V3_M2_ERROR_CODES.OPERATION_FAILED);
      selfCheckInner = selfCheckQvsp.innerCapsuleBytes;
      selfCheckVerified = await verifyExploratoryV3Qvic({
        bytes: selfCheckInner,
        carrierKind: 'qvcs',
        digestProvider,
        participantBinding: selfCheckQvsp.participantBinding,
        signal,
      });
    } catch (error) {
      selfCheckCollector?.rollback();
      output.fill(0);
      throw error;
    } finally {
      let cleanupError;
      if (selfCheckVerified !== undefined) {
        try {
          disposeExploratoryV3VerifiedQvic({ verifiedCapsule: selfCheckVerified });
        } catch (error) {
          output.fill(0);
          cleanupError = error;
        }
      }
      for (const chunk of retained) chunk.fill(0);
      selfCheckQvsp?.dispose();
      wipe(selfCheckInner);
      if (cleanupError) throw cleanupError;
    }
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
      carrierSaltRegistered: true,
      paddedSizeClassId: qvsp.paddedSizeClassId,
      recipientPublicKeyRef: Object.freeze({ ...publicReference }),
      selfChecked: true,
    });
  } catch (error) {
    if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    if (error?.code) throw error;
    failV3M2(V3_M2_ERROR_CODES.OPERATION_FAILED);
  } finally {
    wipe(publicKey, preflight?.ciphertext, preflight?.seed, preflight?.publicKey,
      preflight?.sharedSecret, carrierSalt, encapsulated?.ciphertext,
      encapsulated?.sharedSecret, plaintext, keyCheck, keys?.noncePrefix, keys?.recordRootKey,
      carrierPublicKeyInput);
    for (const record of encryptedRecords) wipe(record.ciphertext, record.tag);
    if (streamed) {
      qvsp?.dispose();
      if (store && await store.remove() !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  }
}

export async function openExploratoryV3Qvcs({
  _recoveryBatch,
  _withInnerCapsule,
  authorizeSecretWork,
  bytes,
  candidates,
  digestProvider,
  operations: candidateOperations,
  signal,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const recoveryBatch = _recoveryBatch === undefined
    ? null : recoveryBatchContext(_recoveryBatch, digestProvider, candidateOperations);
  if (recoveryBatch !== null) digestProvider = recoveryBatch.digestProvider;
  if ((recoveryBatch === null && typeof authorizeSecretWork !== 'function')
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const structure = readExploratoryV3QvcsStructure({ bytes, signal });
  if (recoveryBatch === null) {
    let authorized = false;
    try {
      authorized = await authorizeSecretWork(Object.freeze({
        paddedSizeClassId: structure.paddedSizeClassId,
        recordCount: structure.recordCount,
        suiteId: V3_SUITES.sealed1.id,
      }));
    } catch {
      failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkV3M2Cancellation(signal);
    if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  const operations = recoveryBatch?.operations ?? snapshotNormalizedOperations(candidateOperations);
  const snapshots = recoveryBatch?.snapshots ?? snapshotCandidates(candidates);
  if (recoveryBatch === null && snapshots.length === 0) {
    failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  if (recoveryBatch === null) {
    try { assertV3ExploratoryDigestProvider(digestProvider); } catch (error) {
      for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
      throw error;
    }
  }
  let preflight;
  let normalized = recoveryBatch?.normalized ?? [];
  let selected;
  let keys;
  let collector;
  let qvsp;
  try {
    if (recoveryBatch === null) {
      try {
        bump(testOnlyWorkCounter, 'preflightCalls');
        preflight = validatePreflight(await operations.preflight({ signal }));
        checkV3M2Cancellation(signal);
      } catch (error) {
        if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
        failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
      }
      normalized = await normalizeCandidates({
        candidates: snapshots,
        digestProvider,
        operations,
        preflight,
        signal,
        workCounter: testOnlyWorkCounter,
      });
    }
    selected = await selectCandidate({
      normalized,
      operations,
      signal,
      structure,
      workCounter: testOnlyWorkCounter,
    });
    try {
      keys = await deriveCarrierKeys({
        keyContextBytes: selected.keyContext,
        operations,
        sharedSecret: selected.sharedSecret,
        signal,
        workCounter: testOnlyWorkCounter,
      });
      if (structure.paddedPlaintextLength <= V3_QVCS_TWO_PASS_THRESHOLD_BYTES) {
        const retained = await decryptPass({
          operations,
          retain: true,
          signal,
          structure,
          keys,
          workCounter: testOnlyWorkCounter,
        });
        try {
          collector = createExploratoryV3QvspStreamCollector({
            signal,
            totalBytes: structure.paddedPlaintextLength,
          });
          for (const chunk of retained) collector.push(chunk);
          qvsp = collector.finish();
        } finally {
          for (const chunk of retained) chunk.fill(0);
        }
      } else {
        let firstIdentity;
        let secondIdentity;
        try {
          firstIdentity = carrierIdentity(bytes, digestProvider, signal);
          await decryptPass({
            operations,
            retain: false,
            signal,
            structure,
            keys,
            workCounter: testOnlyWorkCounter,
          });
          const secondStructure = readExploratoryV3QvcsStructure({ bytes, signal });
          secondIdentity = carrierIdentity(bytes, digestProvider, signal);
          if (!timingSafeEqual(firstIdentity, secondIdentity)
            || !timingSafeEqual(structure.headerBytes, secondStructure.headerBytes)) {
            failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
          }
          collector = createExploratoryV3QvspStreamCollector({
            signal,
            totalBytes: secondStructure.paddedPlaintextLength,
          });
          await decryptPass({
            collector,
            operations,
            retain: false,
            signal,
            structure: secondStructure,
            keys,
            workCounter: testOnlyWorkCounter,
          });
          qvsp = collector.finish();
        } finally {
          wipe(firstIdentity, secondIdentity);
        }
      }
    } catch (error) {
      collector?.rollback();
      coarsen(error, signal);
    }
    if (qvsp.paddedSizeClassId !== structure.paddedSizeClassId
      || !timingSafeEqual(
        qvsp.participantBinding.recipientPublicKeyReferenceDigest,
        fromHex(selected.entry.candidate.claimedPublicKeyRef.digestValue),
      )) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    const innerCapsuleBytes = qvsp.innerCapsuleBytes;
    let verifiedCapsule;
    try {
      verifiedCapsule = await verifyExploratoryV3Qvic({
        bytes: innerCapsuleBytes,
        carrierKind: 'qvcs',
        digestProvider,
        participantBinding: qvsp.participantBinding,
        signal,
      });
      // Internal to this module: the authenticated inner bytes are lent for the call only and wiped after it.
      if (_withInnerCapsule !== undefined) {
        await _withInnerCapsule(Object.freeze({
          innerCapsuleBytes, paddedSizeClassId: qvsp.paddedSizeClassId,
          participantBinding: qvsp.participantBinding, verifiedCapsule,
        }));
      }
    } catch (error) {
      if (verifiedCapsule !== undefined) {
        try { disposeExploratoryV3VerifiedQvic({ verifiedCapsule }); } catch { /* the original failure is reported */ }
      }
      coarsen(error, signal);
    } finally {
      innerCapsuleBytes.fill(0);
    }
    return disabledV3M2Result({
      authenticated: true,
      candidateCount: snapshots.length,
      carrierIdentityChecked: structure.paddedPlaintextLength
        > V3_QVCS_TWO_PASS_THRESHOLD_BYTES,
      decryptionPasses: structure.paddedPlaintextLength
        > V3_QVCS_TWO_PASS_THRESHOLD_BYTES ? 2 : 1,
      innerCapsuleVerified: true,
      paddedSizeClassId: structure.paddedSizeClassId,
      selectedPublicKeyRef: Object.freeze({ ...selected.entry.candidate.claimedPublicKeyRef }),
      verifiedCapsule,
    });
  } finally {
    qvsp?.dispose();
    if (recoveryBatch === null) {
      for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
      for (const candidate of normalized) candidate.seed.fill(0);
    }
    wipe(preflight?.ciphertext, preflight?.seed, preflight?.publicKey,
      preflight?.sharedSecret, selected?.sharedSecret, selected?.keyContext,
      keys?.noncePrefix, keys?.recordRootKey);
  }
}

// Rotation: opens one carrier with a key that is already available and seals the same authenticated inner
// capsule to a new recipient. Archive, state, cohort and share epoch are unchanged; only the carrier differs. The
// inner bytes never leave this module, the source carrier is untouched, and the pin must name the capsule's cohort.
export async function resealExploratoryV3Qvcs({
  authorizeCreation,
  authorizeSecretWork,
  bytes,
  candidates,
  digestProvider,
  expectedCohortRef,
  operations,
  recipientPublicKey,
  recipientPublicKeyRef,
  signal,
}) {
  let expected;
  try {
    expected = validateV3TypedReference(expectedCohortRef);
    if (expected.objectType !== 'custody-cohort') throw new TypeError('cohort reference required');
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  let resealed;
  let failure;
  const opening = await openExploratoryV3Qvcs({
    authorizeSecretWork,
    bytes,
    candidates,
    digestProvider,
    operations,
    signal,
    _withInnerCapsule: async ({ innerCapsuleBytes, paddedSizeClassId, participantBinding, verifiedCapsule }) => {
      try {
        if (!compareV3TypedReferences(expected, verifiedCapsule.capsule.descriptor.cohortRef)) {
          failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
        }
        const state = verifiedCapsule.closure.records.find(({ reference }) => reference.objectType === 'archive-state');
        if (state?.value.archiveStateProfileId !== V3_ARCHIVE_STATE_PROFILE_ID) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
        let target;
        try { target = validateV3TypedReference(recipientPublicKeyRef); } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
        if (timingSafeEqual(fromHex(target.digestValue), participantBinding.recipientPublicKeyReferenceDigest)) {
          failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
        }
        resealed = await createExploratoryV3Qvcs({
          authorizeCreation,
          creationTransaction: createExploratoryV3QvcsCreationTransaction(),
          digestProvider,
          innerCapsuleBytes,
          operations,
          // A reseal keeps the source capsule's class, so its visible size does not change.
          paddedSizeClassId,
          participantBindingKind: participantBinding.participantBindingKind,
          participantId: participantBinding.participantId,
          participantSetReferenceDigest: participantBinding.participantSetReferenceDigest,
          recipientPublicKey,
          recipientPublicKeyRef,
          signal,
        });
      } catch (error) {
        failure = error;
      }
    },
  });
  try {
    if (failure !== undefined) throw failure;
  } finally {
    disposeExploratoryV3VerifiedQvic({ verifiedCapsule: opening.verifiedCapsule });
  }
  return disabledV3M2Result({
    get bytes() { return Uint8Array.from(resealed.bytes); },
    recipientPublicKeyRef: Object.freeze({ ...resealed.recipientPublicKeyRef }),
    resealed: true,
    selfChecked: true,
    sourcePublicKeyRef: Object.freeze({ ...opening.selectedPublicKeyRef }),
  });
}

function createRendezvousChunkSource() {
  let active = null;
  let closed = false;
  let failure = null;
  let queued = null;
  let reader = null;

  function release(item, error) {
    item.bytes.fill(0);
    if (error) item.reject(error);
    else item.resolve();
  }

  function deliver(item, resolve) {
    active = item;
    resolve({ done: false, value: item.bytes });
  }

  function stop(error) {
    if (failure === null && error) failure = error;
    closed = true;
    if (active) {
      release(active, error ?? new Error('QVFR digest source closed'));
      active = null;
    }
    if (queued) {
      release(queued, error ?? new Error('QVFR digest source closed'));
      queued = null;
    }
    if (reader) {
      if (error) reader.reject(error);
      else reader.resolve({ done: true, value: undefined });
      reader = null;
    }
  }

  const iterator = Object.freeze({
    async next() {
      if (active) {
        release(active);
        active = null;
      }
      if (failure) throw failure;
      if (queued) {
        const item = queued;
        queued = null;
        return new Promise((resolve) => deliver(item, resolve));
      }
      if (closed) return { done: true, value: undefined };
      return new Promise((resolve, reject) => { reader = { reject, resolve }; });
    },
    async return() {
      stop();
      return { done: true, value: undefined };
    },
  });

  return Object.freeze({
    chunks: Object.freeze({ [Symbol.asyncIterator]: () => iterator }),
    close() {
      stop();
    },
    fail(error) {
      stop(error instanceof Error ? error : new Error('QVFR digest source failed'));
    },
    push(bytes) {
      if (failure) throw failure;
      if (closed || queued !== null) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      const snapshot = Uint8Array.from(requireUnsharedBytes(bytes));
      return new Promise((resolve, reject) => {
        const item = { bytes: snapshot, reject, resolve };
        if (reader) {
          const waiting = reader;
          reader = null;
          deliver(item, waiting.resolve);
        } else queued = item;
      });
    },
  });
}

function createOutcomeLatch() {
  let resolve;
  let settled = false;
  const outcome = new Promise((accept) => { resolve = accept; });
  return Object.freeze({
    fail(error) {
      if (!settled) {
        settled = true;
        resolve(Object.freeze({ error }));
      }
    },
    outcome,
    succeed(value) {
      if (!settled) {
        settled = true;
        resolve(Object.freeze({ value }));
      }
    },
  });
}

export function isExploratoryV3SourceBackedQvcsCapsule(value) {
  return SOURCE_BACKED_VERIFIED_CAPSULES.has(value);
}

export async function rollbackExploratoryV3SourceBackedQvcsCapsule({
  preserveAuthenticatedShare = false,
  verifiedCapsule,
}) {
  const retained = SOURCE_BACKED_VERIFIED_CAPSULES.get(verifiedCapsule);
  if (!retained) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let cleanupError;
  let result;
  try {
    result = await rollbackExploratoryV3AuthenticatedQvfrSpoolHandoff({
      handoff: retained.handoff,
    });
  } catch (error) { cleanupError = error; }
  try {
    disposeExploratoryV3QvicStreamedControl({
      control: retained.control,
      verifiedCapsule,
    });
  } catch (error) { cleanupError ??= error; }
  if (preserveAuthenticatedShare) SOURCE_BACKED_PENDING_SHARES.add(verifiedCapsule);
  else {
    try {
      disposeExploratoryV3QvicStreamedShare({ verifiedCapsule });
    } catch (error) { cleanupError ??= error; }
  }
  SOURCE_BACKED_VERIFIED_CAPSULES.delete(verifiedCapsule);
  if (cleanupError) throw cleanupError;
  return result;
}

export function disposeExploratoryV3SourceBackedQvcsShare({ verifiedCapsule }) {
  if (!SOURCE_BACKED_PENDING_SHARES.has(verifiedCapsule)) return false;
  disposeExploratoryV3QvicStreamedShare({ verifiedCapsule });
  SOURCE_BACKED_PENDING_SHARES.delete(verifiedCapsule);
  return true;
}

export async function openExploratoryV3QvcsSource({
  _recoveryBatch,
  resourceProfile,
  authorizeSecretWork,
  candidates,
  digestProvider,
  maximumAuthenticatedQvfrBytes,
  operations: candidateOperations,
  signal,
  source,
  spoolOperations,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  const recoveryBatch = _recoveryBatch === undefined
    ? null : recoveryBatchContext(_recoveryBatch, digestProvider, candidateOperations);
  if (recoveryBatch !== null) digestProvider = recoveryBatch.digestProvider;
  if ((recoveryBatch === null && typeof authorizeSecretWork !== 'function')
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > BigInt(sourceRecoveryLimits(resourceProfile).carrier)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const structure = await readExploratoryV3QvcsStructureSource({ source, signal });
  if (recoveryBatch === null) {
    let authorized = false;
    try {
      authorized = await authorizeSecretWork(Object.freeze({
        paddedSizeClassId: structure.paddedSizeClassId,
        recordCount: structure.recordCount,
        suiteId: V3_SUITES.sealed1.id,
      }));
    } catch {
      if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkV3M2Cancellation(signal);
    if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  const operations = recoveryBatch?.operations ?? snapshotNormalizedOperations(candidateOperations);
  const snapshots = recoveryBatch?.snapshots ?? snapshotCandidates(candidates);
  if (recoveryBatch === null && snapshots.length === 0) {
    failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  if (recoveryBatch === null) {
    try { assertV3ExploratoryDigestProvider(digestProvider); } catch (error) {
      for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
      throw error;
    }
  }
  let handoff;
  let keys;
  let normalized = recoveryBatch?.normalized ?? [];
  let pass1;
  let pass2;
  let preflight;
  let qvfrSpool;
  let selected;
  let success = false;
  try {
    if (recoveryBatch === null) {
      try {
        bump(testOnlyWorkCounter, 'preflightCalls');
        preflight = validatePreflight(await operations.preflight({ signal }));
        checkV3M2Cancellation(signal);
      } catch (error) {
        if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
        failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
      }
      normalized = await normalizeCandidates({
        candidates: snapshots,
        digestProvider,
        operations,
        preflight,
        signal,
        workCounter: testOnlyWorkCounter,
      });
    }
    selected = await selectCandidate({
      normalized,
      operations,
      signal,
      structure,
      workCounter: testOnlyWorkCounter,
    });
    keys = await deriveCarrierKeys({
      keyContextBytes: selected.keyContext,
      operations,
      sharedSecret: selected.sharedSecret,
      signal,
      workCounter: testOnlyWorkCounter,
    });

    pass1 = { completed: false, identity: undefined };
    try {
      for await (const plaintext of decryptSourceRecords({
        digestProvider,
        keys,
        operations,
        passResult: pass1,
        signal,
        structure,
        workCounter: testOnlyWorkCounter,
      })) {
        // Pass 1 authenticates every outer record and intentionally interprets
        // no hidden QVSP/QVIC field. The generator wipes each discarded chunk.
      }
      if (!pass1.completed) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    } catch (error) {
      coarsen(error, signal);
    }

    pass2 = {
      completed: false,
      control: undefined,
      fragmentShape: undefined,
      identity: undefined,
      qvsp: undefined,
    };
    const fragmentDigestQueue = createRendezvousChunkSource();
    const fragmentShapeLatch = createOutcomeLatch();
    async function* authenticatedFragmentSource() {
      let qvicRouter2;
      const pending = [];
      const qvspRouter2 = createExploratoryV3QvspStreamRouter({
        consumeInner: async (chunk, context) => {
          qvicRouter2 ??= createExploratoryV3QvicStreamRouter({
            digestProvider,
            innerCapsuleLength: context.innerCapsuleLength,
            reportFragmentShape: async (shape) => {
              pass2.fragmentShape = shape;
              fragmentShapeLatch.succeed(shape);
              return true;
            },
            routeFragment: async (fragmentChunk) => {
              await fragmentDigestQueue.push(fragmentChunk);
              pending.push(Uint8Array.from(fragmentChunk));
              return true;
            },
            signal,
          });
          return qvicRouter2.push(chunk);
        },
        signal,
        totalBytes: structure.paddedPlaintextLength,
      });
      try {
        for await (const plaintext of decryptSourceRecords({
          digestProvider,
          keys,
          operations,
          passResult: pass2,
          signal,
          structure,
          workCounter: testOnlyWorkCounter,
        })) {
          await qvspRouter2.push(plaintext);
          while (pending.length > 0) {
            const fragmentChunk = pending.shift();
            try { yield fragmentChunk; } finally { fragmentChunk.fill(0); }
          }
        }
        if (!pass2.completed || qvicRouter2 === undefined || pending.length !== 0) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
        pass2.qvsp = qvspRouter2.finish();
        pass2.control = await qvicRouter2.finish();
      } catch (error) {
        fragmentShapeLatch.fail(error);
        fragmentDigestQueue.fail(error);
        throw error;
      } finally {
        fragmentShapeLatch.fail(new Error('QVFR shape was not admitted'));
        fragmentDigestQueue.close();
        qvspRouter2.rollback();
        qvicRouter2?.rollback();
        for (const chunk of pending) chunk.fill(0);
      }
    }

    try {
      const fragmentIterator = authenticatedFragmentSource()[Symbol.asyncIterator]();
      const primedOutcome = fragmentIterator.next().then(
        (iteration) => Object.freeze({ iteration }),
        (error) => Object.freeze({ error }),
      );
      const shapeOutcome = await fragmentShapeLatch.outcome;
      if (shapeOutcome.error) {
        await primedOutcome;
        throw shapeOutcome.error;
      }
      const fragmentShape = shapeOutcome.value;
      const fragmentDigestOutcome = digestExploratoryV3HashFrameStreaming({
        digestProvider,
        fields: Object.freeze([
          Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_QVFR_PROFILE_ID }),
          Object.freeze({ id: 2, type: 'UINT64', value: fragmentShape.fragmentIndex }),
          Object.freeze({ id: 3, type: 'UINT64', value: fragmentShape.totalBytes }),
          Object.freeze({
            byteLength: BigInt(fragmentShape.totalBytes),
            chunks: fragmentDigestQueue.chunks,
            id: 4,
            type: 'OCTETS',
          }),
        ]),
        purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
        signal,
      }).then(
        (digest) => Object.freeze({ digest }),
        (error) => {
          fragmentDigestQueue.fail(error);
          return Object.freeze({ error });
        },
      );
      async function* primedFragmentSource() {
        try {
          const first = await primedOutcome;
          if (first.error) throw first.error;
          if (first.iteration.done) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
          yield first.iteration.value;
          for (;;) {
            const next = await fragmentIterator.next();
            if (next.done) break;
            yield next.value;
          }
        } finally {
          await fragmentIterator.return?.();
        }
      }
      let stagingError;
      try {
        qvfrSpool = await createExploratoryV3EncryptedTransactionalSpool({
          digestProvider,
          ...(maximumAuthenticatedQvfrBytes === undefined
            ? {} : { maximumTotalPlaintextBytes: maximumAuthenticatedQvfrBytes }),
          operations: spoolOperations,
          signal,
          source: primedFragmentSource(),
          sourceBindingSha3_512: pass1.identity,
          spoolPurpose: V3_AUTHENTICATED_QVFR_SPOOL_PURPOSE,
          totalPlaintextLength: fragmentShape.totalBytes,
        });
      } catch (error) { stagingError = error; }
      try {
        await fragmentIterator.return?.();
      } catch (error) { stagingError ??= error; }
      fragmentDigestQueue.close();
      const fragmentDigestResult = await fragmentDigestOutcome;
      if (fragmentDigestResult.error) stagingError ??= fragmentDigestResult.error;
      else pass2.fragmentDigest = fragmentDigestResult.digest;
      if (stagingError) throw stagingError;
      if (!pass2.completed
        || !(pass2.fragmentDigest instanceof Uint8Array)
        || !(pass2.identity instanceof Uint8Array)
        || !timingSafeEqual(pass1.identity, pass2.identity)
        || pass2.qvsp.paddedSizeClassId !== structure.paddedSizeClassId) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      const selectedReferenceDigest = fromHex(
        selected.entry.candidate.claimedPublicKeyRef.digestValue,
      );
      try {
        if (!timingSafeEqual(
          pass2.qvsp.participantBinding.recipientPublicKeyReferenceDigest,
          selectedReferenceDigest,
        )) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      } finally { selectedReferenceDigest.fill(0); }
      handoff = await createExploratoryV3AuthenticatedQvfrSpoolHandoff({
        expectedSourceBindingSha3_512: pass1.identity,
        signal,
        spool: qvfrSpool,
      });
      const verifiedCapsule = await verifyExploratoryV3QvicStreamedControl({
        control: pass2.control,
        fragmentDigest: pass2.fragmentDigest,
        fragmentSource: handoff.source,
        carrierKind: 'qvcs',
        digestProvider,
        participantBinding: pass2.qvsp.participantBinding,
        signal,
      });
      SOURCE_BACKED_VERIFIED_CAPSULES.set(verifiedCapsule, Object.freeze({
        control: pass2.control,
        handoff,
      }));
      success = true;
      return disabledV3M2Result({
        authenticated: true,
        authenticatedQvfrSpoolHandoff: true,
        candidateCount: snapshots.length,
        carrierIdentityChecked: true,
        decryptionPasses: 2,
        innerCapsuleVerified: true,
        paddedSizeClassId: structure.paddedSizeClassId,
        selectedPublicKeyRef: Object.freeze({ ...selected.entry.candidate.claimedPublicKeyRef }),
        sourceNative: true,
        verifiedCapsule,
      });
    } catch (error) {
      coarsen(error, signal);
    } finally {
      fragmentDigestQueue.close();
      wipe(pass1.identity, pass2.fragmentDigest, pass2.identity);
    }
  } finally {
    if (recoveryBatch === null) {
      for (const candidate of snapshots) candidate.privateKeyDer.fill(0);
      for (const candidate of normalized) candidate.seed.fill(0);
    }
    wipe(preflight?.ciphertext, preflight?.seed, preflight?.publicKey,
      preflight?.sharedSecret, selected?.sharedSecret, selected?.keyContext,
      keys?.noncePrefix, keys?.recordRootKey, pass1?.identity,
      pass2?.fragmentDigest, pass2?.identity);
    if (!success) {
      let cleanupError;
      try {
        if (handoff) {
          await rollbackExploratoryV3AuthenticatedQvfrSpoolHandoff({ handoff });
        } else if (qvfrSpool) {
          await rollbackExploratoryV3EncryptedTransactionalSpool({ spool: qvfrSpool });
        }
      } catch (error) { cleanupError = error; }
      if (pass2?.control) {
        try {
          disposeExploratoryV3QvicStreamedControl({ control: pass2.control });
        } catch (error) { cleanupError ??= error; }
      }
      if (cleanupError) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    }
  }
}

function recoveryBatchInputs(carriers, authorizeSecretWork, testOnlyWorkCounter) {
  if (!Array.isArray(carriers) || carriers.length < 1
    || typeof authorizeSecretWork !== 'function'
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (carriers.length > 255) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  return Array.from(carriers);
}

function snapshotRecoveryCarriers(carriers) {
  let aggregateBytes = 0n;
  for (const carrier of carriers) {
    requireUnsharedBytes(carrier);
    if (carrier.byteLength > V3_QVCS_LOCAL_MAXIMUM_BYTES) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    aggregateBytes += BigInt(carrier.byteLength);
    if (aggregateBytes > BigInt(V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES)) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
  }
  const snapshots = [];
  try {
    for (const carrier of carriers) snapshots.push(Uint8Array.from(carrier));
    return snapshots;
  } catch {
    for (const snapshot of snapshots) snapshot.fill(0);
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
}

async function authorizeRecoveryBatch({ authorizeSecretWork, signal, structures }) {
  for (let carrierIndex = 0; carrierIndex < structures.length; carrierIndex += 1) {
    checkV3M2Cancellation(signal);
    const structure = structures[carrierIndex];
    let authorized = false;
    try {
      authorized = await authorizeSecretWork(Object.freeze({
        carrierIndex,
        paddedSizeClassId: structure.paddedSizeClassId,
        recordCount: structure.recordCount,
        suiteId: V3_SUITES.sealed1.id,
      }));
    } catch {
      if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkV3M2Cancellation(signal);
    if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
}

// `excludeUnopened` (recovery only) lets each carrier that no supplied key opens, and each carrier of an inner
// capsule already opened, contribute nothing instead of failing the batch: every carrier is opened exactly once,
// authenticated capsules are never searched or dropped, and `report.carrierStatuses` (filled as the batch runs,
// by carrier position) names `opened`, `locked-or-corrupt` or `duplicate`. Every other failure still fails the batch.
export async function withExploratoryV3QvcsRecoveryBatch({
  authorizeSecretWork,
  candidates,
  carriers,
  consume,
  digestProvider,
  excludeUnopened = false,
  operations,
  recoveryProviderPlan,
  report,
  signal,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  const carrierInputs = recoveryBatchInputs(
    carriers, authorizeSecretWork, testOnlyWorkCounter,
  );
  if (typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const carrierSnapshot = snapshotRecoveryCarriers(carrierInputs);
  let batch;
  let providerPreflightReceipt;
  const openings = [];
  try {
    const structures = carrierSnapshot.map(
      (bytes) => readExploratoryV3QvcsStructure({ bytes, signal }),
    );
    await authorizeRecoveryBatch({ authorizeSecretWork, signal, structures });
    const statuses = [];
    const seenIdentities = new Set();
    if (report !== undefined) report.carrierStatuses = statuses;
    // No supplied key is the plain case of every carrier staying locked, reported as such before the refusal.
    if (excludeUnopened && Array.isArray(candidates) && candidates.length === 0) {
      for (let position = 0; position < carrierSnapshot.length; position += 1) statuses[position] = 'locked-or-corrupt';
    }
    batch = await createRecoveryBatch({
      candidates,
      digestProvider,
      operations,
      recoveryProviderPlan,
      signal,
      workCounter: testOnlyWorkCounter,
    });
    for (const [position, bytes] of carrierSnapshot.entries()) {
      checkV3M2Cancellation(signal);
      let opening;
      try {
        opening = await openExploratoryV3Qvcs({
          _recoveryBatch: batch,
          bytes,
          digestProvider,
          operations,
          signal,
          testOnlyWorkCounter,
        });
      } catch (error) {
        if (!excludeUnopened || signal?.aborted || error?.code !== V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT) throw error;
        statuses[position] = 'locked-or-corrupt';
        continue;
      }
      openings.push(opening);
      try {
        bindExploratoryV3RecoveryProviderPreflightReceipt({
          carrierKind: 'qvcs', digestProvider, operations,
          operationSnapshot: recoveryBatchContext(batch, digestProvider, operations).operations,
          receipt: recoveryBatchContext(batch, digestProvider, operations).preflightReceipt,
          verifiedCapsule: opening.verifiedCapsule,
        });
      } catch {
        failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
      }
      if (excludeUnopened) {
        const identity = exploratoryV3VerifiedQvicIdentity(opening.verifiedCapsule);
        if (seenIdentities.has(identity)) {
          openings.pop();
          disposeExploratoryV3VerifiedQvic({ verifiedCapsule: opening.verifiedCapsule });
          statuses[position] = 'duplicate';
          continue;
        }
        seenIdentities.add(identity);
      }
      statuses[position] = 'opened';
    }
    if (excludeUnopened && openings.length === 0) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    providerPreflightReceipt = recoveryBatchContext(batch, digestProvider, operations)
      .preflightReceipt;
    disposeRecoveryBatch(batch);
    batch = undefined;
    return await consume(Object.freeze(openings.map(({ verifiedCapsule }) => verifiedCapsule)),
      disabledV3M2Result({
      candidateNormalizationPasses: 1,
      carrierCount: openings.length,
      providerPreflightReceipt,
      providerPreflightCalls: 1,
      recoveryWideProviderPreflight: true,
      }));
  } finally {
    disposeRecoveryBatch(batch);
    let cleanupError;
    for (const opening of openings) {
      if (isExploratoryV3VerifiedQvic(opening.verifiedCapsule)) {
        try {
          disposeExploratoryV3VerifiedQvic({
            verifiedCapsule: opening.verifiedCapsule,
          });
        } catch (error) { cleanupError ??= error; }
      }
    }
    for (const bytes of carrierSnapshot) bytes.fill(0);
    if (cleanupError) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
}

export async function withExploratoryV3QvcsSourceRecoveryBatch({
  authorizeSecretWork,
  resourceProfile,
  candidates,
  consume,
  digestProvider,
  excludeUnopened = false,
  maximumAuthenticatedQvfrBytes,
  operations,
  recoveryProviderPlan,
  report,
  signal,
  sources,
  spoolOperations,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  const sourceSnapshot = recoveryBatchInputs(
    sources, authorizeSecretWork, testOnlyWorkCounter,
  );
  if (typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const structures = [];
  const limits = sourceRecoveryLimits(resourceProfile);
  if (resourceProfile === 'large' && sourceSnapshot.length > 16) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  let aggregateBytes = 0n;
  for (const source of sourceSnapshot) {
    if (!isExploratoryV3SeekableImmutableByteSource(source)) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    if (source.byteLength > BigInt(limits.carrier)) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (!isExploratoryV3StableSnapshotByteSource(source, digestProvider)) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    aggregateBytes += source.byteLength;
    if (aggregateBytes > BigInt(limits.batch)) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
  }
  for (const source of sourceSnapshot) {
    structures.push(await readExploratoryV3QvcsStructureSource({ source, signal }));
  }
  await authorizeRecoveryBatch({ authorizeSecretWork, signal, structures });
  let stableSpoolOperations;
  let providerPlan = recoveryProviderPlan;
  try {
    providerPlan ??= createExploratoryV3RecoveryProviderPlan({
      carrierKind: 'qvcs',
      carrierOperations: operations,
      transactionalSpoolOperations: spoolOperations,
    });
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  try {
    stableSpoolOperations = bindExploratoryV3RecoveryProviderPlanOperationRole({
      carrierKind: 'qvcs',
      operations: spoolOperations,
      recoveryProviderPlan: providerPlan,
      role: 'transactionalSpool',
    });
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  let batch;
  let providerPreflightReceipt;
  const openings = [];
  const statuses = [];
  const seenIdentities = new Set();
  if (report !== undefined) report.carrierStatuses = statuses;
  if (excludeUnopened && Array.isArray(candidates) && candidates.length === 0) {
    for (let i = 0; i < sourceSnapshot.length; i++) statuses[i] = 'locked-or-corrupt';
  }
  try {
    batch = await createRecoveryBatch({
      candidates,
      digestProvider,
      operations,
      recoveryProviderPlan: providerPlan,
      signal,
      workCounter: testOnlyWorkCounter,
    });
    providerPreflightReceipt = recoveryBatchContext(batch, digestProvider, operations)
      .preflightReceipt;
    try {
      bindExploratoryV3RecoveryProviderOperationRole({
        digestProvider,
        operationSnapshot: stableSpoolOperations,
        operations: spoolOperations,
        receipt: providerPreflightReceipt,
        role: 'transactionalSpool',
      });
    } catch {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    for (const [position, source] of sourceSnapshot.entries()) {
      checkV3M2Cancellation(signal);
      let opening;
      try {
        opening = await openExploratoryV3QvcsSource({
          _recoveryBatch: batch, digestProvider, maximumAuthenticatedQvfrBytes, resourceProfile,
          operations, signal, source, spoolOperations: stableSpoolOperations, testOnlyWorkCounter,
        });
      } catch (error) {
        if (!excludeUnopened || signal?.aborted || !UNOPENED_SOURCES.has(error)) throw error;
        statuses[position] = 'locked-or-corrupt';
        continue;
      }
      openings.push(opening);
      try {
        bindExploratoryV3RecoveryProviderPreflightReceipt({
          carrierKind: 'qvcs', digestProvider, operations, receipt: providerPreflightReceipt,
          operationSnapshot: recoveryBatchContext(batch, digestProvider, operations).operations,
          verifiedCapsule: opening.verifiedCapsule,
        });
      } catch {
        failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
      }
      if (excludeUnopened) {
        const identity = exploratoryV3VerifiedQvicIdentity(opening.verifiedCapsule);
        if (seenIdentities.has(identity)) {
          await rollbackExploratoryV3SourceBackedQvcsCapsule({ verifiedCapsule: opening.verifiedCapsule });
          openings.pop();
          statuses[position] = 'duplicate';
          continue;
        }
        seenIdentities.add(identity);
      }
      statuses[position] = 'opened';
    }
    if (!openings.length) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    disposeRecoveryBatch(batch);
    batch = undefined;
    return await consume(Object.freeze(openings.map(({ verifiedCapsule }) => verifiedCapsule)),
      disabledV3M2Result({
      candidateNormalizationPasses: 1,
      carrierCount: openings.length,
      providerPreflightReceipt,
      providerPreflightCalls: 1,
      recoveryWideProviderPreflight: true,
      sourceNative: true,
      }));
  } finally {
    disposeRecoveryBatch(batch);
    let cleanupError;
    for (const opening of openings) {
      if (SOURCE_BACKED_VERIFIED_CAPSULES.has(opening.verifiedCapsule)) {
        try {
          await rollbackExploratoryV3SourceBackedQvcsCapsule({
            verifiedCapsule: opening.verifiedCapsule,
          });
        } catch (error) { cleanupError ??= error; }
      } else if (SOURCE_BACKED_PENDING_SHARES.has(opening.verifiedCapsule)) {
        try {
          disposeExploratoryV3SourceBackedQvcsShare({
            verifiedCapsule: opening.verifiedCapsule,
          });
        } catch (error) { cleanupError ??= error; }
      }
    }
    if (cleanupError) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
}
