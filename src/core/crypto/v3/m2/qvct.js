import { sourceRecoveryLimits } from './recovery-resource-limits.js';
import { timingSafeEqual } from '../../bytes.js';
import {
  V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_QVIC_WIRE_MAXIMUM_BYTES,
  readExploratoryV3Qvic,
  readExploratoryV3QvicSource,
  disposeExploratoryV3VerifiedQvic,
  exploratoryV3VerifiedQvicIdentity,
  isExploratoryV3VerifiedQvic,
  isExploratoryV3PublicQvicSourceRefusal,
  verifyExploratoryV3Qvic,
  verifyExploratoryV3QvicSource,
  withExploratoryV3QvicCreationSource,
} from './qvic.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';
import {
  V3_BYTE_SOURCE_READ_MAXIMUM_BYTES,
  isExploratoryV3SeekableImmutableByteSource,
  isExploratoryV3StableSnapshotByteSource,
  readExploratoryV3ByteSource,
  sliceExploratoryV3ImmutableByteSource,
  withExploratoryV3PrefixedByteSource,
} from './byte-source.js';
import {
  bindExploratoryV3RecoveryDigestProvider,
  bindExploratoryV3RecoveryProviderPreflightReceipt,
  isExploratoryV3RecoveryProviderPreflightReceipt,
  runExploratoryV3QvctRecoveryProviderPreflight,
} from './recovery-provider-preflight.js';

export const V3_QVCT_HEADER_BYTES = 16;
export const V3_QVCT_WIRE_MAXIMUM_BYTES = 8_659_898_445n;
export const V3_QVCT_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x54]);
const RECOVERY_OPERATION_FIELDS = Object.freeze([
  'conformingBytesEnabled', 'decryptRecord', 'encryptRecord', 'kmac256',
  'operationallyEnabled', 'productionEligible', 'randomBytes', 'releaseEligible', 'status',
  'unwrapDek',
]);

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

export function defineExploratoryV3QvctRecoveryOperations({
  decryptRecord,
  encryptRecord,
  kmac256,
  randomBytes,
  unwrapDek,
}) {
  if ([decryptRecord, encryptRecord, kmac256, randomBytes, unwrapDek]
    .some((operation) => typeof operation !== 'function')) {
    throw new TypeError('QVCT recovery operations must be functions');
  }
  return Object.freeze({
    conformingBytesEnabled: false,
    decryptRecord,
    encryptRecord,
    kmac256,
    operationallyEnabled: false,
    productionEligible: false,
    randomBytes,
    releaseEligible: false,
    status: 'exploratory-disabled',
    unwrapDek,
  });
}

function normalizeRecoveryOperations(operations) {
  exactKeys(operations, RECOVERY_OPERATION_FIELDS);
  if (operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || operations.status !== 'exploratory-disabled'
    || [operations.decryptRecord, operations.encryptRecord, operations.kmac256,
      operations.randomBytes, operations.unwrapDek]
      .some((operation) => typeof operation !== 'function')) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

function snapshotRecoveryOperations(operations) {
  exactKeys(operations, RECOVERY_OPERATION_FIELDS);
  try {
    const snapshot = Object.freeze(Object.fromEntries(
      RECOVERY_OPERATION_FIELDS.map((field) => [field, operations[field]]),
    ));
    normalizeRecoveryOperations(snapshot);
    return snapshot;
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function parseHeader(bytes, totalBytes, enforceLocalMaximum) {
  if (bytes.byteLength < V3_QVCT_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const innerCapsuleLength = view.getBigUint64(8, false);
  const total = BigInt(V3_QVCT_HEADER_BYTES) + innerCapsuleLength;
  if (innerCapsuleLength > V3_QVIC_WIRE_MAXIMUM_BYTES
    || total > V3_QVCT_WIRE_MAXIMUM_BYTES
    || (enforceLocalMaximum && totalBytes > BigInt(V3_QVCT_LOCAL_MAXIMUM_BYTES))) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC) || view.getUint16(6, false) !== 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (view.getUint16(4, false) !== 3) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION);
  if (innerCapsuleLength === 0n || total !== totalBytes) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return innerCapsuleLength;
}

async function sourceIdentity(source, digestProvider, signal) {
  assertV3ExploratoryDigestProvider(digestProvider);
  checkV3M2Cancellation(signal);
  const stream = digestProvider.createStream({ signal });
  checkV3M2Cancellation(signal);
  for (let offset = 0n; offset < source.byteLength;) {
    checkV3M2Cancellation(signal);
    const length = Number(source.byteLength - offset
      > BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES)
      ? BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES) : source.byteLength - offset);
    const chunk = await readExploratoryV3ByteSource({ length, offset, signal, source });
    try {
      checkV3M2Cancellation(signal);
      stream.update(chunk);
      checkV3M2Cancellation(signal);
    } finally { chunk.fill(0); }
    offset += BigInt(length);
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

async function qvctSourceParts(source, signal) {
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(V3_QVCT_HEADER_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVCT_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const header = await readExploratoryV3ByteSource({
    length: V3_QVCT_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  try {
    const innerCapsuleLength = parseHeader(header, source.byteLength, false);
    return Object.freeze({
      innerCapsuleLength,
      innerSource: sliceExploratoryV3ImmutableByteSource({
        byteLength: innerCapsuleLength,
        offset: BigInt(V3_QVCT_HEADER_BYTES),
        source,
      }),
    });
  } finally { header.fill(0); }
}

function requireOperationalQvctSource(source, resourceProfile) {
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > BigInt(sourceRecoveryLimits(resourceProfile).carrier)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
}

function requireOperationalQvctSourceBatch(sources, digestProvider, resourceProfile) {
  const limits = sourceRecoveryLimits(resourceProfile);
  if (resourceProfile === 'large' && sources.length > 16) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  let aggregateBytes = 0n;
  for (const source of sources) {
    requireOperationalQvctSource(source, resourceProfile);
    if (!isExploratoryV3StableSnapshotByteSource(source, digestProvider)) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    aggregateBytes += source.byteLength;
    if (aggregateBytes > BigInt(limits.batch)) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
  }
}

function writeQvctHeader(output, innerLength) {
  output.set(MAGIC);
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  view.setUint16(4, 3, false);
  view.setBigUint64(8, BigInt(innerLength), false);
}

export async function withExploratoryV3QvctCreationSource(options, consume) {
  if (typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const { signal } = options;
  return withExploratoryV3QvicCreationSource({ ...options, carrierKind: 'qvct', participantBinding: null }, inner => {
    if (inner.byteLength + BigInt(V3_QVCT_HEADER_BYTES) > BigInt(sourceRecoveryLimits('large').carrier)) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    const prefix = new Uint8Array(V3_QVCT_HEADER_BYTES);
    writeQvctHeader(prefix, inner.byteLength);
    return withExploratoryV3PrefixedByteSource({ prefix, source: inner, signal }, consume);
  });
}

export async function writeExploratoryV3Qvct({ innerCapsuleBytes: input, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  const inner = Uint8Array.from(requireUnsharedBytes(input));
  let output;
  let selfCheckedCapsule;
  let success = false;
  try {
    const total = V3_QVCT_HEADER_BYTES + inner.byteLength;
    if (inner.byteLength < 1 || BigInt(inner.byteLength) > V3_QVIC_WIRE_MAXIMUM_BYTES
      || BigInt(total) > V3_QVCT_WIRE_MAXIMUM_BYTES
      || total > V3_QVCT_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    selfCheckedCapsule = await verifyExploratoryV3Qvic({
      bytes: inner, carrierKind: 'qvct', digestProvider, signal,
    });
    output = new Uint8Array(total);
    writeQvctHeader(output, inner.byteLength);
    output.set(inner, V3_QVCT_HEADER_BYTES);
    const parsed = readExploratoryV3QvctStructure({ bytes: output, signal });
    const result = disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
      innerCapsuleLength: parsed.innerCapsuleLength,
      selfChecked: true,
    });
    success = true;
    return result;
  } finally {
    let cleanupError;
    if (selfCheckedCapsule !== undefined) {
      try { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: selfCheckedCapsule }); } catch (error) {
        cleanupError = error;
      }
    }
    inner.fill(0);
    if (!success || cleanupError) output?.fill(0);
    if (cleanupError) throw cleanupError;
  }
}

export async function readExploratoryV3Qvct({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const innerCapsuleLength = parseHeader(
    bytes.subarray(0, V3_QVCT_HEADER_BYTES), BigInt(bytes.byteLength), true,
  );
  const innerCapsule = await readExploratoryV3Qvic({
    bytes: bytes.subarray(V3_QVCT_HEADER_BYTES),
    digestProvider,
    signal,
  });
  return disabledV3M2Result({
    disclosure: 'complete-inner-capsule-public',
    disclosureFloorEvaluated: false,
    innerCapsule,
    innerCapsuleLength: Number(innerCapsuleLength),
    standaloneFramingValidated: true,
  });
}

export function readExploratoryV3QvctStructure({ bytes, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const innerCapsuleLength = parseHeader(
    bytes.subarray(0, V3_QVCT_HEADER_BYTES), BigInt(bytes.byteLength), true,
  );
  return disabledV3M2Result({
    innerCapsuleLength: Number(innerCapsuleLength),
    standaloneFramingValidated: true,
  });
}

export async function readExploratoryV3QvctSource({ source, digestProvider, signal }) {
  requireOperationalQvctSource(source);
  checkV3M2Cancellation(signal);
  const parts = await qvctSourceParts(source, signal);
  const innerCapsule = await readExploratoryV3QvicSource({
    source: parts.innerSource,
    digestProvider,
    signal,
  });
  return disabledV3M2Result({
    disclosure: 'complete-inner-capsule-public',
    disclosureFloorEvaluated: false,
    innerCapsule,
    innerCapsuleLength: Number(parts.innerCapsuleLength),
    sourceNative: true,
    standaloneFramingValidated: true,
  });
}

export async function readExploratoryV3QvctStructureSource({ source, signal }) {
  checkV3M2Cancellation(signal);
  const parts = await qvctSourceParts(source, signal);
  return disabledV3M2Result({
    innerCapsuleLength: Number(parts.innerCapsuleLength),
    sourceNative: true,
    standaloneFramingValidated: true,
  });
}

export async function openExploratoryV3QvctSource({ source, digestProvider, resourceProfile, signal }) {
  requireOperationalQvctSource(source, resourceProfile);
  checkV3M2Cancellation(signal);
  let firstIdentity;
  let secondIdentity;
  let success = false;
  let verifiedCapsule;
  try {
    const parts = await qvctSourceParts(source, signal);
    firstIdentity = await sourceIdentity(source, digestProvider, signal);
    verifiedCapsule = await verifyExploratoryV3QvicSource({
      source: parts.innerSource,
      carrierKind: 'qvct',
      resourceProfile,
      digestProvider,
      signal,
    });
    secondIdentity = await sourceIdentity(source, digestProvider, signal);
    if (!timingSafeEqual(firstIdentity, secondIdentity)) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    const result = disabledV3M2Result({
      authenticatedInnerCapsule: true,
      carrierIdentityRevalidated: true,
      innerCapsuleLength: Number(parts.innerCapsuleLength),
      sourceNative: true,
      verifiedCapsule,
    });
    success = true;
    return result;
  } finally {
    firstIdentity?.fill(0);
    secondIdentity?.fill(0);
    if (!success && verifiedCapsule !== undefined) {
      try { disposeExploratoryV3VerifiedQvic({ verifiedCapsule }); } catch {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
    }
  }
}

function recoveryBatchInputs(carriers, authorizeSecretWork, consume, testOnlyWorkCounter) {
  if (!Array.isArray(carriers) || carriers.length < 1
    || typeof authorizeSecretWork !== 'function'
    || typeof consume !== 'function'
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (carriers.length > 255) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  return Array.from(carriers);
}

function snapshotRecoveryCarriers(carriers) {
  let aggregateBytes = 0n;
  for (const carrier of carriers) {
    requireUnsharedBytes(carrier);
    if (carrier.byteLength > V3_QVCT_LOCAL_MAXIMUM_BYTES) {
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

async function authorizeBatch({ authorizeSecretWork, signal, structures }) {
  for (let carrierIndex = 0; carrierIndex < structures.length; carrierIndex += 1) {
    checkV3M2Cancellation(signal);
    let authorized = false;
    try {
      authorized = await authorizeSecretWork(Object.freeze({
        carrierIndex,
        carrierKind: 'qvct',
        innerCapsuleLength: structures[carrierIndex].innerCapsuleLength,
      }));
    } catch {
      if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkV3M2Cancellation(signal);
    if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
}

async function preflightRecovery({
  digestProvider, operationSnapshot, operations, recoveryProviderPlan, signal,
  testOnlyWorkCounter,
}) {
  try {
    if (testOnlyWorkCounter !== undefined) {
      testOnlyWorkCounter.preflightCalls = (testOnlyWorkCounter.preflightCalls ?? 0) + 1;
    }
    const receipt = await runExploratoryV3QvctRecoveryProviderPreflight({
      digestProvider,
      operationSnapshot,
      operations,
      recoveryProviderPlan,
      signal,
      testOnlyWorkCounter,
    });
    if (!isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind: 'qvct', digestProvider, operationSnapshot, operations, receipt,
    })) {
      failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
    }
    checkV3M2Cancellation(signal);
    return receipt;
  } catch (error) {
    if (signal?.aborted) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    if (error?.code === V3_M2_ERROR_CODES.PROVIDER_FAILURE) throw error;
    failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
  }
}

function disposeVerifiedBatch(opened) {
  let cleanupError;
  for (const capsule of opened) {
    if (!isExploratoryV3VerifiedQvic(capsule)) continue;
    try { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: capsule }); } catch (error) {
      cleanupError ??= error;
    }
  }
  if (cleanupError) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
}

async function consumeVerifiedBatch({ consume, info, opened }) {
  try {
    return await consume(Object.freeze(Array.from(opened)), info);
  } finally { disposeVerifiedBatch(opened); }
}

// `excludeUnopened` (recovery only): a carrier whose inner capsule fails verification, or repeats one already
// verified, contributes nothing instead of failing the batch, and `report.carrierStatuses` names it by carrier
// position: `opened`, `duplicate`, or the carrier's own public failure class (nothing here is secret). Every other
// failure still fails the batch.
export async function withExploratoryV3QvctRecoveryBatch({
  authorizeSecretWork,
  carriers,
  consume,
  digestProvider,
  excludeUnopened = false,
  operations: candidateOperations,
  recoveryProviderPlan,
  report,
  signal,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  const carrierInputs = recoveryBatchInputs(
    carriers, authorizeSecretWork, consume, testOnlyWorkCounter,
  );
  const snapshot = snapshotRecoveryCarriers(carrierInputs);
  try {
    const structures = snapshot.map(
      (bytes) => readExploratoryV3QvctStructure({ bytes, signal }),
    );
    await authorizeBatch({ authorizeSecretWork, signal, structures });
    const operations = candidateOperations;
    const operationSnapshot = snapshotRecoveryOperations(operations);
    const providerPreflightReceipt = await preflightRecovery({
      digestProvider, operationSnapshot, operations, recoveryProviderPlan, signal,
      testOnlyWorkCounter,
    });
    let stableDigestProvider;
    try {
      stableDigestProvider = bindExploratoryV3RecoveryDigestProvider({
        digestProvider, receipt: providerPreflightReceipt,
      });
    } catch {
      failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
    }
    const opened = [];
    const statuses = [];
    const seenIdentities = new Set();
    if (report !== undefined) report.carrierStatuses = statuses;
    try {
      for (const [position, bytes] of snapshot.entries()) {
        checkV3M2Cancellation(signal);
        let verifiedCapsule;
        try {
          verifiedCapsule = await verifyExploratoryV3Qvic({
            bytes: bytes.subarray(V3_QVCT_HEADER_BYTES),
            carrierKind: 'qvct',
            digestProvider: stableDigestProvider,
            signal,
          });
        } catch (error) {
          if (!excludeUnopened || signal?.aborted || typeof error?.code !== 'string'
            || error.code === V3_M2_ERROR_CODES.CANCELLED) throw error;
          statuses[position] = error.code;
          continue;
        }
        opened.push(verifiedCapsule);
        try {
          bindExploratoryV3RecoveryProviderPreflightReceipt({
            carrierKind: 'qvct', digestProvider, operations,
            operationSnapshot,
            receipt: providerPreflightReceipt, verifiedCapsule,
          });
        } catch {
          failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
        }
        if (excludeUnopened) {
          const identity = exploratoryV3VerifiedQvicIdentity(verifiedCapsule);
          if (seenIdentities.has(identity)) {
            opened.pop();
            disposeExploratoryV3VerifiedQvic({ verifiedCapsule });
            statuses[position] = 'duplicate';
            continue;
          }
          seenIdentities.add(identity);
        }
        statuses[position] = 'opened';
      }
      if (excludeUnopened && opened.length === 0) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    } catch (error) {
      disposeVerifiedBatch(opened);
      throw error;
    }
    return await consumeVerifiedBatch({
      consume,
      info: disabledV3M2Result({
        carrierCount: opened.length,
        providerPreflightReceipt,
        providerPreflightCalls: 1,
        recoveryWideProviderPreflight: true,
      }),
      opened,
    });
  } finally { for (const bytes of snapshot) bytes.fill(0); }
}

export async function withExploratoryV3QvctSourceRecoveryBatch({
  authorizeSecretWork,
  resourceProfile,
  consume,
  digestProvider,
  excludeUnopened = false,
  operations: candidateOperations,
  recoveryProviderPlan,
  report,
  signal,
  sources,
  testOnlyWorkCounter,
}) {
  const snapshot = recoveryBatchInputs(
    sources, authorizeSecretWork, consume, testOnlyWorkCounter,
  );
  const structures = [];
  requireOperationalQvctSourceBatch(snapshot, digestProvider, resourceProfile);
  checkV3M2Cancellation(signal);
  for (const source of snapshot) {
    structures.push(await readExploratoryV3QvctStructureSource({ source, signal }));
  }
  await authorizeBatch({ authorizeSecretWork, signal, structures });
  const operations = candidateOperations;
  const operationSnapshot = snapshotRecoveryOperations(operations);
  const providerPreflightReceipt = await preflightRecovery({
    digestProvider, operationSnapshot, operations, recoveryProviderPlan, signal,
    testOnlyWorkCounter,
  });
  let stableDigestProvider;
  try {
    stableDigestProvider = bindExploratoryV3RecoveryDigestProvider({
      digestProvider, receipt: providerPreflightReceipt,
    });
  } catch {
    failV3M2(V3_M2_ERROR_CODES.PROVIDER_FAILURE);
  }
  const opened = [];
  const statuses = [];
  const seenIdentities = new Set();
  if (report !== undefined) report.carrierStatuses = statuses;
  try {
    for (const [position, source] of snapshot.entries()) {
      checkV3M2Cancellation(signal);
      let verifiedCapsule;
      try {
        ({ verifiedCapsule } = await openExploratoryV3QvctSource({
          digestProvider: stableDigestProvider, resourceProfile, signal, source,
        }));
      } catch (error) {
        if (!excludeUnopened || signal?.aborted || !isExploratoryV3PublicQvicSourceRefusal(error)) throw error;
        statuses[position] = error.code;
        continue;
      }
      opened.push(verifiedCapsule);
      try {
        bindExploratoryV3RecoveryProviderPreflightReceipt({
          carrierKind: 'qvct', digestProvider, operations,
          operationSnapshot,
          receipt: providerPreflightReceipt, verifiedCapsule,
        });
      } catch {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      if (excludeUnopened) {
        const identity = exploratoryV3VerifiedQvicIdentity(verifiedCapsule);
        if (seenIdentities.has(identity)) {
          disposeExploratoryV3VerifiedQvic({ verifiedCapsule });
          opened.pop();
          statuses[position] = 'duplicate';
          continue;
        }
        seenIdentities.add(identity);
      }
      statuses[position] = 'opened';
    }
    if (!opened.length) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  } catch (error) {
    disposeVerifiedBatch(opened);
    throw error;
  }
  return consumeVerifiedBatch({
    consume,
    info: disabledV3M2Result({
      carrierCount: opened.length,
      providerPreflightReceipt,
      providerPreflightCalls: 1,
      recoveryWideProviderPreflight: true,
      sourceNative: true,
    }),
    opened,
  });
}
