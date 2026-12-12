import { sourceRecoveryLimits } from './recovery-resource-limits.js';
import { timingSafeEqual } from './bytes.js';
import {
  IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  ERROR_CODES,
  checkCancellation,
  disabledResult,
  failQv,
  requireUnsharedBytes,
} from './common.js';
import {
  QVIC_WIRE_MAXIMUM_BYTES,
  readQvic,
  readQvicSource,
  disposeVerifiedQvic,
  verifiedQvicIdentity,
  isVerifiedQvic,
  isPublicQvicSourceRefusal,
  verifyQvic,
  verifyQvicSource,
  withQvicCreationSource,
} from './qvic.js';
import { assertDigestProvider } from './providers/digest-operation.js';
import {
  BYTE_SOURCE_READ_MAXIMUM_BYTES,
  createVerifiedSnapshotByteSource,
  isSeekableImmutableByteSource,
  isStableSnapshotByteSource,
  readByteSource,
  sliceImmutableByteSource,
  withPrefixedByteSource,
} from './byte-source.js';
import {
  bindRecoveryDigestProvider,
  bindRecoveryProviderPreflightReceipt,
  isRecoveryProviderPreflightReceipt,
  runQvctRecoveryProviderPreflight,
} from './recovery-provider-preflight.js';

export const QVCT_HEADER_BYTES = 16;
export const QVCT_WIRE_MAXIMUM_BYTES = 8_659_898_445n;
export const QVCT_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x54]);
const RECOVERY_OPERATION_FIELDS = Object.freeze([
  'conformingBytesEnabled', 'decryptRecord', 'encryptRecord', 'kmac256',
  'operationallyEnabled', 'productionEligible', 'randomBytes', 'releaseEligible', 'status',
  'unwrapDek',
]);

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
}

export function defineQvctRecoveryOperations({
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
    failQv(ERROR_CODES.FORMAT_INVALID);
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
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
}

function parseHeader(bytes, totalBytes, enforceLocalMaximum) {
  if (bytes.byteLength < QVCT_HEADER_BYTES) failQv(ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const innerCapsuleLength = view.getBigUint64(8, false);
  const total = BigInt(QVCT_HEADER_BYTES) + innerCapsuleLength;
  if (innerCapsuleLength > QVIC_WIRE_MAXIMUM_BYTES
    || total > QVCT_WIRE_MAXIMUM_BYTES
    || (enforceLocalMaximum && totalBytes > BigInt(QVCT_LOCAL_MAXIMUM_BYTES))) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC) || view.getUint16(6, false) !== 0) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (view.getUint16(4, false) !== 3) failQv(ERROR_CODES.UNSUPPORTED_GENERATION);
  if (innerCapsuleLength === 0n || total !== totalBytes) failQv(ERROR_CODES.FORMAT_INVALID);
  return innerCapsuleLength;
}

async function sourceIdentity(source, digestProvider, signal) {
  assertDigestProvider(digestProvider);
  checkCancellation(signal);
  const stream = digestProvider.createStream({ signal });
  checkCancellation(signal);
  for (let offset = 0n; offset < source.byteLength;) {
    checkCancellation(signal);
    const length = Number(source.byteLength - offset
      > BigInt(BYTE_SOURCE_READ_MAXIMUM_BYTES)
      ? BigInt(BYTE_SOURCE_READ_MAXIMUM_BYTES) : source.byteLength - offset);
    const chunk = await readByteSource({ length, offset, signal, source });
    try {
      checkCancellation(signal);
      stream.update(chunk);
      checkCancellation(signal);
    } finally { chunk.fill(0); }
    offset += BigInt(length);
  }
  let digest;
  try {
    checkCancellation(signal);
    digest = stream.finalize();
    checkCancellation(signal);
    requireUnsharedBytes(digest, 64);
    return digest;
  } catch (error) {
    digest?.fill(0);
    throw error;
  }
}

async function qvctSourceParts(source, signal) {
  if (!isSeekableImmutableByteSource(source)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(QVCT_HEADER_BYTES)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > QVCT_WIRE_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  const header = await readByteSource({
    length: QVCT_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  try {
    const innerCapsuleLength = parseHeader(header, source.byteLength, false);
    return Object.freeze({
      innerCapsuleLength,
      innerSource: sliceImmutableByteSource({
        byteLength: innerCapsuleLength,
        offset: BigInt(QVCT_HEADER_BYTES),
        source,
      }),
    });
  } finally { header.fill(0); }
}

function requireOperationalQvctSource(source, resourceProfile) {
  if (!isSeekableImmutableByteSource(source)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > BigInt(sourceRecoveryLimits(resourceProfile).carrier)) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
}

function requireOperationalQvctSourceBatch(sources, digestProvider, resourceProfile) {
  const limits = sourceRecoveryLimits(resourceProfile);
  if (resourceProfile === 'large' && sources.length > 16) failQv(ERROR_CODES.RESOURCE_LIMIT);
  let aggregateBytes = 0n;
  for (const source of sources) {
    requireOperationalQvctSource(source, resourceProfile);
    if (!isStableSnapshotByteSource(source, digestProvider)) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    aggregateBytes += source.byteLength;
    if (aggregateBytes > BigInt(limits.batch)) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
  }
}

function writeQvctHeader(output, innerLength) {
  output.set(MAGIC);
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  view.setUint16(4, 3, false);
  view.setBigUint64(8, BigInt(innerLength), false);
}

export async function withQvctCreationSource(options, consume) {
  if (typeof consume !== 'function') failQv(ERROR_CODES.FORMAT_INVALID);
  const { signal } = options;
  return withQvicCreationSource({ ...options, carrierKind: 'qvct', participantBinding: null }, inner => {
    if (inner.byteLength + BigInt(QVCT_HEADER_BYTES) > BigInt(sourceRecoveryLimits('large').carrier)) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
    const prefix = new Uint8Array(QVCT_HEADER_BYTES);
    writeQvctHeader(prefix, inner.byteLength);
    return withPrefixedByteSource({ prefix, source: inner, signal }, consume);
  });
}

export async function writeQvct({ innerCapsuleBytes: input, digestProvider, signal }) {
  checkCancellation(signal);
  const inner = Uint8Array.from(requireUnsharedBytes(input));
  let output;
  let selfCheckedCapsule;
  let success = false;
  try {
    const total = QVCT_HEADER_BYTES + inner.byteLength;
    if (inner.byteLength < 1 || BigInt(inner.byteLength) > QVIC_WIRE_MAXIMUM_BYTES
      || BigInt(total) > QVCT_WIRE_MAXIMUM_BYTES
      || total > QVCT_LOCAL_MAXIMUM_BYTES) failQv(ERROR_CODES.RESOURCE_LIMIT);
    selfCheckedCapsule = await verifyQvic({
      bytes: inner, carrierKind: 'qvct', digestProvider, signal,
    });
    output = new Uint8Array(total);
    writeQvctHeader(output, inner.byteLength);
    output.set(inner, QVCT_HEADER_BYTES);
    const parsed = readQvctStructure({ bytes: output, signal });
    const result = disabledResult({
      get bytes() { return Uint8Array.from(output); },
      innerCapsuleLength: parsed.innerCapsuleLength,
      selfChecked: true,
    });
    success = true;
    return result;
  } finally {
    let cleanupError;
    if (selfCheckedCapsule !== undefined) {
      try { disposeVerifiedQvic({ verifiedCapsule: selfCheckedCapsule }); } catch (error) {
        cleanupError = error;
      }
    }
    inner.fill(0);
    if (!success || cleanupError) output?.fill(0);
    if (cleanupError) throw cleanupError;
  }
}

export async function readQvct({ bytes, digestProvider, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes);
  const innerCapsuleLength = parseHeader(
    bytes.subarray(0, QVCT_HEADER_BYTES), BigInt(bytes.byteLength), true,
  );
  const innerCapsule = await readQvic({
    bytes: bytes.subarray(QVCT_HEADER_BYTES),
    digestProvider,
    signal,
  });
  return disabledResult({
    disclosure: 'complete-inner-capsule-public',
    disclosureFloorEvaluated: false,
    innerCapsule,
    innerCapsuleLength: Number(innerCapsuleLength),
    standaloneFramingValidated: true,
  });
}

export function readQvctStructure({ bytes, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes);
  const innerCapsuleLength = parseHeader(
    bytes.subarray(0, QVCT_HEADER_BYTES), BigInt(bytes.byteLength), true,
  );
  return disabledResult({
    innerCapsuleLength: Number(innerCapsuleLength),
    standaloneFramingValidated: true,
  });
}

export async function readQvctSource({ source, digestProvider, signal }) {
  requireOperationalQvctSource(source);
  checkCancellation(signal);
  const parts = await qvctSourceParts(source, signal);
  const innerCapsule = await readQvicSource({
    source: parts.innerSource,
    digestProvider,
    signal,
  });
  return disabledResult({
    disclosure: 'complete-inner-capsule-public',
    disclosureFloorEvaluated: false,
    innerCapsule,
    innerCapsuleLength: Number(parts.innerCapsuleLength),
    sourceNative: true,
    standaloneFramingValidated: true,
  });
}

export async function readQvctStructureSource({ source, signal }) {
  checkCancellation(signal);
  const parts = await qvctSourceParts(source, signal);
  return disabledResult({
    innerCapsuleLength: Number(parts.innerCapsuleLength),
    sourceNative: true,
    standaloneFramingValidated: true,
  });
}

export async function openQvctSource({ source, digestProvider, resourceProfile, signal }) {
  requireOperationalQvctSource(source, resourceProfile);
  checkCancellation(signal);
  if (!isStableSnapshotByteSource(source, digestProvider)) {
    // Refuse invalid outer framing before scanning a raw callback. The verified
    // view covers the full carrier, including the header and later fragment reads.
    await readQvctStructureSource({ source, signal });
    ({ source } = await createVerifiedSnapshotByteSource({ source, resourceProfile, digestProvider, signal }));
  }
  return openQvctSnapshot({ source, digestProvider, resourceProfile, signal });
}

// Batch admission has already checked every snapshot against the original
// provider before preflight binds its operations to a separate frozen object.
async function openQvctSnapshot({ source, digestProvider, resourceProfile, signal }) {
  let firstIdentity;
  let secondIdentity;
  let success = false;
  let verifiedCapsule;
  try {
    const parts = await qvctSourceParts(source, signal);
    firstIdentity = await sourceIdentity(source, digestProvider, signal);
    verifiedCapsule = await verifyQvicSource({
      source: parts.innerSource,
      carrierKind: 'qvct',
      resourceProfile,
      digestProvider,
      signal,
    });
    secondIdentity = await sourceIdentity(source, digestProvider, signal);
    if (!timingSafeEqual(firstIdentity, secondIdentity)) {
      failQv(ERROR_CODES.STAGING_FAILED);
    }
    const result = disabledResult({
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
      try { disposeVerifiedQvic({ verifiedCapsule }); } catch {
        failQv(ERROR_CODES.STAGING_FAILED);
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
        || Array.isArray(testOnlyWorkCounter)))) failQv(ERROR_CODES.FORMAT_INVALID);
  if (carriers.length > 255) failQv(ERROR_CODES.RESOURCE_LIMIT);
  return Array.from(carriers);
}

function snapshotRecoveryCarriers(carriers) {
  let aggregateBytes = 0n;
  for (const carrier of carriers) {
    requireUnsharedBytes(carrier);
    if (carrier.byteLength > QVCT_LOCAL_MAXIMUM_BYTES) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
    aggregateBytes += BigInt(carrier.byteLength);
    if (aggregateBytes > BigInt(IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES)) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
  }
  const snapshots = [];
  try {
    for (const carrier of carriers) snapshots.push(Uint8Array.from(carrier));
    return snapshots;
  } catch {
    for (const snapshot of snapshots) snapshot.fill(0);
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
}

async function authorizeBatch({ authorizeSecretWork, signal, structures }) {
  for (let carrierIndex = 0; carrierIndex < structures.length; carrierIndex += 1) {
    checkCancellation(signal);
    let authorized = false;
    try {
      authorized = await authorizeSecretWork(Object.freeze({
        carrierIndex,
        carrierKind: 'qvct',
        innerCapsuleLength: structures[carrierIndex].innerCapsuleLength,
      }));
    } catch {
      if (signal?.aborted) failQv(ERROR_CODES.CANCELLED);
      failQv(ERROR_CODES.POLICY_INELIGIBLE);
    }
    checkCancellation(signal);
    if (authorized !== true) failQv(ERROR_CODES.POLICY_INELIGIBLE);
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
    const receipt = await runQvctRecoveryProviderPreflight({
      digestProvider,
      operationSnapshot,
      operations,
      recoveryProviderPlan,
      signal,
      testOnlyWorkCounter,
    });
    if (!isRecoveryProviderPreflightReceipt({
      carrierKind: 'qvct', digestProvider, operationSnapshot, operations, receipt,
    })) {
      failQv(ERROR_CODES.PROVIDER_FAILURE);
    }
    checkCancellation(signal);
    return receipt;
  } catch (error) {
    if (signal?.aborted) failQv(ERROR_CODES.CANCELLED);
    if (error?.code === ERROR_CODES.PROVIDER_FAILURE) throw error;
    failQv(ERROR_CODES.PROVIDER_FAILURE);
  }
}

function disposeVerifiedBatch(opened) {
  let cleanupError;
  for (const capsule of opened) {
    if (!isVerifiedQvic(capsule)) continue;
    try { disposeVerifiedQvic({ verifiedCapsule: capsule }); } catch (error) {
      cleanupError ??= error;
    }
  }
  if (cleanupError) failQv(ERROR_CODES.STAGING_FAILED);
}

async function consumeVerifiedBatch({ consume, info, opened }) {
  try {
    return await consume(Object.freeze(Array.from(opened)), info);
  } finally { disposeVerifiedBatch(opened); }
}

// Recovery may exclude duplicates and directly observed public refusals.
// Unattributed failures abort the batch even if their public codes coincide.
export async function withQvctRecoveryBatch({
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
  checkCancellation(signal);
  const carrierInputs = recoveryBatchInputs(
    carriers, authorizeSecretWork, consume, testOnlyWorkCounter,
  );
  const snapshot = snapshotRecoveryCarriers(carrierInputs);
  try {
    const structures = snapshot.map(
      (bytes) => readQvctStructure({ bytes, signal }),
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
      stableDigestProvider = bindRecoveryDigestProvider({
        digestProvider, receipt: providerPreflightReceipt,
      });
    } catch {
      failQv(ERROR_CODES.PROVIDER_FAILURE);
    }
    const opened = [];
    const statuses = [];
    const seenIdentities = new Set();
    if (report !== undefined) report.carrierStatuses = statuses;
    try {
      for (const [position, bytes] of snapshot.entries()) {
        checkCancellation(signal);
        let verifiedCapsule;
        try {
          verifiedCapsule = await verifyQvic({
            bytes: bytes.subarray(QVCT_HEADER_BYTES),
            carrierKind: 'qvct',
            digestProvider: stableDigestProvider,
            signal,
          });
        } catch (error) {
          if (!excludeUnopened || signal?.aborted || !isPublicQvicSourceRefusal(error)) throw error;
          statuses[position] = error.code;
          continue;
        }
        opened.push(verifiedCapsule);
        try {
          bindRecoveryProviderPreflightReceipt({
            carrierKind: 'qvct', digestProvider, operations,
            operationSnapshot,
            receipt: providerPreflightReceipt, verifiedCapsule,
          });
        } catch {
          failQv(ERROR_CODES.FORMAT_INVALID);
        }
        if (excludeUnopened) {
          const identity = verifiedQvicIdentity(verifiedCapsule);
          if (seenIdentities.has(identity)) {
            opened.pop();
            disposeVerifiedQvic({ verifiedCapsule });
            statuses[position] = 'duplicate';
            continue;
          }
          seenIdentities.add(identity);
        }
        statuses[position] = 'opened';
      }
      if (excludeUnopened && opened.length === 0) failQv(ERROR_CODES.LOCKED_OR_CORRUPT);
    } catch (error) {
      disposeVerifiedBatch(opened);
      throw error;
    }
    return await consumeVerifiedBatch({
      consume,
      info: disabledResult({
        carrierCount: opened.length,
        providerPreflightReceipt,
        providerPreflightCalls: 1,
        recoveryWideProviderPreflight: true,
      }),
      opened,
    });
  } finally { for (const bytes of snapshot) bytes.fill(0); }
}

export async function withQvctSourceRecoveryBatch({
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
  checkCancellation(signal);
  for (const source of snapshot) {
    structures.push(await readQvctStructureSource({ source, signal }));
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
    stableDigestProvider = bindRecoveryDigestProvider({
      digestProvider, receipt: providerPreflightReceipt,
    });
  } catch {
    failQv(ERROR_CODES.PROVIDER_FAILURE);
  }
  const opened = [];
  const statuses = [];
  const seenIdentities = new Set();
  if (report !== undefined) report.carrierStatuses = statuses;
  try {
    for (const [position, source] of snapshot.entries()) {
      checkCancellation(signal);
      let verifiedCapsule;
      try {
        ({ verifiedCapsule } = await openQvctSnapshot({
          digestProvider: stableDigestProvider, resourceProfile, signal, source,
        }));
      } catch (error) {
        if (!excludeUnopened || signal?.aborted || !isPublicQvicSourceRefusal(error)) throw error;
        statuses[position] = error.code;
        continue;
      }
      opened.push(verifiedCapsule);
      try {
        bindRecoveryProviderPreflightReceipt({
          carrierKind: 'qvct', digestProvider, operations,
          operationSnapshot,
          receipt: providerPreflightReceipt, verifiedCapsule,
        });
      } catch {
        failQv(ERROR_CODES.FORMAT_INVALID);
      }
      if (excludeUnopened) {
        const identity = verifiedQvicIdentity(verifiedCapsule);
        if (seenIdentities.has(identity)) {
          disposeVerifiedQvic({ verifiedCapsule });
          opened.pop();
          statuses[position] = 'duplicate';
          continue;
        }
        seenIdentities.add(identity);
      }
      statuses[position] = 'opened';
    }
    if (!opened.length) failQv(ERROR_CODES.LOCKED_OR_CORRUPT);
  } catch (error) {
    disposeVerifiedBatch(opened);
    throw error;
  }
  return consumeVerifiedBatch({
    consume,
    info: disabledResult({
      carrierCount: opened.length,
      providerPreflightReceipt,
      providerPreflightCalls: 1,
      recoveryWideProviderPreflight: true,
      sourceNative: true,
    }),
    opened,
  });
}
