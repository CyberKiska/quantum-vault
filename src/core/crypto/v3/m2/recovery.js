import { V3_ARCHIVE_STATE_PROFILE_ID, V3_STRICT_PERSONAL_PROFILES } from '../archive-objects/archive-state.js';
import { snapshotExploratoryV3RecoveryIntent } from './recovery-intent.js';
import { fromHex } from '../../bytes.js';
import { compareV3TypedReferences } from '../digest-profile.js';
import {
  V3_DISCLOSURE_PROFILE_IDS,
  evaluateV3DisclosureFloor,
} from '../disclosure/profiles.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
} from './common.js';
import { isExploratoryV3VerifiedQvic } from './qvic.js';
import { copyExploratoryV3QvclRecordBytes } from './qvcl.js';
import {
  disposeExploratoryV3SourceBackedQvcsShare,
  isExploratoryV3SourceBackedQvcsCapsule,
  rollbackExploratoryV3SourceBackedQvcsCapsule,
} from './qvcs.js';
import {
  defineExploratoryV3QvfrTentativeOutputOperations,
  withExploratoryV3ReconstructedQvpl,
  withExploratoryV3StreamedReconstructedQvpl,
} from './qvfr.js';
import { withExploratoryV3ReconstructedSecret } from './qvsh.js';
import { readExploratoryV3Qvrp } from './qvrp.js';
import {
  createExploratoryV3EncryptedTransactionalSpool,
  publishExploratoryV3ValidatedQvrpChunks,
  publishExploratoryV3ValidatedQvrpSpool,
  rollbackExploratoryV3EncryptedTransactionalSpool,
  withExploratoryV3ReconstructedQvplSpoolRecords,
  withExploratoryV3ReconstructedQvplSpoolSource,
} from './transactional-spool.js';
import {
  V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
  V3_PAYLOAD_WIRE_MAXIMUM_BYTES,
  V3_QENC_ERROR_CODES,
  V3QencError,
  readExploratoryV3PayloadFrame,
  readExploratoryV3PayloadFrameSource,
} from '../qenc/framing.js';
import {
  V3_SLOT_ERROR_CODES,
  V3SlotError,
  withExploratoryV3AuthenticatedDek,
} from '../qenc/slots.js';
import {
  V3_PAYLOAD_ERROR_CODES,
  V3_PAYLOAD_QVRP_SPOOL_PURPOSE,
  V3PayloadError,
  withExploratoryV3AuthenticatedPayload,
  withExploratoryV3AuthenticatedPayloadSource,
  withExploratoryV3TwoPassAuthenticatedPayloadSpool,
} from '../qenc/payload.js';
import {
  bindExploratoryV3RecoveryDigestProvider,
  bindExploratoryV3RecoveryProviderOperationRole,
  recoveryProviderPreflightReceiptForCapsules,
} from './recovery-provider-preflight.js';

export const V3_RECOVERY_CAPSULE_MAXIMUM_COUNT = 255;
export const V3_STAGE11_QVPL_LOCAL_MAXIMUM_BYTES = 1_048_576;
export const V3_STAGE11_QVPL_SPOOL_PURPOSE =
  'reconstructed-qvpl-before-payload-authentication';
const STAGE10_RESULTS = new WeakSet();
const STAGE10_PROVIDER_PREFLIGHT_RECEIPTS = new WeakMap();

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

function stateRecord(verified) {
  const records = verified.closure?.records;
  if (!Array.isArray(records)) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
  const states = records.filter(({ reference }) => reference?.objectType === 'archive-state');
  if (states.length !== 1) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
  return states[0];
}

function profileFor(verified) {
  if (verified.carrierKind === 'qvcs') {
    return V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized;
  }
  if (verified.carrierKind === 'qvct') return V3_DISCLOSURE_PROFILE_IDS.transparentAudit;
  failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
}

export function aggregateExploratoryV3RecoveryCapsules({
  capsules,
  recoveryIntent,
  signal,
}) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(capsules) || capsules.length < 1) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (capsules.length > V3_RECOVERY_CAPSULE_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const snapshot = Array.from(capsules);
  if (snapshot.some((capsule) => !isExploratoryV3VerifiedQvic(capsule)
    || capsule.stage9Eligible !== true)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const { expectedCohortRef, expectedArchiveStateProfileId = V3_ARCHIVE_STATE_PROFILE_ID } = snapshotExploratoryV3RecoveryIntent(recoveryIntent);
  const strictCoordinates = V3_STRICT_PERSONAL_PROFILES.includes(expectedArchiveStateProfileId);
  const coordinates = new Set();
  const anchored = [];
  for (const capsule of snapshot) {
    checkV3M2Cancellation(signal);
    const state = stateRecord(capsule);
    // Stage 9 has checked the cohort identity and its state join. The local pin
    // authenticates the distribution, including replacements that reuse the state.
    if (state.value.archiveStateProfileId !== expectedArchiveStateProfileId
      || !compareV3TypedReferences(expectedCohortRef, capsule.capsule.descriptor.cohortRef)) {
      failV3M2(V3_M2_ERROR_CODES.UNANCHORED);
    }
    if (strictCoordinates) {
      const coordinate = capsule.capsule.descriptor.capsuleIndex;
      if (coordinates.has(coordinate)) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
      coordinates.add(coordinate);
    }
    const cohort = recordFor(capsule, expectedCohortRef);
    anchored.push({ capsule, cohort, profileId: profileFor(capsule), state });
  }
  const eligible = [];
  let disclosureRejectedCount = 0;
  for (const entry of anchored) {
    checkV3M2Cancellation(signal);
    const floor = evaluateV3DisclosureFloor({
      committedMinimumDisclosureProfileId: entry.state.value.minimumDisclosureProfileId,
      observedCarrierProfileId: entry.profileId,
    });
    if (!floor.shareCountingAllowedByDisclosureFloor) disclosureRejectedCount += 1;
    else eligible.push(entry.capsule);
  }
  if (eligible.length === 0) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  const result = disabledV3M2Result({
    anchored: true,
    disclosureFloorEvaluated: true,
    disclosureRejectedCount,
    get eligibleCapsules() { return Object.freeze(Array.from(eligible)); },
    eligibleCapsuleCount: eligible.length,
    anchoredCohortRef: expectedCohortRef,
    anchoredStateRef: Object.freeze({ ...anchored[0].cohort.value.stateRef }),
    stateOrigin: 'bound-transitively-through-pinned-cohort',
    distributionOrigin: 'bound-to-independent-creation-record',
    stage10Eligible: true,
  });
  let providerPreflightReceipt;
  try {
    providerPreflightReceipt = recoveryProviderPreflightReceiptForCapsules(eligible);
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  STAGE10_PROVIDER_PREFLIGHT_RECEIPTS.set(result, providerPreflightReceipt);
  STAGE10_RESULTS.add(result);
  return result;
}

// The stage-10 result is authorized local state. Public diagnostics use this
// allowlist, never object spreading: even sealed success must hide its references.
export function publicExploratoryV3RecoveryAdmissionResult(stage10) {
  if (!STAGE10_RESULTS.has(stage10)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return disabledV3M2Result({
    anchored: true,
    distributionOrigin: stage10.distributionOrigin,
    stage10Eligible: true,
    stateOrigin: stage10.stateOrigin,
  });
}

export function publicExploratoryV3RecoveryAdmissionError(error, { carrierKind }) {
  if (!(error instanceof V3M2Error) || !['qvct', 'qvcs'].includes(carrierKind)) {
    return new V3M2Error(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const code = carrierKind === 'qvcs' && ![
    V3_M2_ERROR_CODES.CANCELLED, V3_M2_ERROR_CODES.POLICY_INELIGIBLE,
    V3_M2_ERROR_CODES.RESOURCE_LIMIT, V3_M2_ERROR_CODES.UNANCHORED,
  ].includes(error.code) ? V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT : error.code;
  return new V3M2Error(code);
}

function sameReference(left, right) {
  try { return compareV3TypedReferences(left, right); } catch { return false; }
}

function recordFor(verified, reference) {
  return verified.closure.records.find((record) => sameReference(record.reference, reference)) ?? null;
}

function rawRecordFor(verified, reference, signal) {
  const bytes = copyExploratoryV3QvclRecordBytes({
    qvcl: verified.capsule.closureCarrier,
    reference,
    signal,
  });
  return bytes === null ? null : Object.freeze({ bytes, reference });
}

function rootsFor(verified) {
  return new Map(verified.closure.qvcl.closure.value.requiredRoots.map(
    ({ reference, role }) => [role, reference],
  ));
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function contextFor(verified) {
  const roots = rootsFor(verified);
  const state = recordFor(verified, roots.get('state'))?.value;
  const cohort = recordFor(verified, roots.get('cohort'))?.value;
  const descriptor = verified.capsule.descriptor;
  if (!state || !cohort) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
  return Object.freeze({
    archiveId: state.archiveId,
    closureRef: descriptor.closureRef,
    cohortRef: descriptor.cohortRef,
    fragmentCount: cohort.fragmentCount,
    fragmentProfileId: cohort.fragmentProfileId,
    fragmentRecoveryCount: cohort.fragmentRecoveryCount,
    packageSnapshotRef: descriptor.packageSnapshotRef,
    payloadRef: state.payloadRef,
    recoveryRouteRef: descriptor.recoveryRouteRef,
    representationManifestRef: state.representationManifestRef,
    shareCount: cohort.shareCount,
    shareEpoch: cohort.shareEpoch,
    shareProfileId: cohort.shareProfileId,
    shareThreshold: cohort.shareThreshold,
    stateRef: roots.get('state'),
  });
}

function contextKey(context) {
  return JSON.stringify({
    ...context,
    closureRef: referenceKey(context.closureRef),
    cohortRef: referenceKey(context.cohortRef),
    packageSnapshotRef: referenceKey(context.packageSnapshotRef),
    payloadRef: referenceKey(context.payloadRef),
    recoveryRouteRef: referenceKey(context.recoveryRouteRef),
    representationManifestRef: referenceKey(context.representationManifestRef),
    stateRef: referenceKey(context.stateRef),
  });
}

function bytesEqual(left, right, signal) {
  if (left.byteLength !== right.byteLength) return false;
  let mismatch = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    checkV3M2Cancellation(signal);
    mismatch |= left[index] ^ right[index];
  }
  return mismatch === 0;
}

function chunksEqual(left, right, signal) {
  if (left.length !== right.length) return false;
  return left.every((chunk, index) => bytesEqual(chunk, right[index], signal));
}

function sameCapsuleBytes(left, right, signal) {
  const sameControl = bytesEqual(
    left.capsule.descriptorBytes, right.capsule.descriptorBytes, signal,
  )
    && bytesEqual(left.capsule.share.bytes, right.capsule.share.bytes, signal)
    && bytesEqual(left.capsule.closureCarrierBytes, right.capsule.closureCarrierBytes, signal);
  if (!sameControl) return false;
  const leftChunks = left.capsule.fragment.frameChunks;
  const rightChunks = right.capsule.fragment.frameChunks;
  if (Array.isArray(leftChunks) && Array.isArray(rightChunks)) {
    return chunksEqual(leftChunks, rightChunks, signal);
  }
  return sameReference(
    left.capsule.fragment.fragmentReference,
    right.capsule.fragment.fragmentReference,
  );
}

async function cleanupSourceBackedCapsules(stage10, { preserveShares = false } = {}) {
  if (!STAGE10_RESULTS.has(stage10)) return true;
  const capsules = Array.from(stage10.eligibleCapsules);
  let cleanupError;
  for (const capsule of capsules) {
    if (isExploratoryV3SourceBackedQvcsCapsule(capsule)) {
      try {
        await rollbackExploratoryV3SourceBackedQvcsCapsule({
          preserveAuthenticatedShare: preserveShares,
          verifiedCapsule: capsule,
        });
      } catch (error) {
        cleanupError ??= error;
      }
    }
  }
  if (cleanupError) throw cleanupError;
  return true;
}

function disposeSourceBackedShares(stage10) {
  if (!Array.isArray(stage10?.eligibleCapsules)) return true;
  for (const capsule of stage10.eligibleCapsules) {
    disposeExploratoryV3SourceBackedQvcsShare({ verifiedCapsule: capsule });
  }
  return true;
}

function normalizeStage11Capsules(stage10, signal) {
  if (!STAGE10_RESULTS.has(stage10) || stage10.stage10Eligible !== true) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const candidates = Array.from(stage10.eligibleCapsules).sort(
    (left, right) => left.capsule.descriptor.capsuleIndex
      - right.capsule.descriptor.capsuleIndex,
  );
  const unique = [];
  const indices = new Map();
  let expectedContext = null;
  for (const candidate of candidates) {
    checkV3M2Cancellation(signal);
    const context = contextFor(candidate);
    const key = contextKey(context);
    if (expectedContext === null) expectedContext = key;
    else if (key !== expectedContext) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    const index = candidate.capsule.descriptor.capsuleIndex;
    const existing = indices.get(index);
    if (existing && !sameCapsuleBytes(existing, candidate, signal)) {
      failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    }
    if (!existing) {
      indices.set(index, candidate);
      unique.push(candidate);
    }
  }
  return Object.freeze({ capsules: Object.freeze(unique), context: contextFor(unique[0]) });
}

function concatenateChunks(chunks, maximum, signal) {
  let total = 0;
  for (const chunk of chunks) {
    checkV3M2Cancellation(signal);
    if (!(chunk instanceof Uint8Array)
      || chunk.byteLength > maximum - total) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    total += chunk.byteLength;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function mapQenc(error) {
  if (!(error instanceof V3QencError)) throw error;
  if (error.code === V3_QENC_ERROR_CODES.CANCELLED) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
  if (error.code === V3_QENC_ERROR_CODES.RESOURCE_LIMIT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (error.code === V3_QENC_ERROR_CODES.SOURCE_FAILED) {
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  if (error.code === V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE) {
    failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
}

function mapSlot(error) {
  if (!(error instanceof V3SlotError)) throw error;
  if (error.code === V3_SLOT_ERROR_CODES.CANCELLED) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
  if (error.code === V3_SLOT_ERROR_CODES.RESOURCE_LIMIT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (error.code === V3_SLOT_ERROR_CODES.POLICY_INELIGIBLE) {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  failV3M2(V3_M2_ERROR_CODES.SLOT_AUTHENTICATION_FAILED);
}

function mapPayload(error) {
  if (!(error instanceof V3PayloadError)) throw error;
  if (error.code === V3_PAYLOAD_ERROR_CODES.CANCELLED) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
  if (error.code === V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (error.code === V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE) {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  if (error.code === V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID
    || error.code === V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED) {
    failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
  }
  failV3M2(V3_M2_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
}

function prepareStage11(stage10, signal, { allowSourceBacked = false } = {}) {
  const normalized = normalizeStage11Capsules(stage10, signal);
  const { capsules, context } = normalized;
  if (!allowSourceBacked && capsules.some(isExploratoryV3SourceBackedQvcsCapsule)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (capsules[0].capsule.fragment.originalLength
    > V3_STAGE11_QVPL_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (capsules.length < context.fragmentRecoveryCount) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE);
  }
  if (capsules.length < context.shareThreshold) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE);
  }
  return normalized;
}

function prepareTransactionalPublicationStage11(stage10, signal, maximumQvplBytes) {
  const normalized = normalizeStage11Capsules(stage10, signal);
  const { capsules, context } = normalized;
  if (!Number.isSafeInteger(maximumQvplBytes) || maximumQvplBytes < 1
    || BigInt(maximumQvplBytes) > V3_PAYLOAD_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  for (const { capsule } of capsules) {
    const { originalLength } = capsule.fragment;
    if (!Number.isSafeInteger(originalLength) || originalLength < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    if (originalLength > maximumQvplBytes) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (capsules.length < context.fragmentRecoveryCount) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE);
  }
  if (capsules.length < context.shareThreshold) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE);
  }
  return normalized;
}

function requireStage11ProviderOperationBinding(stage10, digestProvider, operationBundles) {
  const receipt = STAGE10_PROVIDER_PREFLIGHT_RECEIPTS.get(stage10);
  if (receipt === undefined) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  try {
    const roleNames = Object.freeze({
      payloadOperations: 'payload',
      slotOperations: 'slot',
      transactionalSpoolOperations: 'transactionalSpool',
    });
    const boundOperations = Object.fromEntries(
      Object.entries(operationBundles).map(([field, operations]) => [
        field,
        bindExploratoryV3RecoveryProviderOperationRole({
          digestProvider,
          operations,
          receipt,
          role: roleNames[field],
        }),
      ]),
    );
    return Object.freeze({
      digestProvider: bindExploratoryV3RecoveryDigestProvider({ digestProvider, receipt }),
      ...boundOperations,
    });
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

async function requireStage11SecretWorkAuthorization({
  authorizeSecretWork,
  context,
  eligibleCapsuleCount,
  signal,
  stage10,
}) {
  let authorized = false;
  try {
    authorized = await authorizeSecretWork(Object.freeze({
      anchoredCohortRef: stage10.anchoredCohortRef,
      anchoredStateRef: stage10.anchoredStateRef,
      stateOrigin: stage10.stateOrigin,
      distributionOrigin: stage10.distributionOrigin,
      eligibleCapsuleCount,
      fragmentRecoveryCount: context.fragmentRecoveryCount,
      shareThreshold: context.shareThreshold,
    }));
  } catch {
    if (signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  checkV3M2Cancellation(signal);
  if (authorized !== true) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
}

async function recoverAuthenticatedQvpl({
  authorizePlaintextRelease,
  capsules,
  consume,
  context,
  digestProvider,
  payloadOperations,
  qvplBytes,
  signal,
  slotOperations,
  stage10,
  testOnlyShamirWorkCounter,
}) {
  let envelopeFrame;
  let payload;
  let recoverySecret;
  try {
    try {
      payload = readExploratoryV3PayloadFrame({ bytes: qvplBytes, digestProvider, signal });
    } catch (error) { mapQenc(error); }
    if (!sameReference(payload.reference, context.payloadRef)
      || payload.header.archiveId !== context.archiveId
      || !sameReference(payload.header.representationRootRef,
        context.representationManifestRef)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);

    withExploratoryV3ReconstructedSecret({
      authenticatedShares: capsules.map(({ capsule }) => capsule.share),
      consume: (secret) => { recoverySecret = Uint8Array.from(secret); },
      shareCount: context.shareCount,
      signal,
      testOnlyWorkCounter: testOnlyShamirWorkCounter,
      threshold: context.shareThreshold,
    });
    const first = capsules[0];
    const roots = rootsFor(first);
    const envelopeRef = roots.get('envelope');
    envelopeFrame = rawRecordFor(first, envelopeRef, signal)?.bytes;
    const envelope = recordFor(first, envelopeRef)?.value;
    const matching = envelope?.manifest?.slots?.filter((slot) => (
      slot.slotKind === 'threshold-recovery'
        && sameReference(slot.recoveryRouteRef, context.recoveryRouteRef)
    ));
    if (!(envelopeFrame instanceof Uint8Array)
      || matching?.length !== 1) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    let qvrp;
    try {
      return await withExploratoryV3AuthenticatedDek({
        authorizeSecretWork: true,
        candidates: [{ slotId: matching[0].slotId, slotSecret: recoverySecret }],
        consume: async (dek) => {
          try {
            return await withExploratoryV3AuthenticatedPayload({
              authorizePlaintextRelease: async (releaseContext) => (
                authorizePlaintextRelease(Object.freeze({
                  ...releaseContext,
                  anchoredCohortRef: stage10.anchoredCohortRef,
                  anchoredStateRef: stage10.anchoredStateRef,
                  stateOrigin: stage10.stateOrigin,
                  distributionOrigin: stage10.distributionOrigin,
                  disclosureFloorEvaluated: true,
                }))
              ),
              consume: (plaintext, payloadContext) => consume(plaintext, Object.freeze({
                ...payloadContext,
                qvrp,
                stage11Complete: true,
              })),
              dek,
              digestProvider,
              expectedPayloadRef: context.payloadRef,
              operations: payloadOperations,
              payloadFrame: qvplBytes,
              signal,
              validateRepresentation: (plaintext) => {
                qvrp = readExploratoryV3Qvrp({ bytes: plaintext, digestProvider, signal });
                return Object.freeze({
                  result: Object.freeze({
                    metrics: qvrp.metrics,
                    representationReference: qvrp.representationReference,
                  }),
                  valid: sameReference(qvrp.representationReference,
                    context.representationManifestRef),
                });
              },
            });
          } catch (error) { mapPayload(error); }
        },
        digestProvider,
        envelopeFrame,
        operations: slotOperations,
        signal,
      });
    } catch (error) { mapSlot(error); }
    finally { qvrp?.dispose(); recoverySecret?.fill(0); }
  } finally {
    envelopeFrame?.fill(0);
    recoverySecret?.fill(0);
  }
}

async function materializeAuthenticatedQvplSpool({
  expectedSourceBindingSha3_512,
  signal,
  spool,
}) {
  if (!Number.isSafeInteger(spool?.totalPlaintextLength)
    || spool.totalPlaintextLength < 1
    || spool.totalPlaintextLength > V3_STAGE11_QVPL_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const qvplBytes = new Uint8Array(spool.totalPlaintextLength);
  let expectedRecordIndex = 0;
  let offset = 0;
  try {
    await withExploratoryV3ReconstructedQvplSpoolRecords({
      consume: (bytes, recordContext) => {
        checkV3M2Cancellation(signal);
        if (recordContext.recordIndex !== expectedRecordIndex
          || recordContext.recordCount !== spool.recordCount
          || recordContext.currentRecordPlaintextLength !== bytes.byteLength
          || recordContext.totalPlaintextLength !== qvplBytes.byteLength
          || bytes.byteLength > qvplBytes.byteLength - offset) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
        qvplBytes.set(bytes, offset);
        offset += bytes.byteLength;
        expectedRecordIndex += 1;
      },
      expectedSourceBindingSha3_512,
      expectedSpoolPurpose: V3_STAGE11_QVPL_SPOOL_PURPOSE,
      signal,
      spool,
    });
    if (offset !== qvplBytes.byteLength || expectedRecordIndex !== spool.recordCount) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    return qvplBytes;
  } catch (error) {
    qvplBytes.fill(0);
    throw error;
  }
}

async function reconstructExploratoryV3ArchiveInternal({
  authorizePlaintextRelease,
  authorizeSecretWork,
  consume,
  digestProvider,
  maximumRsWorkUnits,
  payloadOperations,
  signal,
  slotOperations,
  stage10,
  testOnlyRsWorkCounter,
  testOnlyShamirWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  if (typeof authorizePlaintextRelease !== 'function'
    || typeof authorizeSecretWork !== 'function'
    || typeof consume !== 'function') {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const normalized = prepareStage11(stage10, signal);
  const { capsules, context } = normalized;
  ({ digestProvider, payloadOperations, slotOperations } =
    requireStage11ProviderOperationBinding(
    stage10, digestProvider, { payloadOperations, slotOperations },
    ));
  await requireStage11SecretWorkAuthorization({
    authorizeSecretWork,
    context,
    eligibleCapsuleCount: capsules.length,
    signal,
    stage10,
  });
  let qvplBytes;
  try {
    await withExploratoryV3ReconstructedQvpl({
      authenticatedFragments: capsules.map(({ capsule }) => capsule.fragment),
      consume: (chunks) => {
        qvplBytes = concatenateChunks(chunks, V3_STAGE11_QVPL_LOCAL_MAXIMUM_BYTES, signal);
      },
      ...(maximumRsWorkUnits === undefined ? {} : { maximumRsWorkUnits }),
      signal,
      testOnlyWorkCounter: testOnlyRsWorkCounter,
    });
    await cleanupSourceBackedCapsules(stage10);
    return await recoverAuthenticatedQvpl({
      authorizePlaintextRelease,
      capsules,
      consume,
      context,
      digestProvider,
      payloadOperations,
      qvplBytes,
      signal,
      slotOperations,
      stage10,
      testOnlyShamirWorkCounter,
    });
  } finally { qvplBytes?.fill(0); }
}

export async function reconstructExploratoryV3Archive(options) {
  try {
    return await reconstructExploratoryV3ArchiveInternal(options);
  } finally {
    await cleanupSourceBackedCapsules(options?.stage10);
  }
}

async function reconstructExploratoryV3ArchiveWithTransactionalSpoolInternal({
  authorizePlaintextRelease,
  authorizeSecretWork,
  consume,
  digestProvider,
  maximumRsWorkUnits,
  payloadOperations,
  signal,
  slotOperations,
  stage10,
  testOnlyRsWorkCounter,
  testOnlyShamirWorkCounter,
  transactionalSpoolOperations,
}) {
  checkV3M2Cancellation(signal);
  if (typeof authorizePlaintextRelease !== 'function'
    || typeof authorizeSecretWork !== 'function'
    || typeof consume !== 'function') {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const normalized = prepareStage11(stage10, signal, { allowSourceBacked: true });
  const { capsules, context } = normalized;
  ({ digestProvider, payloadOperations, slotOperations, transactionalSpoolOperations } =
    requireStage11ProviderOperationBinding(stage10, digestProvider, {
      payloadOperations,
      slotOperations,
      transactionalSpoolOperations,
    }));
  await requireStage11SecretWorkAuthorization({
    authorizeSecretWork,
    context,
    eligibleCapsuleCount: capsules.length,
    signal,
    stage10,
  });
  let sourceBinding;
  try {
    sourceBinding = fromHex(context.payloadRef.digestValue);
  } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (sourceBinding.byteLength !== 64) {
    sourceBinding.fill(0);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const tentativeOutputOperations = defineExploratoryV3QvfrTentativeOutputOperations({
    rollback: async ({ output }) => {
      const result = await rollbackExploratoryV3EncryptedTransactionalSpool({ spool: output });
      return result.rolledBack === true;
    },
    stage: ({ expectedByteLength, signal: stageSignal, source }) => (
      createExploratoryV3EncryptedTransactionalSpool({
        digestProvider,
        maximumTotalPlaintextBytes: V3_STAGE11_QVPL_LOCAL_MAXIMUM_BYTES,
        operations: transactionalSpoolOperations,
        signal: stageSignal,
        source,
        sourceBindingSha3_512: sourceBinding,
        spoolPurpose: V3_STAGE11_QVPL_SPOOL_PURPOSE,
        totalPlaintextLength: expectedByteLength,
      })
    ),
  });
  try {
    return await withExploratoryV3StreamedReconstructedQvpl({
      authenticatedFragments: capsules.map(({ capsule }) => capsule.fragment),
      consume: async (spool) => {
        let qvplBytes;
        try {
          await cleanupSourceBackedCapsules(stage10, { preserveShares: true });
          qvplBytes = await materializeAuthenticatedQvplSpool({
            expectedSourceBindingSha3_512: sourceBinding,
            signal,
            spool,
          });
          return await recoverAuthenticatedQvpl({
            authorizePlaintextRelease,
            capsules,
            consume,
            context,
            digestProvider,
            payloadOperations,
            qvplBytes,
            signal,
            slotOperations,
            stage10,
            testOnlyShamirWorkCounter,
          });
        } finally { qvplBytes?.fill(0); }
      },
      ...(maximumRsWorkUnits === undefined ? {} : { maximumRsWorkUnits }),
      operations: tentativeOutputOperations,
      signal,
      testOnlyWorkCounter: testOnlyRsWorkCounter,
    });
  } finally { sourceBinding.fill(0); }
}

export async function reconstructExploratoryV3ArchiveWithTransactionalSpool(options) {
  try {
    return await reconstructExploratoryV3ArchiveWithTransactionalSpoolInternal(options);
  } finally {
    try { await cleanupSourceBackedCapsules(options?.stage10); } finally {
      disposeSourceBackedShares(options?.stage10);
    }
  }
}

async function reconstructExploratoryV3ArchiveToTransactionalPublicationInternal({
  authorizePlaintextRelease,
  authorizeSecretWork,
  digestProvider,
  largeAdmission,
  maximumQvplBytes = Number(V3_PAYLOAD_WIRE_MAXIMUM_BYTES),
  maximumRepresentationBytes,
  maximumRsWorkUnits,
  payloadOperations,
  signal,
  slotOperations,
  stage10,
  stage12PublicationOperations,
  testOnlyPayloadWorkCounter,
  testOnlyRsWorkCounter,
  testOnlyShamirWorkCounter,
  transactionalSpoolOperations,
}) {
  checkV3M2Cancellation(signal);
  if (typeof authorizePlaintextRelease !== 'function'
    || typeof authorizeSecretWork !== 'function'
    || typeof stage12PublicationOperations?.commit !== 'function') {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (maximumRepresentationBytes !== undefined && (!Number.isSafeInteger(maximumRepresentationBytes)
    || maximumRepresentationBytes < 0)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const normalized = prepareTransactionalPublicationStage11(stage10, signal, maximumQvplBytes);
  const { capsules, context } = normalized;
  ({ digestProvider, payloadOperations, slotOperations, transactionalSpoolOperations } =
    requireStage11ProviderOperationBinding(stage10, digestProvider, {
      payloadOperations,
      slotOperations,
      transactionalSpoolOperations,
    }));
  await requireStage11SecretWorkAuthorization({
    authorizeSecretWork,
    context,
    eligibleCapsuleCount: capsules.length,
    signal,
    stage10,
  });
  let sourceBinding;
  try { sourceBinding = fromHex(context.payloadRef.digestValue); } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (sourceBinding.byteLength !== 64) {
    sourceBinding.fill(0);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const tentativeOutputOperations = defineExploratoryV3QvfrTentativeOutputOperations({
    rollback: async ({ output }) => {
      const result = await rollbackExploratoryV3EncryptedTransactionalSpool({ spool: output });
      return result.rolledBack === true;
    },
    stage: ({ expectedByteLength, signal: stageSignal, source }) => (
      createExploratoryV3EncryptedTransactionalSpool({
        digestProvider,
        maximumTotalPlaintextBytes: maximumQvplBytes,
        operations: transactionalSpoolOperations,
        signal: stageSignal,
        source,
        sourceBindingSha3_512: sourceBinding,
        spoolPurpose: V3_STAGE11_QVPL_SPOOL_PURPOSE,
        totalPlaintextLength: expectedByteLength,
      })
    ),
  });
  try {
    return await withExploratoryV3StreamedReconstructedQvpl({
      authenticatedFragments: capsules.map(({ capsule }) => capsule.fragment),
      consume: async (spool) => withExploratoryV3ReconstructedQvplSpoolSource({
        consume: async (qvplSource, {
          cleanupBeforeCommit,
          selectAuthenticatedSmallPayloadSchedule,
        }) => {
          let parsedPayload;
          try {
            parsedPayload = await readExploratoryV3PayloadFrameSource({
              digestProvider,
              signal,
              source: qvplSource,
            });
          } catch (error) { mapQenc(error); }
          if (!sameReference(parsedPayload.reference, context.payloadRef)
            || parsedPayload.header.archiveId !== context.archiveId
            || !sameReference(
              parsedPayload.header.representationRootRef,
              context.representationManifestRef,
            )) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
          if (maximumRepresentationBytes !== undefined && parsedPayload.header.plaintextLength > maximumRepresentationBytes) {
            failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
          }
          const smallPayload = parsedPayload.header.plaintextLength
            <= V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES;
          if (smallPayload
            && selectAuthenticatedSmallPayloadSchedule(parsedPayload) !== true) {
            failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
          }

          let recoverySecret;
          try {
            withExploratoryV3ReconstructedSecret({
              authenticatedShares: capsules.map(({ capsule }) => capsule.share),
              consume: (secret) => { recoverySecret = Uint8Array.from(secret); },
              shareCount: context.shareCount,
              signal,
              testOnlyWorkCounter: testOnlyShamirWorkCounter,
              threshold: context.shareThreshold,
            });
            const first = capsules[0];
            const roots = rootsFor(first);
            const envelopeRef = roots.get('envelope');
            let envelopeFrame = rawRecordFor(first, envelopeRef, signal)?.bytes;
            const envelope = recordFor(first, envelopeRef)?.value;
            const matching = envelope?.manifest?.slots?.filter((slot) => (
              slot.slotKind === 'threshold-recovery'
                && sameReference(slot.recoveryRouteRef, context.recoveryRouteRef)
            ));
            if (!(envelopeFrame instanceof Uint8Array)
              || matching?.length !== 1) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
            let authenticatedDek;
            try {
              try {
                await withExploratoryV3AuthenticatedDek({
                  authorizeSecretWork: true,
                  candidates: [{ slotId: matching[0].slotId, slotSecret: recoverySecret }],
                  consume: (dek) => {
                    authenticatedDek = Uint8Array.from(dek);
                    return true;
                  },
                  digestProvider,
                  envelopeFrame,
                  operations: slotOperations,
                  signal,
                });
              } catch (error) { mapSlot(error); }
            } finally {
              recoverySecret?.fill(0);
              recoverySecret = undefined;
              envelopeFrame?.fill(0);
              envelopeFrame = undefined;
            }
            if (!(authenticatedDek instanceof Uint8Array)) {
              failV3M2(V3_M2_ERROR_CODES.SLOT_AUTHENTICATION_FAILED);
            }

            try {
              if (smallPayload) {
                let releaseAuthorized = false;
                return await withExploratoryV3AuthenticatedPayloadSource({
                  authorizePlaintextRelease: async (releaseContext) => {
                    releaseAuthorized = await authorizePlaintextRelease(Object.freeze({
                      aggregateEntryBytes:
                        releaseContext.representation.metrics.aggregateEntryBytes,
                      anchoredCohortRef: stage10.anchoredCohortRef,
                      anchoredStateRef: stage10.anchoredStateRef,
                      stateOrigin: stage10.stateOrigin,
                      distributionOrigin: stage10.distributionOrigin,
                      disclosureFloorEvaluated: true,
                      entryCount: releaseContext.representation.metrics.entryCount,
                      payloadAuthenticated: true,
                      representationReference:
                        releaseContext.representation.representationReference,
                      stage11Complete: true,
                      stagingKind: 'bounded-authenticated-memory',
                      totalPlaintextLength: releaseContext.header.plaintextLength,
                    })) === true;
                    return releaseAuthorized;
                  },
                  consume: (qvrpChunks, payloadContext) => (
                    publishExploratoryV3ValidatedQvrpChunks({
                      authorizePublication: async () => releaseAuthorized,
                      cleanupBeforeCommit: async () => {
                        if (await cleanupBeforeCommit() !== true) return false;
                        return cleanupSourceBackedCapsules(stage10);
                      },
                      digestProvider,
                      expectedRepresentationReference:
                        context.representationManifestRef,
                      operations: stage12PublicationOperations,
                      privateBufferTracker: payloadContext.privateBufferTracker,
                      qvrpChunks,
                      qvrpControlBytes: payloadContext.qvrpControlBytes,
                      qvrpValidation: payloadContext.qvrp,
                      signal,
                    })
                  ),
                  dek: authenticatedDek,
                  digestProvider,
                  expectedPayloadRef: context.payloadRef,
                  expectedRepresentationReference:
                    context.representationManifestRef,
                  operations: payloadOperations,
                  parsedPayload,
                  signal,
                  testOnlyWorkCounter: testOnlyPayloadWorkCounter,
                });
              }
              return await withExploratoryV3TwoPassAuthenticatedPayloadSpool({
                consume: async (qvrpSpool, payloadContext) => {
                  let qvrpSourceBinding;
                  let representationBytes;
                  try {
                    representationBytes = payloadContext.validatedManifestBytes;
                    qvrpSourceBinding =
                      payloadContext.validatedQvrpSpoolSourceBindingSha3_512;
                    const originalCommit = stage12PublicationOperations.commit;
                    const publicationOperations = Object.freeze({
                      ...stage12PublicationOperations,
                      commit: async (commitContext) => {
                        if (await cleanupBeforeCommit() !== true) return false;
                        if (await cleanupSourceBackedCapsules(stage10) !== true) return false;
                        checkV3M2Cancellation(signal);
                        return originalCommit(commitContext);
                      },
                    });
                    return await publishExploratoryV3ValidatedQvrpSpool({
                      authorizePublication: (releaseContext) => (
                        authorizePlaintextRelease(Object.freeze({
                          ...releaseContext,
                          anchoredCohortRef: stage10.anchoredCohortRef,
                          anchoredStateRef: stage10.anchoredStateRef,
                          stateOrigin: stage10.stateOrigin,
                          distributionOrigin: stage10.distributionOrigin,
                          disclosureFloorEvaluated: true,
                          payloadAuthenticated: true,
                          stage11Complete: true,
                        }))
                      ),
                      digestProvider,
                      expectedManifestBytes: representationBytes,
                      expectedRepresentationReference:
                        context.representationManifestRef,
                      expectedSourceBindingSha3_512: qvrpSourceBinding,
                      expectedSpoolPurpose: V3_PAYLOAD_QVRP_SPOOL_PURPOSE,
                      operations: publicationOperations,
                      signal,
                      spool: qvrpSpool,
                    });
                  } finally {
                    qvrpSourceBinding?.fill(0);
                    representationBytes?.fill(0);
                  }
                },
                dek: authenticatedDek,
                digestProvider,
                expectedPayloadRef: context.payloadRef,
                operations: payloadOperations,
                parsedPayload,
                signal,
                testOnlyWorkCounter: testOnlyPayloadWorkCounter,
                transactionalSpoolOperations,
              });
            } catch (error) { mapPayload(error); }
            finally { authenticatedDek.fill(0); }
          } finally { recoverySecret?.fill(0); }
        },
        expectedSourceBindingSha3_512: sourceBinding,
        expectedSpoolPurpose: V3_STAGE11_QVPL_SPOOL_PURPOSE,
        signal,
        spool,
      }),
      largeAdmission,
      ...(maximumRsWorkUnits === undefined ? {} : { maximumRsWorkUnits }),
      operations: tentativeOutputOperations,
      signal,
      testOnlyWorkCounter: testOnlyRsWorkCounter,
    });
  } finally { sourceBinding.fill(0); }
}

export async function reconstructExploratoryV3ArchiveToTransactionalPublication(options) {
  let sealedOrigin = false;
  try {
    sealedOrigin = STAGE10_RESULTS.has(options?.stage10)
      && Array.from(options.stage10.eligibleCapsules).some(
        (capsule) => capsule.carrierKind === 'qvcs',
      );
  } catch { /* the ordinary input validator owns malformed stage-10 inputs */ }
  try {
    try {
      return await reconstructExploratoryV3ArchiveToTransactionalPublicationInternal(options);
    } catch (error) {
      if (!sealedOrigin) throw error;
      if (options?.signal?.aborted === true) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      if (error instanceof V3M2Error && [
        V3_M2_ERROR_CODES.CANCELLED,
        V3_M2_ERROR_CODES.POLICY_INELIGIBLE,
        V3_M2_ERROR_CODES.RESOURCE_LIMIT,
      ].includes(error.code)) throw error;
      failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
    }
  } finally {
    try { await cleanupSourceBackedCapsules(options?.stage10); } catch {
      if (sealedOrigin) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  }
}
