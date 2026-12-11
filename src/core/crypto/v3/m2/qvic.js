import { sourceRecoveryLimits } from './recovery-resource-limits.js';
import { V3_DISCLOSURE_PROFILE_IDS } from '../disclosure/profiles.js';
import { V3_INVENTORY_DESCRIPTOR_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID, V3_PERSONAL_MAXIMUM_CAPSULES, V3_PINNED_TRANSPARENT_PROFILES,
  V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID } from '../archive-objects/archive-state.js';
import { fromHex, timingSafeEqual } from '../../bytes.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  V3DigestProfileError,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  validateV3TypedReference,
} from '../digest-profile.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import {
  V3_DECODER_ERROR_CODES,
  V3DecoderError,
} from '../format/errors.js';
import {
  assertV3ClosedObject,
  decodeV3CanonicalJson,
} from '../format/canonical-json.js';
import {
  V3_COHORT_MERKLE_ERROR_CODES,
  V3_COHORT_MERKLE_MAXIMUM_SIBLINGS,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
  V3CohortMerkleError,
  hashExploratoryV3CohortMerkleLeaf,
  rootExploratoryV3CohortMerkleFromLeafHashes,
  verifyExploratoryV3CohortMerkleProof,
} from '../qcont/cohort-merkle.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_QVCL_LOCAL_MAXIMUM_BYTES,
  V3_QVCL_WIRE_MAXIMUM_BYTES,
  disposeExploratoryV3Qvcl,
  readExploratoryV3Qvcl,
  verifyExploratoryV3ParsedQvcl,
} from './qvcl.js';
import {
  V3_QVFR_HEADER_BYTES,
  V3_QVFR_PROFILE_ID,
  V3_QVFR_WIRE_MAXIMUM_BYTES,
  admitExploratoryV3AuthenticatedQvfrSource,
  isExploratoryV3EncodedFragmentSource,
  disposeExploratoryV3Qvfr,
  readExploratoryV3Qvfr,
  readExploratoryV3QvfrSource,
} from './qvfr.js';
import {
  V3_QVSH_BYTES,
  V3_QVSH_PROFILE_ID,
  disposeExploratoryV3Qvsh,
  readExploratoryV3Qvsh,
} from './qvsh.js';
import {
  V3_BYTE_SOURCE_READ_MAXIMUM_BYTES,
  defineExploratoryV3ImmutableByteSource,
  isExploratoryV3SeekableImmutableByteSource,
  isExploratoryV3StableSnapshotByteSource,
  withExploratoryV3PrefixedByteSource,
  readExploratoryV3ByteSource,
  sliceExploratoryV3ImmutableByteSource,
} from './byte-source.js';

export const V3_QVIC_HEADER_BYTES = 32;
export const V3_QVIC_DESCRIPTOR_MAXIMUM_BYTES = 1_048_544;
export const V3_QVIC_CONTROL_REGION_MAXIMUM_BYTES = 1_048_576;
export const V3_QVIC_WIRE_MAXIMUM_BYTES = 8_659_898_429n;
export const V3_QVIC_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x49, 0x43]);
const DESCRIPTOR_FIELDS = Object.freeze([
  'capsuleIndex', 'closureRef', 'cohortRef', 'fragmentProfileId', 'merkleLeaf',
  'merkleProofHex', 'packageSnapshotRef', 'profileId', 'recoveryRouteRef', 'schema',
  'shareProfileId', 'version',
]);
const LEAF_FIELDS = Object.freeze([
  'capsuleIndex', 'distributionNonce', 'fragmentDigest', 'fragmentIndex',
  'fragmentLength', 'holderKind', 'leafProfileId', 'participantAuthenticationKeyRef',
  'participantId', 'participantSetRef', 'shareCoordinate', 'shareDigest', 'shareLength',
  'stateRef',
]);
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;
const LOWER_HEX_PROOF = /^(?:[0-9a-f]{2})+$/;
const VERIFIED_CAPSULES = new WeakSet();
const PARSED_CAPSULES = new WeakMap();
const STREAMED_CONTROLS = new WeakMap();
const STREAMED_VERIFIED_CONTROLS = new WeakMap();
const STREAMED_VERIFIED_SHARES = new WeakMap();
const TEST_ONLY_CLEANUP_COUNTERS = new WeakMap();

function setTestOnlyCounter(counter, field, value) {
  if (counter === undefined) return;
  try { counter[field] = value; } catch { /* diagnostic only */ }
}

function incrementTestOnlyCounter(counter, field) {
  if (counter === undefined) return;
  let value = 1;
  try { value = (counter[field] ?? 0) + 1; } catch { /* diagnostic only */ }
  setTestOnlyCounter(counter, field, value);
}

function writeUint(output, offset, width, value) {
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  if (width === 2) view.setUint16(offset, value, false);
  else if (width === 4) view.setUint32(offset, value, false);
  else view.setBigUint64(offset, BigInt(value), false);
}

// The encoded length of an inner capsule, so that a creator can size every sibling's carrier before writing any.
export function exploratoryV3QvicEncodedLength({ closureLength, descriptorLength, fragmentLength }) {
  return V3_QVIC_HEADER_BYTES + descriptorLength + V3_QVSH_BYTES + closureLength + fragmentLength;
}

function writeQvicHeader(output, descriptorLength, closureLength, fragmentLength) {
  output.set(MAGIC);
  writeUint(output, 4, 2, 3);
  writeUint(output, 8, 4, descriptorLength);
  writeUint(output, 12, 2, V3_QVSH_BYTES);
  writeUint(output, 16, 8, closureLength);
  writeUint(output, 24, 8, fragmentLength);
}

export async function withExploratoryV3QvicCreationSource({ descriptorBytes, closureCarrierBytes, shareBytes,
  fragmentSource, carrierKind, participantBinding = null, digestProvider, signal }, consume) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(descriptorBytes);
  requireUnsharedBytes(closureCarrierBytes);
  requireUnsharedBytes(shareBytes, V3_QVSH_BYTES);
  if (typeof consume !== 'function' || (!isExploratoryV3EncodedFragmentSource(fragmentSource)
    && !isExploratoryV3StableSnapshotByteSource(fragmentSource, digestProvider))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const controlLength = V3_QVIC_HEADER_BYTES + descriptorBytes.length + shareBytes.length + closureCarrierBytes.length;
  if (controlLength > V3_BYTE_SOURCE_READ_MAXIMUM_BYTES || !descriptorBytes.length || !closureCarrierBytes.length
    || fragmentSource.byteLength < BigInt(V3_QVFR_HEADER_BYTES)
    || BigInt(controlLength) + fragmentSource.byteLength > BigInt(sourceRecoveryLimits('large').carrier)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const prefix = new Uint8Array(controlLength);
  try {
    writeQvicHeader(prefix, descriptorBytes.length, closureCarrierBytes.length, fragmentSource.byteLength);
    prefix.set(descriptorBytes, V3_QVIC_HEADER_BYTES);
    prefix.set(shareBytes, V3_QVIC_HEADER_BYTES + descriptorBytes.length);
    prefix.set(closureCarrierBytes, V3_QVIC_HEADER_BYTES + descriptorBytes.length + shareBytes.length);
    return await withExploratoryV3PrefixedByteSource({ prefix, source: fragmentSource, signal }, async inner => {
      const checked = await verifyExploratoryV3QvicSource({ source: inner, resourceProfile: 'large', carrierKind,
        digestProvider, participantBinding, signal });
      try { return await consume(inner); } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: checked }); }
    });
  } finally { prefix.fill(0); }
}

export async function writeExploratoryV3Qvic({
  carrierKind = 'qvct',
  closureCarrierBytes: closureInput,
  descriptorBytes: descriptorInput,
  digestProvider,
  fragmentBytes: fragmentInput,
  participantBinding = null,
  shareBytes: shareInput,
  signal,
}) {
  checkV3M2Cancellation(signal);
  const descriptorBytes = requireUnsharedBytes(descriptorInput);
  const shareBytes = requireUnsharedBytes(shareInput, V3_QVSH_BYTES);
  const closureCarrierBytes = requireUnsharedBytes(closureInput);
  const fragmentBytes = requireUnsharedBytes(fragmentInput);
  let output;
  try {
    const total = exploratoryV3QvicEncodedLength({ closureLength: closureCarrierBytes.byteLength,
      descriptorLength: descriptorBytes.byteLength, fragmentLength: fragmentBytes.byteLength });
    if (descriptorBytes.byteLength < 1
      || descriptorBytes.byteLength > V3_QVIC_DESCRIPTOR_MAXIMUM_BYTES
      || V3_QVIC_HEADER_BYTES + descriptorBytes.byteLength
        > V3_QVIC_CONTROL_REGION_MAXIMUM_BYTES
      || BigInt(closureCarrierBytes.byteLength) > BigInt(V3_QVCL_WIRE_MAXIMUM_BYTES)
      || BigInt(fragmentBytes.byteLength) > V3_QVFR_WIRE_MAXIMUM_BYTES
      || BigInt(total) > V3_QVIC_WIRE_MAXIMUM_BYTES
      || total > V3_QVIC_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    output = new Uint8Array(total);
    writeQvicHeader(output, descriptorBytes.length, closureCarrierBytes.length, fragmentBytes.length);
    let offset = V3_QVIC_HEADER_BYTES;
    for (const value of [descriptorBytes, shareBytes, closureCarrierBytes, fragmentBytes]) {
      output.set(value, offset);
      offset += value.byteLength;
    }
    const verified = await verifyExploratoryV3Qvic({
      bytes: output,
      carrierKind,
      digestProvider,
      participantBinding,
      signal,
    });
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
      dispose() {
        output.fill(0);
        if (isExploratoryV3VerifiedQvic(verified)) {
          disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified });
        }
      },
      capsuleIndex: verified.capsule.descriptor.capsuleIndex,
      selfChecked: true,
      verified,
    });
  } catch (error) {
    output?.fill(0);
    throw error;
  }
}

// Counting identity of an authenticated inner capsule, never of its carrier: cohort, position and the share and
// fragment commitments, all bound to the pinned cohort's Merkle leaf by verification. Two carriers of one
// capsule, however sealed, have one identity; a different capsule never shares it.
export function exploratoryV3VerifiedQvicIdentity(verifiedCapsule) {
  if (!isExploratoryV3VerifiedQvic(verifiedCapsule)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const { descriptor, fragment, share } = verifiedCapsule.capsule;
  return [descriptor.cohortRef.digestValue, descriptor.capsuleIndex, share.shareCommitment.digestValue,
    fragment.fragmentReference.digestValue].join(':');
}

export function isExploratoryV3VerifiedQvic(value) {
  return value !== null && typeof value === 'object' && VERIFIED_CAPSULES.has(value);
}

function typedReference(value, objectType) {
  try {
    const normalized = validateV3TypedReference(value);
    if (normalized.objectType !== objectType) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    return normalized;
  } catch (error) {
    if (error instanceof V3DigestProfileError
      && error.code === V3_DIGEST_ERROR_CODES.INVALID_REFERENCE) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
}

function parseLeaf(leaf, capsuleIndex) {
  try { assertV3ClosedObject(leaf, { required: LEAF_FIELDS }); } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (leaf.leafProfileId !== V3_COHORT_MERKLE_TREE_PROFILE_ID
    || leaf.capsuleIndex !== capsuleIndex
    || leaf.fragmentIndex !== capsuleIndex
    || leaf.shareCoordinate !== capsuleIndex + 1
    || leaf.shareLength !== V3_QVSH_BYTES
    || !Number.isSafeInteger(leaf.fragmentLength)
    || leaf.fragmentLength < 4_132
    || BigInt(leaf.fragmentLength) > V3_QVFR_WIRE_MAXIMUM_BYTES
    || typeof leaf.distributionNonce !== 'string'
    || !LOWER_HEX_32.test(leaf.distributionNonce)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  typedReference(leaf.stateRef, 'archive-state');
  typedReference(leaf.shareDigest, 'recovery-share');
  typedReference(leaf.fragmentDigest, 'payload-fragment');
  if (leaf.holderKind === 'personal') {
    if (leaf.participantSetRef !== null
      || leaf.participantId !== null
      || leaf.participantAuthenticationKeyRef !== null) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
  } else if (leaf.holderKind === 'participant') {
    typedReference(leaf.participantSetRef, 'participant-set');
    typedReference(leaf.participantAuthenticationKeyRef, 'public-key');
    if (typeof leaf.participantId !== 'string' || !LOWER_HEX_32.test(leaf.participantId)) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
  } else failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return leaf;
}

function parseDescriptor(bytes) {
  let decoded;
  try {
    decoded = decodeV3CanonicalJson(bytes, {
      // Only the inventory list is an array; the personal maximum bounds it.
      maximumArrayItems: V3_PERSONAL_MAXIMUM_CAPSULES,
      maximumBytes: V3_QVIC_DESCRIPTOR_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: LEAF_FIELDS.length,
      maximumStringUtf8Bytes: 1_026,
    });
    assertV3ClosedObject(decoded.value, { required: decoded.value?.profileId === V3_INVENTORY_DESCRIPTOR_PROFILE_ID
      ? [...DESCRIPTOR_FIELDS, 'cohortLeafHashesHex'] : DESCRIPTOR_FIELDS });
  } catch (error) {
    if (error instanceof V3DecoderError) {
      failV3M2(error.code === V3_DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    if (error instanceof TypeError) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    throw error;
  }
  const descriptor = decoded.value;
  if (descriptor.schema !== 'quantum-vault-inner-capsule-descriptor/v3'
    || descriptor.version !== 3
    || !['QV-INNER-CAPSULE-v1', 'QV-PERSONAL-RESHARED-CAPSULE-v1', V3_INVENTORY_DESCRIPTOR_PROFILE_ID].includes(descriptor.profileId)
    || descriptor.shareProfileId !== V3_QVSH_PROFILE_ID
    || descriptor.fragmentProfileId !== V3_QVFR_PROFILE_ID
    || !Number.isSafeInteger(descriptor.capsuleIndex)
    || descriptor.capsuleIndex < 0
    || descriptor.capsuleIndex > 254) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  typedReference(descriptor.closureRef, 'recovery-closure');
  typedReference(descriptor.packageSnapshotRef, 'archive-package-snapshot');
  typedReference(descriptor.cohortRef, 'custody-cohort');
  typedReference(descriptor.recoveryRouteRef, 'recovery-route');
  parseLeaf(descriptor.merkleLeaf, descriptor.capsuleIndex);
  if (descriptor.profileId === V3_INVENTORY_DESCRIPTOR_PROFILE_ID && (!Array.isArray(descriptor.cohortLeafHashesHex)
    || descriptor.cohortLeafHashesHex.length < 3
    || descriptor.cohortLeafHashesHex.some((hash) => typeof hash !== 'string' || !/^[0-9a-f]{128}$/u.test(hash)))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (typeof descriptor.merkleProofHex !== 'string'
    || !LOWER_HEX_PROOF.test(descriptor.merkleProofHex)
    || descriptor.merkleProofHex.length > 1_026) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const proof = fromHex(descriptor.merkleProofHex);
  const siblingCount = proof[0];
  if (siblingCount > V3_COHORT_MERKLE_MAXIMUM_SIBLINGS
    || proof.byteLength !== 1 + (64 * siblingCount)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({ canonicalBytes: Uint8Array.from(decoded.canonicalBytes), proof, value: descriptor });
}

function parseHeader(bytes, {
  enforceLocalMaximum = true,
  totalBytes = BigInt(bytes.byteLength),
} = {}) {
  if (bytes.byteLength < V3_QVIC_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const descriptorLength = view.getUint32(8, false);
  const shareLength = view.getUint16(12, false);
  const closureCarrierLength = view.getBigUint64(16, false);
  const fragmentLength = view.getBigUint64(24, false);
  const total = BigInt(V3_QVIC_HEADER_BYTES) + BigInt(descriptorLength)
    + BigInt(shareLength) + closureCarrierLength + fragmentLength;
  if (descriptorLength > V3_QVIC_DESCRIPTOR_MAXIMUM_BYTES
    || V3_QVIC_HEADER_BYTES + descriptorLength > V3_QVIC_CONTROL_REGION_MAXIMUM_BYTES
    || closureCarrierLength > BigInt(V3_QVCL_WIRE_MAXIMUM_BYTES)
    || fragmentLength > V3_QVFR_WIRE_MAXIMUM_BYTES
    || total > V3_QVIC_WIRE_MAXIMUM_BYTES
    || (enforceLocalMaximum && totalBytes > BigInt(V3_QVIC_LOCAL_MAXIMUM_BYTES))) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 3
    || view.getUint16(6, false) !== 0
    || descriptorLength === 0
    || shareLength !== V3_QVSH_BYTES
    || view.getUint16(14, false) !== 0
    || total !== totalBytes) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({
    closureCarrierLength: Number(closureCarrierLength),
    descriptorLength,
    fragmentLength: Number(fragmentLength),
  });
}

// Only a directly observed public header or policy refusal may be attributed
// to an individual source. Nested digest, storage and Merkle errors can share
// its public error code and must still abort the complete selection.
const PUBLIC_SOURCE_REFUSALS = new WeakSet();
export function isExploratoryV3PublicQvicSourceRefusal(error) {
  return PUBLIC_SOURCE_REFUSALS.has(error);
}

async function readSourceRange({ length, offset, signal, source }) {
  if (!Number.isSafeInteger(length) || length < 1) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const output = new Uint8Array(length);
  let copied = 0;
  try {
    while (copied < length) {
      const take = Math.min(length - copied, V3_BYTE_SOURCE_READ_MAXIMUM_BYTES);
      const chunk = await readExploratoryV3ByteSource({
        length: take,
        offset: offset + BigInt(copied),
        signal,
        source,
      });
      try { output.set(chunk, copied); } finally { chunk.fill(0); }
      copied += take;
    }
    return output;
  } catch (error) {
    output.fill(0);
    throw error;
  }
}

export async function readExploratoryV3Qvic({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const header = parseHeader(bytes);
  let offset = V3_QVIC_HEADER_BYTES;
  const descriptorBytes = Uint8Array.from(bytes.subarray(offset, offset + header.descriptorLength));
  let closureCarrier;
  let descriptor;
  let fragment;
  let retainedClosure;
  let share;
  try {
    offset += header.descriptorLength;
    descriptor = parseDescriptor(descriptorBytes);
    const shareBytes = bytes.subarray(offset, offset + V3_QVSH_BYTES);
    offset += V3_QVSH_BYTES;
    const closureBytes = bytes.subarray(offset, offset + header.closureCarrierLength);
    offset += header.closureCarrierLength;
    const fragmentBytes = bytes.subarray(offset, offset + header.fragmentLength);
    checkV3M2Cancellation(signal);
    retainedClosure = Uint8Array.from(closureBytes);
    closureCarrier = readExploratoryV3Qvcl({
      bytes: retainedClosure, digestProvider, signal,
    });
    fragment = await readExploratoryV3Qvfr({ bytes: fragmentBytes, digestProvider, signal });
    checkV3M2Cancellation(signal);
    // Parse the secret-bearing share last so no later structural failure retains it.
    share = readExploratoryV3Qvsh({ bytes: shareBytes, digestProvider, signal });
    const result = disabledV3M2Result({
      closureCarrier,
      get closureCarrierBytes() { return Uint8Array.from(retainedClosure); },
      descriptor: descriptor.value,
      get descriptorBytes() { return Uint8Array.from(descriptor.canonicalBytes); },
      fragment,
      get merkleProof() { return Uint8Array.from(descriptor.proof); },
      orderedJoinsEvaluated: false,
      share,
      standaloneFramingValidated: true,
    });
    PARSED_CAPSULES.set(result, Object.freeze({
      closureCarrierBytes: retainedClosure,
      descriptor,
    }));
    return result;
  } catch (error) {
    cleanupPartialParsedQvic({ closureCarrier, descriptor, fragment, retainedClosure, share });
    throw error;
  } finally { descriptorBytes.fill(0); }
}

export async function readExploratoryV3QvicSource({ source, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(V3_QVIC_HEADER_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVIC_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const headerBytes = await readExploratoryV3ByteSource({
    length: V3_QVIC_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  let closureBytes;
  let closureCarrier;
  let descriptor;
  let descriptorBytes;
  let fragment;
  let retainedClosure;
  let share;
  let shareBytes;
  try {
    let header;
    try {
      header = parseHeader(headerBytes, { enforceLocalMaximum: false, totalBytes: source.byteLength });
      if (header.closureCarrierLength > V3_QVCL_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    } catch (error) {
      if (error instanceof V3M2Error) PUBLIC_SOURCE_REFUSALS.add(error);
      throw error;
    }
    let offset = BigInt(V3_QVIC_HEADER_BYTES);
    descriptorBytes = await readSourceRange({
      length: header.descriptorLength, offset, signal, source,
    });
    offset += BigInt(header.descriptorLength);
    descriptor = parseDescriptor(descriptorBytes);
    const shareOffset = offset;
    offset += BigInt(V3_QVSH_BYTES);
    closureBytes = await readSourceRange({
      length: header.closureCarrierLength, offset, signal, source,
    });
    offset += BigInt(header.closureCarrierLength);
    retainedClosure = Uint8Array.from(closureBytes);
    closureCarrier = readExploratoryV3Qvcl({
      bytes: retainedClosure, digestProvider, signal,
    });
    const fragmentSource = sliceExploratoryV3ImmutableByteSource({
      byteLength: BigInt(header.fragmentLength),
      offset,
      source,
    });
    fragment = await readExploratoryV3QvfrSource({
      source: fragmentSource,
      digestProvider,
      signal,
    });
    checkV3M2Cancellation(signal);
    // The share is read and parsed only after every public/control and QVFR check.
    shareBytes = await readSourceRange({
      length: V3_QVSH_BYTES, offset: shareOffset, signal, source,
    });
    share = readExploratoryV3Qvsh({ bytes: shareBytes, digestProvider, signal });
    const result = disabledV3M2Result({
      closureCarrier,
      get closureCarrierBytes() { return Uint8Array.from(retainedClosure); },
      descriptor: descriptor.value,
      get descriptorBytes() { return Uint8Array.from(descriptor.canonicalBytes); },
      fragment,
      get merkleProof() { return Uint8Array.from(descriptor.proof); },
      orderedJoinsEvaluated: false,
      share,
      sourceNative: true,
      standaloneFramingValidated: true,
    });
    PARSED_CAPSULES.set(result, Object.freeze({
      closureCarrierBytes: retainedClosure,
      descriptor,
    }));
    return result;
  } catch (error) {
    cleanupPartialParsedQvic({ closureCarrier, descriptor, fragment, retainedClosure, share });
    throw error;
  } finally {
    headerBytes.fill(0);
    closureBytes?.fill(0);
    descriptorBytes?.fill(0);
    shareBytes?.fill(0);
  }
}

export function createExploratoryV3QvicStreamRouter({
  digestProvider,
  innerCapsuleLength,
  reportFragmentShape,
  routeFragment,
  signal,
}) {
  checkV3M2Cancellation(signal);
  if (!Number.isSafeInteger(innerCapsuleLength)
    || innerCapsuleLength < V3_QVIC_HEADER_BYTES
    || BigInt(innerCapsuleLength) > V3_QVIC_WIRE_MAXIMUM_BYTES
    || (reportFragmentShape !== undefined && typeof reportFragmentShape !== 'function')
    || typeof routeFragment !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const headerBytes = new Uint8Array(V3_QVIC_HEADER_BYTES);
  let closureBytes;
  let descriptorBytes;
  let finalized = false;
  let fragmentHeader;
  let fragmentHeaderReceived = 0;
  let fragmentRouted = 0;
  let fragmentShape;
  let header;
  let offset = 0;
  let shareBytes;

  async function route(bytes, fragmentOffset) {
    const routed = Uint8Array.from(bytes);
    try {
      if (await routeFragment(routed, Object.freeze({
        fragmentLength: header.fragmentLength,
        fragmentShape,
        offset: fragmentOffset,
      })) !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      checkV3M2Cancellation(signal);
      fragmentRouted += routed.byteLength;
    } finally { routed.fill(0); }
  }

  async function admitFragmentHeader() {
    const headerSource = defineExploratoryV3ImmutableByteSource({
      byteLength: BigInt(header.fragmentLength),
      read: ({ length, offset: readOffset }) => {
        if (readOffset !== 0n || length !== V3_QVFR_HEADER_BYTES) {
          failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        }
        return Uint8Array.from(fragmentHeader);
      },
    });
    const parsed = await readExploratoryV3QvfrSource({ source: headerSource, signal });
    fragmentShape = Object.freeze({
      blockCount: parsed.blockCount,
      fragmentCount: parsed.fragmentCount,
      fragmentIndex: parsed.fragmentIndex,
      originalLength: parsed.originalLength,
      recoveryCount: parsed.recoveryCount,
      totalBytes: parsed.totalBytes,
    });
    if (reportFragmentShape !== undefined
      && await reportFragmentShape(fragmentShape) !== true) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    await route(fragmentHeader, 0);
  }

  async function push(chunk) {
    checkV3M2Cancellation(signal);
    if (finalized) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    requireUnsharedBytes(chunk);
    if (chunk.byteLength < 1
      || chunk.byteLength > V3_BYTE_SOURCE_READ_MAXIMUM_BYTES
      || chunk.byteLength > innerCapsuleLength - offset) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    let cursor = 0;
    while (cursor < chunk.byteLength) {
      checkV3M2Cancellation(signal);
      if (offset < V3_QVIC_HEADER_BYTES) {
        const take = Math.min(
          chunk.byteLength - cursor, V3_QVIC_HEADER_BYTES - offset,
        );
        headerBytes.set(chunk.subarray(cursor, cursor + take), offset);
        cursor += take;
        offset += take;
        if (offset === V3_QVIC_HEADER_BYTES) {
          header = parseHeader(headerBytes, {
            enforceLocalMaximum: false,
            totalBytes: BigInt(innerCapsuleLength),
          });
          if (header.closureCarrierLength > V3_QVCL_LOCAL_MAXIMUM_BYTES) {
            failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
          }
          descriptorBytes = new Uint8Array(header.descriptorLength);
          shareBytes = new Uint8Array(V3_QVSH_BYTES);
          closureBytes = new Uint8Array(header.closureCarrierLength);
          fragmentHeader = new Uint8Array(V3_QVFR_HEADER_BYTES);
        }
        continue;
      }
      const descriptorStart = V3_QVIC_HEADER_BYTES;
      const shareStart = descriptorStart + header.descriptorLength;
      const closureStart = shareStart + V3_QVSH_BYTES;
      const fragmentStart = closureStart + header.closureCarrierLength;
      let take;
      if (offset < shareStart) {
        take = Math.min(chunk.byteLength - cursor, shareStart - offset);
        descriptorBytes.set(chunk.subarray(cursor, cursor + take), offset - descriptorStart);
      } else if (offset < closureStart) {
        take = Math.min(chunk.byteLength - cursor, closureStart - offset);
        shareBytes.set(chunk.subarray(cursor, cursor + take), offset - shareStart);
      } else if (offset < fragmentStart) {
        take = Math.min(chunk.byteLength - cursor, fragmentStart - offset);
        closureBytes.set(chunk.subarray(cursor, cursor + take), offset - closureStart);
      } else {
        const fragmentOffset = offset - fragmentStart;
        if (fragmentHeaderReceived < V3_QVFR_HEADER_BYTES) {
          take = Math.min(
            chunk.byteLength - cursor,
            V3_QVFR_HEADER_BYTES - fragmentHeaderReceived,
          );
          fragmentHeader.set(
            chunk.subarray(cursor, cursor + take), fragmentHeaderReceived,
          );
          fragmentHeaderReceived += take;
          cursor += take;
          offset += take;
          if (fragmentHeaderReceived === V3_QVFR_HEADER_BYTES) {
            await admitFragmentHeader();
          }
          continue;
        }
        take = chunk.byteLength - cursor;
        await route(chunk.subarray(cursor, cursor + take), fragmentOffset);
      }
      cursor += take;
      offset += take;
    }
    return true;
  }

  async function finish() {
    checkV3M2Cancellation(signal);
    if (finalized
      || header === undefined
      || fragmentShape === undefined
      || fragmentHeaderReceived !== V3_QVFR_HEADER_BYTES
      || fragmentRouted !== header.fragmentLength
      || offset !== innerCapsuleLength) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    finalized = true;
    const descriptor = parseDescriptor(descriptorBytes);
    const closureCarrier = readExploratoryV3Qvcl({ bytes: closureBytes, digestProvider, signal });
    // The secret-bearing share is parsed after all public/control framing.
    const share = readExploratoryV3Qvsh({ bytes: shareBytes, digestProvider, signal });
    const retained = Object.freeze({
      closureBytes: Uint8Array.from(closureBytes),
      closureCarrier,
      descriptor,
      fragmentHeader: Uint8Array.from(fragmentHeader),
      fragmentShape,
      headerBytes: Uint8Array.from(headerBytes),
      share,
      shareBytes: Uint8Array.from(shareBytes),
    });
    const control = disabledV3M2Result({
      blockCount: fragmentShape.blockCount,
      fragmentCount: fragmentShape.fragmentCount,
      fragmentIndex: fragmentShape.fragmentIndex,
      fragmentLength: header.fragmentLength,
      innerCapsuleLength,
      originalLength: fragmentShape.originalLength,
      recoveryCount: fragmentShape.recoveryCount,
      sourceNative: true,
      streamedControlValidated: true,
    });
    STREAMED_CONTROLS.set(control, retained);
    headerBytes.fill(0);
    closureBytes.fill(0);
    descriptorBytes.fill(0);
    fragmentHeader.fill(0);
    shareBytes.fill(0);
    return control;
  }

  function rollback() {
    finalized = true;
    headerBytes.fill(0);
    closureBytes?.fill(0);
    descriptorBytes?.fill(0);
    fragmentHeader?.fill(0);
    shareBytes?.fill(0);
  }

  return Object.freeze({ finish, push, rollback });
}

export function disposeExploratoryV3QvicStreamedControl({ control, verifiedCapsule }) {
  const retained = STREAMED_CONTROLS.get(control);
  if (!retained) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let cleanupError;
  if (verifiedCapsule !== undefined) {
    if (STREAMED_VERIFIED_SHARES.get(verifiedCapsule) !== retained.share) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    try {
      disposeExploratoryV3Qvfr({ fragment: verifiedCapsule.capsule.fragment });
    } catch (error) { cleanupError = error; }
    VERIFIED_CAPSULES.delete(verifiedCapsule);
  } else {
    try { disposeExploratoryV3Qvsh({ share: retained.share }); } catch (error) {
      cleanupError = error;
    }
  }
  if (verifiedCapsule === undefined) {
    try { disposeExploratoryV3Qvcl({ qvcl: retained.closureCarrier }); } catch (error) {
      cleanupError ??= error;
    }
  }
  retained.closureBytes.fill(0);
  retained.descriptor.canonicalBytes.fill(0);
  retained.descriptor.proof.fill(0);
  retained.fragmentHeader.fill(0);
  retained.headerBytes.fill(0);
  // The parsed share remains reachable from the verified capsule until recovery;
  // this duplicate wire buffer is no longer needed after streamed verification.
  retained.shareBytes.fill(0);
  STREAMED_CONTROLS.delete(control);
  if (cleanupError) throw cleanupError;
  return true;
}

export function disposeExploratoryV3QvicStreamedShare({ verifiedCapsule }) {
  const share = STREAMED_VERIFIED_SHARES.get(verifiedCapsule);
  const retained = STREAMED_VERIFIED_CONTROLS.get(verifiedCapsule);
  if (!share || !retained) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let cleanupError;
  try { disposeExploratoryV3Qvsh({ share }); } catch (error) { cleanupError = error; }
  try { disposeExploratoryV3Qvcl({ qvcl: retained.closureCarrier }); } catch (error) {
    cleanupError ??= error;
  }
  STREAMED_VERIFIED_SHARES.delete(verifiedCapsule);
  STREAMED_VERIFIED_CONTROLS.delete(verifiedCapsule);
  VERIFIED_CAPSULES.delete(verifiedCapsule);
  if (cleanupError) throw cleanupError;
  return true;
}

function cleanupPartialParsedQvic({
  closureCarrier, descriptor, fragment, retainedClosure, share,
}) {
  let cleanupError;
  for (const [value, cleanup] of [
    [share, () => disposeExploratoryV3Qvsh({ share })],
    [fragment, () => disposeExploratoryV3Qvfr({ fragment })],
    [closureCarrier, () => disposeExploratoryV3Qvcl({ qvcl: closureCarrier })],
  ]) {
    if (value === undefined) continue;
    try { cleanup(); } catch (error) { cleanupError ??= error; }
  }
  retainedClosure?.fill(0);
  descriptor?.canonicalBytes?.fill(0);
  descriptor?.proof?.fill(0);
  if (cleanupError) throw cleanupError;
}

function disposeParsedQvic(capsule) {
  const retained = PARSED_CAPSULES.get(capsule);
  if (!retained) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const testOnlyCleanupCounter = TEST_ONLY_CLEANUP_COUNTERS.get(capsule);
  try {
    cleanupPartialParsedQvic({
      closureCarrier: capsule.closureCarrier,
      descriptor: retained.descriptor,
      fragment: capsule.fragment,
      retainedClosure: retained.closureCarrierBytes,
      share: capsule.share,
    });
  } finally {
    incrementTestOnlyCounter(testOnlyCleanupCounter, 'qvclDisposalCount');
    const copies = [];
    try {
      const closureBytes = capsule.closureCarrier.closureBytes;
      const snapshotBytes = capsule.closureCarrier.snapshotBytes;
      const recordBytes = capsule.closureCarrier.records.map((record) => record.bytes);
      const retainedClosureBytes = capsule.closureCarrierBytes;
      copies.push(closureBytes, snapshotBytes, retainedClosureBytes, ...recordBytes);
      setTestOnlyCounter(testOnlyCleanupCounter, 'qvclRawClosureWiped',
        closureBytes.every((byte) => byte === 0));
      setTestOnlyCounter(testOnlyCleanupCounter, 'qvclRawSnapshotWiped',
        snapshotBytes.every((byte) => byte === 0));
      setTestOnlyCounter(testOnlyCleanupCounter, 'qvclRawRecordsWiped',
        recordBytes.every((bytes) => bytes.every((byte) => byte === 0)));
      setTestOnlyCounter(testOnlyCleanupCounter, 'qvicRetainedClosureWiped',
        retainedClosureBytes.every((byte) => byte === 0));
    } catch { /* diagnostic only */ } finally {
      for (const copy of copies) copy.fill(0);
    }
    PARSED_CAPSULES.delete(capsule);
    TEST_ONLY_CLEANUP_COUNTERS.delete(capsule);
  }
}

export function disposeExploratoryV3VerifiedQvic({ verifiedCapsule }) {
  if (!VERIFIED_CAPSULES.has(verifiedCapsule)
    || STREAMED_VERIFIED_SHARES.has(verifiedCapsule)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const capsule = verifiedCapsule.capsule;
  try { disposeParsedQvic(capsule); } finally { VERIFIED_CAPSULES.delete(verifiedCapsule); }
  return true;
}

function sameReference(left, right) {
  try { return compareV3TypedReferences(left, right); } catch { return false; }
}

function requireJoin(condition, code = V3_M2_ERROR_CODES.CONTEXT_MISMATCH) {
  if (condition) return;
  const error = new V3M2Error(code);
  // Stage 9, join 12.3 inspects the clear carrier kind and the slot count.
  if (code === V3_M2_ERROR_CODES.POLICY_INELIGIBLE) PUBLIC_SOURCE_REFUSALS.add(error);
  throw error;
}

function recordFor(verifiedClosure, reference) {
  return verifiedClosure.records.find(
    (record) => sameReference(record.reference, reference),
  ) ?? null;
}

function rootMap(closure) {
  return new Map(closure.value.requiredRoots.map((root) => [root.role, root.reference]));
}

function sameFields(left, right, fields) {
  return fields.every((field) => JSON.stringify(left[field]) === JSON.stringify(right[field]));
}

async function verifyParsedQvic({
  capsule,
  carrierKind = 'qvct',
  digestProvider,
  participantBinding = null,
  signal,
}) {
  checkV3M2Cancellation(signal);
  const closure = verifyExploratoryV3ParsedQvcl({
    qvcl: capsule.closureCarrier,
    digestProvider,
    signal,
  });
  const testOnlyCleanupCounter = TEST_ONLY_CLEANUP_COUNTERS.get(capsule);
  incrementTestOnlyCounter(testOnlyCleanupCounter, 'qvclVerificationCount');
  setTestOnlyCounter(testOnlyCleanupCounter, 'qvclReusedParsedObject',
    closure.qvcl === capsule.closureCarrier);
  const trace = [];
  const checked = (order, suborder, condition, code) => {
    checkV3M2Cancellation(signal);
    requireJoin(condition, code);
    trace.push(`${order}.${suborder}`);
  };
  const descriptor = capsule.descriptor;
  const roots = rootMap(closure.qvcl.closure);

  checked(1, 1, sameReference(descriptor.closureRef, closure.qvcl.closure.reference),
    V3_M2_ERROR_CODES.FIXITY_FAILED);
  checked(2, 1, sameReference(
    descriptor.packageSnapshotRef,
    closure.qvcl.snapshot.reference,
  ), V3_M2_ERROR_CODES.FIXITY_FAILED);
  checked(3, 1, JSON.stringify([...roots.keys()]) === JSON.stringify([
    'cohort', 'envelope', 'recovery-route', 'state',
  ]));
  checked(3, 2, JSON.stringify(closure.qvcl.closure.value.requiredRoots)
    === JSON.stringify(closure.qvcl.snapshot.value.criticalRoots));

  const cohortRecord = recordFor(closure, roots.get('cohort'));
  const stateRecord = recordFor(closure, roots.get('state'));
  const routeRecord = recordFor(closure, roots.get('recovery-route'));
  const envelopeRecord = recordFor(closure, roots.get('envelope'));
  checked(4, 1, sameReference(roots.get('cohort'), descriptor.cohortRef)
    && cohortRecord?.reference.objectType === 'custody-cohort');
  const cohort = cohortRecord.value;
  const state = stateRecord?.value;
  const route = routeRecord?.value;
  const envelope = envelopeRecord?.value;
  checked(5, 1, sameReference(roots.get('state'), cohort.stateRef)
    && sameReference(roots.get('state'), descriptor.merkleLeaf.stateRef)
    && stateRecord?.reference.objectType === 'archive-state');
  checked(6, 1, sameReference(roots.get('recovery-route'), descriptor.recoveryRouteRef)
    && sameReference(roots.get('recovery-route'), cohort.recoveryRouteRef)
    && routeRecord?.reference.objectType === 'recovery-route');
  checked(6, 2, route.recoverySecretProfileId === cohort.recoverySecretProfileId);
  checked(7, 1, sameReference(roots.get('envelope'), state.envelopeRef)
    && envelopeRecord?.reference.objectType === 'envelope');
  checked(7, 2, state.cryptoSuiteId === envelope.manifest.cryptoSuiteId);
  checked(8, 1, closure.extractionTrace.some((edge) => (
    sameReference(edge.source, stateRecord.reference)
      && edge.path === '/representationManifestRef'
      && sameReference(edge.target, state.representationManifestRef)
      && edge.target.objectType === 'representation-manifest'
  )));
  checked(9, 1, [
    closure.qvcl.closure.value.archiveId,
    state.archiveId,
    cohort.archiveId,
    route.archiveId,
    envelope.manifest.archiveId,
  ].every((archiveId) => archiveId === state.archiveId));
  checked(10, 1, sameReference(state.payloadRef, envelope.manifest.payloadRef));
  checked(11, 1, state.representationProfileId === 'QV-PRIVATE-REPRESENTATION-v1');

  const matchingSlots = envelope.manifest.slots.filter((slot) => (
    slot.slotKind === 'threshold-recovery'
      && sameReference(slot.recoveryRouteRef, descriptor.recoveryRouteRef)
  ));
  checked(12, 1, matchingSlots.length === 1);
  checked(12, 2, route.thresholdSlotSuiteId === matchingSlots[0].slotSuiteId);
  const reshared = descriptor.profileId === 'QV-PERSONAL-RESHARED-CAPSULE-v1';
  const inventory = descriptor.profileId === V3_INVENTORY_DESCRIPTOR_PROFILE_ID;
  const inventoryState = state.archiveStateProfileId === V3_PERSONAL_INVENTORY_PROFILE_ID;
  const multiEntry = state.archiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID;
  // One 12.3 evaluation for every pinned state and for the reshared and inventory descriptors.
  if (V3_PINNED_TRANSPARENT_PROFILES.includes(state.archiveStateProfileId) || multiEntry || reshared || inventory) {
    const transparentRequired = !multiEntry || reshared || inventory;
    checked(12, 3, envelope.manifest.slots.length === 1
      && (!multiEntry || (carrierKind === 'qvct') === (state.minimumDisclosureProfileId === V3_DISCLOSURE_PROFILE_IDS.transparentAudit))
      && (!transparentRequired || carrierKind === 'qvct')
      && (![V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID].includes(state.archiveStateProfileId)
        || cohort.shareThreshold === cohort.fragmentRecoveryCount)
      // Either side of the inventory pairing admits only personal holders and at most 16 capsules.
      && (!(inventory || inventoryState) || (cohort.participantSetRef === null && cohort.ceremonyResultRef === null
        && cohort.shareCount <= V3_PERSONAL_MAXIMUM_CAPSULES))
      && (!reshared || (state.archiveStateProfileId === V3_PERSONAL_THRESHOLD_PROFILE_ID
        && cohort.participantSetRef === null && cohort.ceremonyResultRef === null
        && cohort.shareCount <= V3_PERSONAL_MAXIMUM_CAPSULES && cohort.shareThreshold >= 2 && cohort.shareThreshold < cohort.shareCount)),
    V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  checked(13, 1, cohort.distributionNonce === descriptor.merkleLeaf.distributionNonce);
  checked(13, 2, cohort.rootDescriptor.leafCount === cohort.shareCount
    && cohort.shareCount === cohort.fragmentCount
    && cohort.fragmentCount === cohort.outputCardinality);
  checked(13, 3, descriptor.shareProfileId === cohort.shareProfileId
    && capsule.share.coordinate === descriptor.merkleLeaf.shareCoordinate);
  checked(13, 4, descriptor.fragmentProfileId === cohort.fragmentProfileId
    && capsule.fragment.recoveryCount === cohort.fragmentRecoveryCount
    && capsule.fragment.fragmentCount === cohort.fragmentCount);
  checked(13, 5, descriptor.capsuleIndex === descriptor.merkleLeaf.capsuleIndex
    && descriptor.capsuleIndex === capsule.fragment.fragmentIndex
    && capsule.share.coordinate === descriptor.capsuleIndex + 1);
  checked(13, 6, cohort.indexProfileId === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1'
    && descriptor.merkleLeaf.shareLength === capsule.share.bytes.byteLength
    && descriptor.merkleLeaf.fragmentLength === capsule.fragment.totalBytes);

  const personal = cohort.participantSetRef === null && cohort.ceremonyResultRef === null;
  if (personal) {
    checked(14, 1, cohort.participantSetRef === null && cohort.ceremonyResultRef === null);
    checked(14, 2, descriptor.merkleLeaf.holderKind === 'personal'
      && descriptor.merkleLeaf.participantSetRef === null
      && descriptor.merkleLeaf.participantId === null
      && descriptor.merkleLeaf.participantAuthenticationKeyRef === null);
    // The inventory descriptor and state require each other.
    checked(14, 3, cohort.shareEpoch === (reshared ? 1 : 0) && inventory === inventoryState);
    if (carrierKind === 'qvcs') {
      checked(14, 4, participantBinding?.participantBindingKind === 0
        && participantBinding.participantSetReferenceDigest.every((byte) => byte === 0)
        && participantBinding.participantId.every((byte) => byte === 0));
    }
  } else {
    checked(15, 1, cohort.participantSetRef !== null && cohort.ceremonyResultRef !== null);
    checked(15, 2, descriptor.merkleLeaf.holderKind === 'participant'
      && sameReference(descriptor.merkleLeaf.participantSetRef, cohort.participantSetRef)
      && descriptor.merkleLeaf.participantId !== null
      && descriptor.merkleLeaf.participantAuthenticationKeyRef !== null);
    if (carrierKind === 'qvcs') {
      checked(15, 3, participantBinding?.participantBindingKind === 1
        && participantBinding.participantSetReferenceDigest.length === 64
        && participantBinding.participantId.length === 32
        && participantBinding.participantSetReferenceDigest.every(
          (byte, index) => byte === fromHex(cohort.participantSetRef.digestValue)[index],
        )
        && participantBinding.participantId.every(
          (byte, index) => byte === fromHex(descriptor.merkleLeaf.participantId)[index],
        ));
    }
    const participantRecord = recordFor(closure, cohort.participantSetRef);
    const ceremonyRecord = recordFor(closure, cohort.ceremonyResultRef);
    const participantSet = participantRecord?.value;
    const ceremony = ceremonyRecord?.value;
    checked(16, 1, participantSet?.archiveId === state.archiveId
      && participantSet.archiveId === cohort.archiveId);
    checked(16, 2, participantSet.participants.length <= cohort.outputCardinality);
    checked(16, 3, participantSet.participants.filter((participant) => (
      participant.participantId === descriptor.merkleLeaf.participantId
        && sameReference(
          participant.authenticationKeyRef,
          descriptor.merkleLeaf.participantAuthenticationKeyRef,
        )
    )).length === 1);
    checked(17, 1, sameReference(cohort.ceremonyResultRef, ceremonyRecord?.reference));
    checked(17, 2, sameFields(ceremony, cohort, [
      'archiveId', 'stateRef', 'participantSetRef', 'recoveryRouteRef', 'distributionNonce',
      'rootDescriptor', 'custodySchemeId', 'indexProfileId', 'shareEpoch', 'shareProfileId',
      'shareThreshold', 'shareCount', 'fragmentProfileId', 'fragmentRecoveryCount',
      'fragmentCount', 'outputCardinality',
    ]));
    checked(18, 1, ceremony.ceremonyKind === 'dealer-genesis');
    checked(18, 2, ceremony.predecessorCohortRef === null
      && ceremony.predecessorShareEpoch === null
      && ceremony.shareEpoch === 0
      && cohort.shareEpoch === 0);
  }
  checked(19, 1, state.publicDescriptionRef === null
    || recordFor(closure, state.publicDescriptionRef)?.reference.objectType === 'public-description');
  checked(19, 2, state.archiveApprovalPolicyRef === null && state.governanceRootRef === null);
  checked(20, 1, sameReference(
    capsule.share.shareCommitment,
    descriptor.merkleLeaf.shareDigest,
  ), V3_M2_ERROR_CODES.FIXITY_FAILED);
  checked(20, 2, sameReference(
    capsule.fragment.fragmentReference,
    descriptor.merkleLeaf.fragmentDigest,
  ), V3_M2_ERROR_CODES.FIXITY_FAILED);
  try {
    verifyExploratoryV3CohortMerkleProof({
      canonicalLeafEntry: canonicalizeJsonToBytes(descriptor.merkleLeaf),
      descriptor: cohort.rootDescriptor,
      digestProvider,
      proof: capsule.merkleProof,
    });
  } catch (error) {
    if (error instanceof V3CohortMerkleError) {
      failV3M2(error.code === V3_COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
        ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FIXITY_FAILED);
    }
    throw error;
  }
  trace.push('20.3');
  if (inventory) {
    // The list is outside the leaf's own proof: only rebuilding the pinned root authenticates it.
    const hashes = descriptor.cohortLeafHashesHex.map((hash) => fromHex(hash));
    let rebuilt, own;
    try {
      rebuilt = rootExploratoryV3CohortMerkleFromLeafHashes({ digestProvider, leafHashes: hashes });
      own = hashExploratoryV3CohortMerkleLeaf({ canonicalLeafEntry: canonicalizeJsonToBytes(descriptor.merkleLeaf), digestProvider,
        expectedCapsuleIndex: descriptor.capsuleIndex, leafCount: cohort.rootDescriptor.leafCount });
    } catch (error) {
      if (!(error instanceof V3CohortMerkleError)) throw error;
      failV3M2(error.code === V3_COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
        ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FIXITY_FAILED);
    }
    checked(20, 4, hashes.length === cohort.rootDescriptor.leafCount
      && rebuilt.root === cohort.rootDescriptor.root && rebuilt.leafCount === cohort.rootDescriptor.leafCount
      && rebuilt.treeProfileId === cohort.rootDescriptor.treeProfileId && rebuilt.hashAlgorithmId === cohort.rootDescriptor.hashAlgorithmId
      && timingSafeEqual(hashes[descriptor.capsuleIndex], own), V3_M2_ERROR_CODES.FIXITY_FAILED);
  }
  const verified = disabledV3M2Result({
    carrierKind,
    capsule,
    closure,
    orderedJoinTrace: Object.freeze(trace),
    orderedJoinsEvaluated: true,
    stage9Eligible: true,
  });
  VERIFIED_CAPSULES.add(verified);
  return verified;
}

export async function verifyExploratoryV3Qvic({
  bytes,
  carrierKind = 'qvct',
  digestProvider,
  participantBinding = null,
  signal,
  testOnlyCleanupCounter,
}) {
  checkV3M2Cancellation(signal);
  if (testOnlyCleanupCounter !== undefined
    && (!testOnlyCleanupCounter || typeof testOnlyCleanupCounter !== 'object'
      || Array.isArray(testOnlyCleanupCounter))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const capsule = await readExploratoryV3Qvic({ bytes, digestProvider, signal });
  if (testOnlyCleanupCounter !== undefined) {
    TEST_ONLY_CLEANUP_COUNTERS.set(capsule, testOnlyCleanupCounter);
  }
  try {
    return await verifyParsedQvic({
      capsule, carrierKind, digestProvider, participantBinding, signal,
    });
  } catch (error) {
    disposeParsedQvic(capsule);
    throw error;
  }
}

export async function verifyExploratoryV3QvicSource({
  source,
  resourceProfile,
  carrierKind = 'qvct',
  digestProvider,
  participantBinding = null,
  signal,
  testOnlyCleanupCounter,
}) {
  checkV3M2Cancellation(signal);
  if (testOnlyCleanupCounter !== undefined
    && (!testOnlyCleanupCounter || typeof testOnlyCleanupCounter !== 'object'
      || Array.isArray(testOnlyCleanupCounter))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > BigInt(sourceRecoveryLimits(resourceProfile).carrier)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const capsule = await readExploratoryV3QvicSource({ source, digestProvider, signal });
  if (testOnlyCleanupCounter !== undefined) {
    TEST_ONLY_CLEANUP_COUNTERS.set(capsule, testOnlyCleanupCounter);
  }
  try {
    return await verifyParsedQvic({
      capsule, carrierKind, digestProvider, participantBinding, signal,
    });
  } catch (error) {
    disposeParsedQvic(capsule);
    throw error;
  }
}

export async function verifyExploratoryV3QvicStreamedControl({
  control,
  fragmentDigest,
  fragmentSource,
  carrierKind = 'qvcs',
  digestProvider,
  participantBinding = null,
  signal,
}) {
  checkV3M2Cancellation(signal);
  const retained = STREAMED_CONTROLS.get(control);
  if (!retained || !isExploratoryV3SeekableImmutableByteSource(fragmentSource)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  requireUnsharedBytes(fragmentDigest, 64);
  const fragmentReference = createExploratoryV3TypedReference({
    digest: fragmentDigest,
    purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
  });
  const fragment = admitExploratoryV3AuthenticatedQvfrSource({
    fragmentReference,
    headerBytes: retained.fragmentHeader,
    source: fragmentSource,
    signal,
  });
  try {
    if (fragment.totalBytes !== retained.fragmentShape.totalBytes
      || fragment.fragmentIndex !== retained.fragmentShape.fragmentIndex
      || fragment.fragmentCount !== retained.fragmentShape.fragmentCount
      || fragment.recoveryCount !== retained.fragmentShape.recoveryCount
      || fragment.originalLength !== retained.fragmentShape.originalLength
      || fragment.blockCount !== retained.fragmentShape.blockCount) {
      failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    }
    const capsule = disabledV3M2Result({
      closureCarrier: retained.closureCarrier,
      get closureCarrierBytes() { return Uint8Array.from(retained.closureBytes); },
      descriptor: retained.descriptor.value,
      get descriptorBytes() { return Uint8Array.from(retained.descriptor.canonicalBytes); },
      fragment,
      get merkleProof() { return Uint8Array.from(retained.descriptor.proof); },
      orderedJoinsEvaluated: false,
      share: retained.share,
      sourceNative: true,
      standaloneFramingValidated: true,
    });
    const verified = await verifyParsedQvic({
      capsule,
      carrierKind,
      digestProvider,
      participantBinding,
      signal,
    });
    STREAMED_VERIFIED_CONTROLS.set(verified, retained);
    STREAMED_VERIFIED_SHARES.set(verified, retained.share);
    return verified;
  } catch (error) {
    try { disposeExploratoryV3Qvfr({ fragment }); } catch (cleanupError) {
      throw cleanupError;
    }
    throw error;
  }
}
