import { fromHex, timingSafeEqual } from '../../bytes.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3DigestProfileError,
  validateV3TypedReference,
} from '../digest-profile.js';
import {
  V3_DECODER_ERROR_CODES,
  V3DecoderError,
} from '../format/errors.js';
import {
  assertV3ClosedObject,
  decodeV3CanonicalJson,
} from '../format/canonical-json.js';
import {
  V3_COHORT_MERKLE_MAXIMUM_SIBLINGS,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
} from '../qcont/cohort-merkle.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_QVCL_WIRE_MAXIMUM_BYTES,
  readExploratoryV3Qvcl,
} from './qvcl.js';
import {
  V3_QVFR_PROFILE_ID,
  V3_QVFR_WIRE_MAXIMUM_BYTES,
  readExploratoryV3Qvfr,
} from './qvfr.js';
import {
  V3_QVSH_BYTES,
  V3_QVSH_PROFILE_ID,
  readExploratoryV3Qvsh,
} from './qvsh.js';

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
      maximumArrayItems: 0,
      maximumBytes: V3_QVIC_DESCRIPTOR_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: LEAF_FIELDS.length,
      maximumStringUtf8Bytes: 1_026,
    });
    assertV3ClosedObject(decoded.value, { required: DESCRIPTOR_FIELDS });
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
    || descriptor.profileId !== 'QV-INNER-CAPSULE-v1'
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

function parseHeader(bytes) {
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
    || bytes.byteLength > V3_QVIC_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 3
    || view.getUint16(6, false) !== 0
    || descriptorLength === 0
    || shareLength !== V3_QVSH_BYTES
    || view.getUint16(14, false) !== 0
    || total !== BigInt(bytes.byteLength)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({
    closureCarrierLength: Number(closureCarrierLength),
    descriptorLength,
    fragmentLength: Number(fragmentLength),
  });
}

export async function readExploratoryV3Qvic({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const header = parseHeader(bytes);
  let offset = V3_QVIC_HEADER_BYTES;
  const descriptorBytes = bytes.slice(offset, offset + header.descriptorLength);
  offset += header.descriptorLength;
  const descriptor = parseDescriptor(descriptorBytes);
  const shareBytes = bytes.subarray(offset, offset + V3_QVSH_BYTES);
  offset += V3_QVSH_BYTES;
  const closureBytes = bytes.subarray(offset, offset + header.closureCarrierLength);
  offset += header.closureCarrierLength;
  const fragmentBytes = bytes.subarray(offset, offset + header.fragmentLength);
  checkV3M2Cancellation(signal);
  const closureCarrier = readExploratoryV3Qvcl({ bytes: closureBytes, digestProvider, signal });
  const fragment = await readExploratoryV3Qvfr({ bytes: fragmentBytes, digestProvider, signal });
  checkV3M2Cancellation(signal);
  // Parse the secret-bearing share last so no later structural failure retains it.
  const share = readExploratoryV3Qvsh({ bytes: shareBytes, digestProvider, signal });
  return disabledV3M2Result({
    closureCarrier,
    descriptor: descriptor.value,
    get descriptorBytes() { return Uint8Array.from(descriptor.canonicalBytes); },
    fragment,
    get merkleProof() { return Uint8Array.from(descriptor.proof); },
    orderedJoinsEvaluated: false,
    share,
    standaloneFramingValidated: true,
  });
}
