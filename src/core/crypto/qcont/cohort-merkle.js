import { fromHex, timingSafeEqual, toHex } from '../bytes.js';
import {
  DIGEST_ERROR_CODES,
  DigestProfileError,
  DIGEST_PURPOSES,
  compareDigestBytes,
  digestHashFrame,
  validateTypedReference,
} from '../digest-profile.js';
import { BoundedReader } from '../format/bounded-reader.js';
import {
  assertClosedObject,
  decodeCanonicalJson,
} from '../format/canonical-json.js';
import {
  DECODER_ERROR_CODES,
  DecoderError,
} from '../format/errors.js';
import { DECODER_LIMITS } from '../format/limits.js';

export const COHORT_MERKLE_STATUS = 'exploratory-disabled';
export const COHORT_MERKLE_TREE_PROFILE_ID =
  'QV-STATIC-BINARY-MERKLE-SHA3-512-v1';
export const COHORT_MERKLE_HASH_ALGORITHM_ID = 'QV-DIGEST-SHA3-512-v1';
export const COHORT_MERKLE_MAXIMUM_LEAVES = 255;
export const COHORT_MERKLE_MAXIMUM_SIBLINGS = 8;
export const COHORT_MERKLE_HASH_BYTES = 64;
export const COHORT_MERKLE_PROOF_MAXIMUM_BYTES =
  1 + (COHORT_MERKLE_MAXIMUM_SIBLINGS * COHORT_MERKLE_HASH_BYTES);

export const COHORT_MERKLE_ERROR_CODES = Object.freeze({
  CONFLICT: 'merkle-index-conflict',
  INVALID_LEAF: 'merkle-leaf-invalid',
  INVALID_PROOF: 'merkle-proof-invalid',
  INVALID_ROOT: 'merkle-root-invalid',
  RESOURCE_LIMIT: 'merkle-resource-limit',
  ROOT_MISMATCH: 'merkle-root-mismatch',
});

const ERROR_MESSAGES = Object.freeze({
  [COHORT_MERKLE_ERROR_CODES.CONFLICT]: 'V3 cohort Merkle index conflicts',
  [COHORT_MERKLE_ERROR_CODES.INVALID_LEAF]: 'V3 cohort Merkle leaf is invalid',
  [COHORT_MERKLE_ERROR_CODES.INVALID_PROOF]: 'V3 cohort Merkle proof is invalid',
  [COHORT_MERKLE_ERROR_CODES.INVALID_ROOT]: 'V3 cohort Merkle root is invalid',
  [COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT]: 'V3 cohort Merkle resource limit exceeded',
  [COHORT_MERKLE_ERROR_CODES.ROOT_MISMATCH]: 'V3 cohort Merkle root does not match',
});

const LEAF_FIELDS = Object.freeze([
  'capsuleIndex',
  'distributionNonce',
  'fragmentDigest',
  'fragmentIndex',
  'fragmentLength',
  'holderKind',
  'leafProfileId',
  'participantAuthenticationKeyRef',
  'participantId',
  'participantSetRef',
  'shareCoordinate',
  'shareDigest',
  'shareLength',
  'stateRef',
]);
const ROOT_DESCRIPTOR_FIELDS = Object.freeze([
  'hashAlgorithmId',
  'leafCount',
  'root',
  'treeProfileId',
]);
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;
const LOWER_HEX_64 = /^[0-9a-f]{128}$/;

export class CohortMerkleError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 cohort Merkle error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'CohortMerkleError';
    this.code = code;
  }
}

function fail(code) {
  throw new CohortMerkleError(code);
}

function exactKeys(value, expected, code) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(code);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) fail(code);
}

function assertLeafCount(value, { allowZero = false } = {}) {
  const minimum = allowZero ? 0 : 1;
  if (!Number.isSafeInteger(value)
    || value < minimum
    || value > COHORT_MERKLE_MAXIMUM_LEAVES) {
    fail(value > COHORT_MERKLE_MAXIMUM_LEAVES
      ? COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
      : COHORT_MERKLE_ERROR_CODES.INVALID_ROOT);
  }
  return value;
}

function assertSafeLength(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  return value;
}

function normalizeReference(reference, objectType) {
  let normalized;
  try {
    normalized = validateTypedReference(reference);
  } catch (error) {
    if (error instanceof DigestProfileError
      && error.code === DIGEST_ERROR_CODES.INVALID_REFERENCE) {
      fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    }
    throw error;
  }
  if (normalized.objectType !== objectType) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  return normalized;
}

function parseLeaf(canonicalLeafEntry, leafCount, expectedCapsuleIndex) {
  let decoded;
  try {
    decoded = decodeCanonicalJson(canonicalLeafEntry, {
      maximumArrayItems: 0,
      maximumDepth: 2,
      maximumObjectMembers: DECODER_LIMITS.objectMaximumMembers,
      maximumStringUtf8Bytes: 128,
    });
    assertClosedObject(decoded.value, { required: LEAF_FIELDS });
  } catch (error) {
    if (error instanceof DecoderError) {
      fail(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
        : COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    }
    if (error instanceof TypeError) fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    throw error;
  }

  const leaf = decoded.value;
  if (leaf.leafProfileId !== COHORT_MERKLE_TREE_PROFILE_ID
    || typeof leaf.distributionNonce !== 'string'
    || !LOWER_HEX_32.test(leaf.distributionNonce)
    || !Number.isSafeInteger(leaf.capsuleIndex)
    || leaf.capsuleIndex < 0
    || leaf.capsuleIndex >= leafCount
    || leaf.capsuleIndex !== expectedCapsuleIndex
    || leaf.shareCoordinate !== leaf.capsuleIndex + 1
    || leaf.fragmentIndex !== leaf.capsuleIndex) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  assertSafeLength(leaf.shareLength);
  assertSafeLength(leaf.fragmentLength);
  normalizeReference(leaf.stateRef, 'archive-state');
  normalizeReference(leaf.shareDigest, 'recovery-share');
  normalizeReference(leaf.fragmentDigest, 'payload-fragment');

  if (leaf.holderKind === 'personal') {
    if (leaf.participantSetRef !== null
      || leaf.participantId !== null
      || leaf.participantAuthenticationKeyRef !== null) {
      fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    }
  } else if (leaf.holderKind === 'participant') {
    if (typeof leaf.participantId !== 'string' || !LOWER_HEX_32.test(leaf.participantId)) {
      fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    }
    normalizeReference(leaf.participantSetRef, 'participant-set');
    normalizeReference(leaf.participantAuthenticationKeyRef, 'public-key');
  } else {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }

  return Object.freeze({
    canonicalBytes: Uint8Array.from(decoded.canonicalBytes),
    value: leaf,
  });
}

function hashLeafBytes(digestProvider, canonicalBytes) {
  return digestHashFrame({
    digestProvider,
    purpose: DIGEST_PURPOSES.merkleLeafHash,
    fields: [
      { id: 1, type: 'OCTETS', value: Uint8Array.of(0) },
      { id: 2, type: 'CANONICAL_JCS', value: canonicalBytes },
    ],
  });
}

function hashNodeBytes(digestProvider, left, right) {
  if (!(left instanceof Uint8Array)
    || !(right instanceof Uint8Array)
    || left.byteLength !== COHORT_MERKLE_HASH_BYTES
    || right.byteLength !== COHORT_MERKLE_HASH_BYTES) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_ROOT);
  }
  return digestHashFrame({
    digestProvider,
    purpose: DIGEST_PURPOSES.merkleNodeHash,
    fields: [
      { id: 1, type: 'OCTETS', value: Uint8Array.of(1) },
      { id: 2, type: 'OCTETS', value: left },
      { id: 3, type: 'OCTETS', value: right },
    ],
  });
}

function wrapRootBytes(digestProvider, leafCount, treeHash) {
  assertLeafCount(leafCount);
  if (!(treeHash instanceof Uint8Array)
    || treeHash.byteLength !== COHORT_MERKLE_HASH_BYTES) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_ROOT);
  }
  return digestHashFrame({
    digestProvider,
    purpose: DIGEST_PURPOSES.merkleRoot,
    fields: [
      { id: 1, type: 'ASCII_ID', value: COHORT_MERKLE_TREE_PROFILE_ID },
      { id: 2, type: 'ASCII_ID', value: COHORT_MERKLE_HASH_ALGORITHM_ID },
      { id: 3, type: 'UINT64', value: leafCount },
      { id: 4, type: 'OCTETS', value: treeHash },
    ],
  });
}

function largestPowerOfTwoLessThan(value) {
  if (!Number.isSafeInteger(value) || value <= 1) {
    throw new TypeError('value must be a safe integer greater than one');
  }
  let power = 1;
  while ((power * 2) < value) power *= 2;
  return power;
}

function descriptorFromRoot(leafCount, rootBytes) {
  return Object.freeze({
    hashAlgorithmId: COHORT_MERKLE_HASH_ALGORITHM_ID,
    leafCount,
    root: toHex(rootBytes),
    treeProfileId: COHORT_MERKLE_TREE_PROFILE_ID,
  });
}

function normalizeDescriptor(descriptor) {
  exactKeys(
    descriptor,
    ROOT_DESCRIPTOR_FIELDS,
    COHORT_MERKLE_ERROR_CODES.INVALID_ROOT,
  );
  assertLeafCount(descriptor.leafCount);
  if (descriptor.treeProfileId !== COHORT_MERKLE_TREE_PROFILE_ID
    || descriptor.hashAlgorithmId !== COHORT_MERKLE_HASH_ALGORITHM_ID
    || typeof descriptor.root !== 'string'
    || !LOWER_HEX_64.test(descriptor.root)) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_ROOT);
  }
  return Object.freeze({
    hashAlgorithmId: descriptor.hashAlgorithmId,
    leafCount: descriptor.leafCount,
    root: descriptor.root,
    treeProfileId: descriptor.treeProfileId,
  });
}

export function expectedCohortMerkleSiblingCount(capsuleIndex, leafCount) {
  assertLeafCount(leafCount);
  if (!Number.isSafeInteger(capsuleIndex)
    || capsuleIndex < 0
    || capsuleIndex >= leafCount) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
  }
  let index = capsuleIndex;
  let count = leafCount;
  let siblings = 0;
  while (count > 1) {
    const split = largestPowerOfTwoLessThan(count);
    if (index < split) {
      count = split;
    } else {
      index -= split;
      count -= split;
    }
    siblings += 1;
  }
  if (siblings > COHORT_MERKLE_MAXIMUM_SIBLINGS) {
    fail(COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT);
  }
  return siblings;
}

function encodeProof(siblings) {
  if (!Array.isArray(siblings)
    || siblings.length > COHORT_MERKLE_MAXIMUM_SIBLINGS) {
    fail(COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT);
  }
  const output = new Uint8Array(1 + (siblings.length * COHORT_MERKLE_HASH_BYTES));
  output[0] = siblings.length;
  for (const [index, sibling] of siblings.entries()) {
    if (!(sibling instanceof Uint8Array)
      || sibling.byteLength !== COHORT_MERKLE_HASH_BYTES) {
      fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
    }
    output.set(sibling, 1 + (index * COHORT_MERKLE_HASH_BYTES));
  }
  return output;
}

function decodeProof(proof, expectedCount) {
  if (!(proof instanceof Uint8Array)) fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
  try {
    const reader = new BoundedReader(proof, {
      maximumBytes: COHORT_MERKLE_PROOF_MAXIMUM_BYTES,
    });
    const siblingCount = Number(reader.readUnsignedBigInt(1));
    if (siblingCount !== expectedCount) fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
    const siblings = [];
    for (let index = 0; index < siblingCount; index += 1) {
      siblings.push(reader.readBytesCopy(COHORT_MERKLE_HASH_BYTES));
    }
    reader.assertExhausted();
    return siblings;
  } catch (error) {
    if (error instanceof CohortMerkleError) throw error;
    if (error instanceof DecoderError) {
      fail(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
        : COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
    }
    if (error instanceof TypeError) fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
    throw error;
  }
}

export function hashCohortMerkleLeaf({
  canonicalLeafEntry,
  digestProvider,
  expectedCapsuleIndex,
  leafCount,
}) {
  assertLeafCount(leafCount);
  if (expectedCapsuleIndex === undefined) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  const leaf = parseLeaf(canonicalLeafEntry, leafCount, expectedCapsuleIndex);
  return hashLeafBytes(digestProvider, leaf.canonicalBytes);
}

export function hashCohortMerkleNode({ digestProvider, left, right }) {
  return hashNodeBytes(digestProvider, left, right);
}

export function wrapCohortMerkleRoot({ digestProvider, leafCount, treeHash }) {
  return descriptorFromRoot(leafCount, wrapRootBytes(digestProvider, leafCount, treeHash));
}

// The same tree over leaf hashes already computed: split at the largest power of two below the count.
function treeHashFromLeafHashes(digestProvider, leafHashes, start, end) {
  if (end - start === 1) return leafHashes[start];
  const split = start + largestPowerOfTwoLessThan(end - start);
  return hashNodeBytes(digestProvider, treeHashFromLeafHashes(digestProvider, leafHashes, start, split),
    treeHashFromLeafHashes(digestProvider, leafHashes, split, end));
}

// The root descriptor that a complete list of leaf hashes, in capsule-index order, commits to.
export function rootCohortMerkleFromLeafHashes({ digestProvider, leafHashes }) {
  if (!Array.isArray(leafHashes)) fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  const leafCount = assertLeafCount(leafHashes.length);
  if (leafHashes.some((hash) => !(hash instanceof Uint8Array) || hash.byteLength !== COHORT_MERKLE_HASH_BYTES)) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  return descriptorFromRoot(leafCount, wrapRootBytes(digestProvider, leafCount,
    treeHashFromLeafHashes(digestProvider, leafHashes, 0, leafCount)));
}

export function buildCohortMerkleTree({
  canonicalLeafEntries,
  digestProvider,
}) {
  if (!Array.isArray(canonicalLeafEntries)) {
    fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
  }
  const leafCount = assertLeafCount(canonicalLeafEntries.length);
  const parsedLeaves = canonicalLeafEntries.map(
    (entry, capsuleIndex) => parseLeaf(entry, leafCount, capsuleIndex),
  );
  const leafHashes = parsedLeaves.map(
    ({ canonicalBytes }) => hashLeafBytes(digestProvider, canonicalBytes),
  );
  const cache = new Map();

  function treeHash(start, end) {
    const key = `${start}:${end}`;
    const cached = cache.get(key);
    if (cached) return cached;
    const count = end - start;
    let result;
    if (count === 1) {
      result = leafHashes[start];
    } else {
      const split = largestPowerOfTwoLessThan(count);
      result = hashNodeBytes(
        digestProvider,
        treeHash(start, start + split),
        treeHash(start + split, end),
      );
    }
    cache.set(key, result);
    return result;
  }

  function path(index, start, end) {
    if (end - start === 1) return [];
    const split = largestPowerOfTwoLessThan(end - start);
    const midpoint = start + split;
    if (index < midpoint) {
      return [...path(index, start, midpoint), treeHash(midpoint, end)];
    }
    return [...path(index, midpoint, end), treeHash(start, midpoint)];
  }

  const recursiveRoot = treeHash(0, leafCount);
  const wrappedRoot = wrapRootBytes(digestProvider, leafCount, recursiveRoot);
  return Object.freeze({
    conformingBytesEnabled: false,
    descriptor: descriptorFromRoot(leafCount, wrappedRoot),
    leafHashes: Object.freeze(leafHashes.map((value) => Uint8Array.from(value))),
    operationallyEnabled: false,
    productionEligible: false,
    proofs: Object.freeze(
      parsedLeaves.map((_, index) => encodeProof(path(index, 0, leafCount))),
    ),
    recursiveRoot: Uint8Array.from(recursiveRoot),
    releaseEligible: false,
    status: COHORT_MERKLE_STATUS,
  });
}

export function verifyCohortMerkleProof({
  canonicalLeafEntry,
  descriptor,
  digestProvider,
  proof,
}) {
  const normalizedDescriptor = normalizeDescriptor(descriptor);
  let capsuleIndex;
  try {
    capsuleIndex = decodeCanonicalJson(canonicalLeafEntry, {
      maximumArrayItems: 0,
      maximumDepth: 2,
      maximumObjectMembers: DECODER_LIMITS.objectMaximumMembers,
      maximumStringUtf8Bytes: 128,
    }).value?.capsuleIndex;
  } catch (error) {
    if (error instanceof DecoderError) {
      fail(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT
        : COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
    }
    throw error;
  }
  const leaf = parseLeaf(
    canonicalLeafEntry,
    normalizedDescriptor.leafCount,
    capsuleIndex,
  );
  const expectedSiblingCount = expectedCohortMerkleSiblingCount(
    leaf.value.capsuleIndex,
    normalizedDescriptor.leafCount,
  );
  const siblings = decodeProof(proof, expectedSiblingCount);
  let position = 0;

  function rebuild(index, count, current) {
    if (count === 1) return current;
    const split = largestPowerOfTwoLessThan(count);
    if (index < split) {
      const left = rebuild(index, split, current);
      const right = siblings[position];
      position += 1;
      return hashNodeBytes(digestProvider, left, right);
    }
    const right = rebuild(index - split, count - split, current);
    const left = siblings[position];
    position += 1;
    return hashNodeBytes(digestProvider, left, right);
  }

  const leafHash = hashLeafBytes(digestProvider, leaf.canonicalBytes);
  const recursiveRoot = rebuild(
    leaf.value.capsuleIndex,
    normalizedDescriptor.leafCount,
    leafHash,
  );
  if (position !== siblings.length) fail(COHORT_MERKLE_ERROR_CODES.INVALID_PROOF);
  const root = wrapRootBytes(
    digestProvider,
    normalizedDescriptor.leafCount,
    recursiveRoot,
  );
  if (!compareDigestBytes(root, fromHex(normalizedDescriptor.root))) {
    fail(COHORT_MERKLE_ERROR_CODES.ROOT_MISMATCH);
  }
  return Object.freeze({
    availability: 'not-established',
    capsuleIndex: leaf.value.capsuleIndex,
    delivery: 'not-established',
    leafCount: normalizedDescriptor.leafCount,
    maliciousDealerConsistency: 'not-established',
    membership: 'established',
    status: COHORT_MERKLE_STATUS,
  });
}

function cohortReferenceKey(reference) {
  let normalized;
  try {
    normalized = validateTypedReference(reference);
  } catch (error) {
    if (error instanceof DigestProfileError) {
      fail(COHORT_MERKLE_ERROR_CODES.CONFLICT);
    }
    throw error;
  }
  if (normalized.objectType !== 'custody-cohort') {
    fail(COHORT_MERKLE_ERROR_CODES.CONFLICT);
  }
  return normalized.digestValue;
}

export function createCohortMerkleCapsuleCounter() {
  const acceptedByIndex = new Map();
  let count = 0;
  return Object.freeze({
    add({ canonicalLeafEntry, cohortRef, descriptor, digestProvider, proof }) {
      if (!(canonicalLeafEntry instanceof Uint8Array)) {
        fail(COHORT_MERKLE_ERROR_CODES.INVALID_LEAF);
      }
      const canonicalSnapshot = Uint8Array.from(canonicalLeafEntry);
      const result = verifyCohortMerkleProof({
        canonicalLeafEntry: canonicalSnapshot,
        descriptor,
        digestProvider,
        proof,
      });
      const normalizedDescriptor = normalizeDescriptor(descriptor);
      const key = `${cohortReferenceKey(cohortRef)}:${result.capsuleIndex}`;
      const descriptorKey = [
        normalizedDescriptor.treeProfileId,
        normalizedDescriptor.hashAlgorithmId,
        normalizedDescriptor.leafCount,
        normalizedDescriptor.root,
      ].join(':');
      const existing = acceptedByIndex.get(key);
      if (existing) {
        if (existing.descriptorKey !== descriptorKey
          || !timingSafeEqual(existing.canonicalLeafEntry, canonicalSnapshot)) {
          fail(COHORT_MERKLE_ERROR_CODES.CONFLICT);
        }
        return Object.freeze({ counted: false, duplicate: true, total: count });
      }
      acceptedByIndex.set(key, Object.freeze({
        canonicalLeafEntry: canonicalSnapshot,
        descriptorKey,
      }));
      count += 1;
      return Object.freeze({ counted: true, duplicate: false, total: count });
    },
    get count() {
      return count;
    },
    status: COHORT_MERKLE_STATUS,
  });
}

export const COHORT_MERKLE_NONCLAIMS = Object.freeze({
  authority: 'not-established',
  availability: 'not-established',
  delivery: 'not-established',
  maliciousDealerConsistency: 'not-established',
  vss: 'not-established',
});
