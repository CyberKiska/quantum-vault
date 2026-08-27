import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_COHORT_MERKLE_ERROR_CODES,
  V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
  V3_COHORT_MERKLE_MAXIMUM_LEAVES,
  V3_COHORT_MERKLE_NONCLAIMS,
  V3_COHORT_MERKLE_STATUS,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
  V3CohortMerkleError,
  buildExploratoryV3CohortMerkleTree,
  createExploratoryV3CohortMerkleCapsuleCounter,
  expectedExploratoryV3CohortMerkleSiblingCount,
  hashExploratoryV3CohortMerkleNode,
  verifyExploratoryV3CohortMerkleProof,
  wrapExploratoryV3CohortMerkleRoot,
} from '../../src/core/crypto/v3/qcont/cohort-merkle.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';

const COUNTS = Object.freeze([1, 2, 3, 4, 5, 7, 8, 9, 255]);
const DISTRIBUTION_NONCE = 'd0'.repeat(32);
const STATE_DIGEST = '11'.repeat(64);

function typedReference(objectType, digestValue) {
  return {
    digestAlgorithm: V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
    digestValue,
    objectType,
  };
}

function fixtureLeaf(capsuleIndex, overrides = {}) {
  const byte = capsuleIndex.toString(16).padStart(2, '0');
  const complement = (255 - capsuleIndex).toString(16).padStart(2, '0');
  return {
    capsuleIndex,
    distributionNonce: DISTRIBUTION_NONCE,
    fragmentDigest: typedReference('payload-fragment', complement.repeat(64)),
    fragmentIndex: capsuleIndex,
    fragmentLength: 1024 + capsuleIndex,
    holderKind: 'personal',
    leafProfileId: V3_COHORT_MERKLE_TREE_PROFILE_ID,
    participantAuthenticationKeyRef: null,
    participantId: null,
    participantSetRef: null,
    shareCoordinate: capsuleIndex + 1,
    shareDigest: typedReference('recovery-share', byte.repeat(64)),
    shareLength: 38,
    stateRef: typedReference('archive-state', STATE_DIGEST),
    ...overrides,
  };
}

function fixtureLeaves(count, mutate = (value) => value) {
  return Array.from({ length: count }, (_, index) => (
    canonicalizeJsonToBytes(mutate(fixtureLeaf(index), index))
  ));
}

function expectMerkleError(code) {
  return (error) => {
    assert.ok(error instanceof V3CohortMerkleError);
    assert.equal(error.code, code);
    return true;
  };
}

let digestProvider;

test.before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

test('cohort Merkle utility is explicitly exploratory-disabled and makes no VSS claim', () => {
  assert.equal(V3_COHORT_MERKLE_STATUS, 'exploratory-disabled');
  assert.deepEqual(V3_COHORT_MERKLE_NONCLAIMS, {
    authority: 'not-established',
    availability: 'not-established',
    delivery: 'not-established',
    maliciousDealerConsistency: 'not-established',
    vss: 'not-established',
  });
  const tree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: fixtureLeaves(1),
    digestProvider,
  });
  assert.deepEqual({
    conformingBytesEnabled: tree.conformingBytesEnabled,
    operationallyEnabled: tree.operationallyEnabled,
    productionEligible: tree.productionEligible,
    releaseEligible: tree.releaseEligible,
    status: tree.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('RFC 9162 shape builds the unique bottom-up proof for every required size and index', async (t) => {
  for (const leafCount of COUNTS) {
    await t.test(`${leafCount} leaves`, () => {
      const leaves = fixtureLeaves(leafCount);
      const tree = buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: leaves,
        digestProvider,
      });
      assert.deepEqual(Object.keys(tree.descriptor).sort(), [
        'hashAlgorithmId',
        'leafCount',
        'root',
        'treeProfileId',
      ]);
      assert.equal(tree.descriptor.leafCount, leafCount);
      assert.equal(tree.descriptor.root.length, 128);
      assert.equal(tree.proofs.length, leafCount);
      for (let index = 0; index < leafCount; index += 1) {
        assert.equal(
          tree.proofs[index][0],
          expectedExploratoryV3CohortMerkleSiblingCount(index, leafCount),
        );
        assert.equal(tree.proofs[index].byteLength, 1 + (tree.proofs[index][0] * 64));
        const result = verifyExploratoryV3CohortMerkleProof({
          canonicalLeafEntry: leaves[index],
          descriptor: tree.descriptor,
          digestProvider,
          proof: tree.proofs[index],
        });
        assert.deepEqual(result, {
          availability: 'not-established',
          capsuleIndex: index,
          delivery: 'not-established',
          leafCount,
          maliciousDealerConsistency: 'not-established',
          membership: 'established',
          status: 'exploratory-disabled',
        });
      }
    });
  }
});

test('zero, over-maximum, duplicate, missing, and reordered indices fail before tree output', () => {
  assert.throws(
    () => buildExploratoryV3CohortMerkleTree({
      canonicalLeafEntries: [],
      digestProvider,
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.INVALID_ROOT),
  );
  assert.throws(
    () => buildExploratoryV3CohortMerkleTree({
      canonicalLeafEntries: fixtureLeaves(V3_COHORT_MERKLE_MAXIMUM_LEAVES + 1),
      digestProvider,
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT),
  );
  for (const leaves of [
    [canonicalizeJsonToBytes(fixtureLeaf(0)), canonicalizeJsonToBytes(fixtureLeaf(0))],
    [canonicalizeJsonToBytes(fixtureLeaf(0)), canonicalizeJsonToBytes(fixtureLeaf(2))],
    [canonicalizeJsonToBytes(fixtureLeaf(1)), canonicalizeJsonToBytes(fixtureLeaf(0))],
  ]) {
    assert.throws(
      () => buildExploratoryV3CohortMerkleTree({ canonicalLeafEntries: leaves, digestProvider }),
      expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.INVALID_LEAF),
    );
  }
});

test('closed canonical leaf schema rejects aliases, unknown fields, and holder-union ambiguity', () => {
  const invalidLeaves = [
    { ...fixtureLeaf(0), unknown: true },
    { ...fixtureLeaf(0), distributionNonce: DISTRIBUTION_NONCE.toUpperCase() },
    { ...fixtureLeaf(0), shareCoordinate: 2 },
    { ...fixtureLeaf(0), fragmentIndex: 1 },
    { ...fixtureLeaf(0), shareLength: -1 },
    { ...fixtureLeaf(0), stateRef: typedReference('custody-cohort', STATE_DIGEST) },
    {
      ...fixtureLeaf(0),
      fragmentDigest: fixtureLeaf(0).shareDigest,
      shareDigest: fixtureLeaf(0).fragmentDigest,
    },
    { ...fixtureLeaf(0), holderKind: 'personal', participantId: '22'.repeat(32) },
    { ...fixtureLeaf(0), holderKind: 'participant' },
  ];
  for (const leaf of invalidLeaves) {
    assert.throws(
      () => buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: [canonicalizeJsonToBytes(leaf)],
        digestProvider,
      }),
      expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.INVALID_LEAF),
    );
  }

  const participantLeaf = {
    ...fixtureLeaf(0),
    holderKind: 'participant',
    participantAuthenticationKeyRef: typedReference('public-key', '44'.repeat(64)),
    participantId: '33'.repeat(32),
    participantSetRef: typedReference('participant-set', '22'.repeat(64)),
  };
  assert.doesNotThrow(() => buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: [canonicalizeJsonToBytes(participantLeaf)],
    digestProvider,
  }));

  const noncanonical = new TextEncoder().encode(
    JSON.stringify(fixtureLeaf(0), null, 2),
  );
  assert.throws(
    () => buildExploratoryV3CohortMerkleTree({
      canonicalLeafEntries: [noncanonical],
      digestProvider,
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.INVALID_LEAF),
  );
});

test('proof parser rejects wrong counts, extra, missing, and malformed sibling bytes', () => {
  const leaves = fixtureLeaves(5);
  const tree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves,
    digestProvider,
  });
  const original = tree.proofs[4];
  const wrongCount = original.slice();
  wrongCount[0] -= 1;
  const extra = new Uint8Array(original.byteLength + 1);
  extra.set(original);
  for (const proof of [wrongCount, extra, original.subarray(0, original.byteLength - 1)]) {
    assert.throws(
      () => verifyExploratoryV3CohortMerkleProof({
        canonicalLeafEntry: leaves[4],
        descriptor: tree.descriptor,
        digestProvider,
        proof,
      }),
      expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.INVALID_PROOF),
    );
  }
  assert.throws(
    () => verifyExploratoryV3CohortMerkleProof({
      canonicalLeafEntry: leaves[4],
      descriptor: tree.descriptor,
      digestProvider,
      proof: new Uint8Array(514),
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('leaf and root context substitutions fail, including alternate tree shapes', () => {
  const leaves = fixtureLeaves(3);
  const tree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves,
    digestProvider,
  });
  for (const substituted of [
    fixtureLeaf(2, { distributionNonce: 'ee'.repeat(32) }),
    fixtureLeaf(2, { stateRef: typedReference('archive-state', 'ee'.repeat(64)) }),
    fixtureLeaf(2, { fragmentLength: 9999 }),
    fixtureLeaf(2, { shareLength: 39 }),
  ]) {
    assert.throws(
      () => verifyExploratoryV3CohortMerkleProof({
        canonicalLeafEntry: canonicalizeJsonToBytes(substituted),
        descriptor: tree.descriptor,
        digestProvider,
        proof: tree.proofs[2],
      }),
      expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.ROOT_MISMATCH),
    );
  }

  for (const descriptor of [
    { ...tree.descriptor, treeProfileId: V3_COHORT_MERKLE_TREE_PROFILE_ID.toLowerCase() },
    { ...tree.descriptor, hashAlgorithmId: 'SHA3-512' },
    { ...tree.descriptor, leafCount: 0 },
    { ...tree.descriptor, root: tree.recursiveRoot.toHex?.() ?? Buffer.from(tree.recursiveRoot).toString('hex') },
  ]) {
    assert.throws(
      () => verifyExploratoryV3CohortMerkleProof({
        canonicalLeafEntry: leaves[2],
        descriptor,
        digestProvider,
        proof: tree.proofs[2],
      }),
      (error) => error instanceof V3CohortMerkleError,
    );
  }

  const duplicatedLast = hashExploratoryV3CohortMerkleNode({
    digestProvider,
    left: tree.leafHashes[2],
    right: tree.leafHashes[2],
  });
  const alternateTreeHash = hashExploratoryV3CohortMerkleNode({
    digestProvider,
    left: hashExploratoryV3CohortMerkleNode({
      digestProvider,
      left: tree.leafHashes[0],
      right: tree.leafHashes[1],
    }),
    right: duplicatedLast,
  });
  const alternateDescriptor = wrapExploratoryV3CohortMerkleRoot({
    digestProvider,
    leafCount: 3,
    treeHash: alternateTreeHash,
  });
  assert.notEqual(alternateDescriptor.root, tree.descriptor.root);
  assert.throws(
    () => verifyExploratoryV3CohortMerkleProof({
      canonicalLeafEntry: leaves[2],
      descriptor: alternateDescriptor,
      digestProvider,
      proof: tree.proofs[2],
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.ROOT_MISMATCH),
  );
});

test('identical proof reuse succeeds but duplicate capsules count once and conflicts fail', () => {
  const cohortRef = typedReference('custody-cohort', '77'.repeat(64));
  const leaves = fixtureLeaves(2);
  const tree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves,
    digestProvider,
  });
  const counter = createExploratoryV3CohortMerkleCapsuleCounter();
  const record = {
    canonicalLeafEntry: leaves[0],
    cohortRef,
    descriptor: tree.descriptor,
    digestProvider,
    proof: tree.proofs[0],
  };
  assert.deepEqual(counter.add(record), { counted: true, duplicate: false, total: 1 });
  assert.deepEqual(counter.add(record), { counted: false, duplicate: true, total: 1 });
  assert.equal(counter.count, 1);

  const conflictingLeaves = fixtureLeaves(2, (leaf, index) => (
    index === 0 ? { ...leaf, distributionNonce: 'aa'.repeat(32) } : leaf
  ));
  const conflictingTree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: conflictingLeaves,
    digestProvider,
  });
  assert.throws(
    () => counter.add({
      canonicalLeafEntry: conflictingLeaves[0],
      cohortRef,
      descriptor: conflictingTree.descriptor,
      digestProvider,
      proof: conflictingTree.proofs[0],
    }),
    expectMerkleError(V3_COHORT_MERKLE_ERROR_CODES.CONFLICT),
  );
  assert.equal(counter.count, 1);
});
