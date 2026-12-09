import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
  buildExploratoryV3CohortMerkleTree,
  createExploratoryV3CohortMerkleCapsuleCounter,
  hashExploratoryV3CohortMerkleNode,
  rootExploratoryV3CohortMerkleFromLeafHashes,
  verifyExploratoryV3CohortMerkleProof,
  wrapExploratoryV3CohortMerkleRoot,
} from '../../src/core/crypto/v3/qcont/cohort-merkle.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';

const CORPUS_PATH = 'docs/schema/corpus/v3/vectors/merkle/cohort-merkle.json';
const REQUIRED_COUNTS = Object.freeze([1, 2, 3, 4, 5, 7, 8, 9, 255]);

function typedReference(objectType, digestByte) {
  return {
    digestAlgorithm: V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
    digestValue: digestByte.toString(16).padStart(2, '0').repeat(64),
    objectType,
  };
}

function fixtureLeaf(recipe, index, overrides = {}) {
  return {
    capsuleIndex: index,
    distributionNonce: recipe.distributionNonceHex,
    fragmentDigest: typedReference(
      'payload-fragment',
      (recipe.fragmentDigestByteBase + index) & 0xff,
    ),
    fragmentIndex: index,
    fragmentLength: recipe.fragmentLengthBase + (recipe.fragmentLengthStride * index),
    holderKind: recipe.holderKind,
    leafProfileId: V3_COHORT_MERKLE_TREE_PROFILE_ID,
    participantAuthenticationKeyRef: null,
    participantId: null,
    participantSetRef: null,
    shareCoordinate: index + 1,
    shareDigest: typedReference(
      'recovery-share',
      (recipe.shareDigestByteBase + index) & 0xff,
    ),
    shareLength: recipe.shareLength,
    stateRef: typedReference('archive-state', recipe.stateDigestByte),
    ...overrides,
  };
}

function fixtureLeaves(recipe, count) {
  return Array.from(
    { length: count },
    (_, index) => canonicalizeJsonToBytes(fixtureLeaf(recipe, index)),
  );
}

function hex(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex');
}

let corpus;
let digestProvider;

test.before(async () => {
  corpus = JSON.parse(await readFile(CORPUS_PATH, 'utf8'));
  const resolved = await buildBrowserV3ExploratoryPlan({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

test('Merkle corpus binds its independent generator and prior leaf KAT without enabling V3', async () => {
  assert.deepEqual(Object.keys(corpus).sort(), [
    'claimLimits',
    'format',
    'frameProfile',
    'knownAnswerBindings',
    'leafRecipe',
    'negativeCases',
    'referenceGenerator',
    'status',
    'trees',
  ]);
  assert.equal(corpus.format, 'quantum-vault-v3-cohort-merkle-corpus/v1');
  assert.equal(corpus.status, 'proposed-disabled-public-test-data');
  assert.match(corpus.claimLimits.join(' '), /not establish VSS/);
  const generatorBytes = await readFile(corpus.referenceGenerator.path);
  assert.equal(
    createHash('sha3-512').update(generatorBytes).digest('hex'),
    corpus.referenceGenerator.sha3_512,
  );
  const leafKat = JSON.parse(await readFile(
    corpus.knownAnswerBindings.leafZeroPreimageKatPath,
    'utf8',
  ));
  assert.equal(leafKat.expectedDigestValue, corpus.knownAnswerBindings.leafZeroHash);
  assert.deepEqual(corpus.trees.map(({ leafCount }) => leafCount), REQUIRED_COUNTS);
});

test('JavaScript matches every committed root and all 294 bottom-up proofs', async (t) => {
  for (const vector of corpus.trees) {
    await t.test(`${vector.leafCount} leaves`, () => {
      const leaves = fixtureLeaves(corpus.leafRecipe, vector.leafCount);
      const tree = buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: leaves,
        digestProvider,
      });
      assert.equal(hex(tree.recursiveRoot), vector.recursiveRootHex);
      assert.equal(tree.descriptor.root, vector.rootHex);
      // An inventory list rebuilds the same root from the leaf hashes alone.
      assert.deepEqual(rootExploratoryV3CohortMerkleFromLeafHashes({ digestProvider, leafHashes: tree.leafHashes }), tree.descriptor);
      assert.throws(() => rootExploratoryV3CohortMerkleFromLeafHashes({ digestProvider,
        leafHashes: [...tree.leafHashes.slice(1), new Uint8Array(63)] }), { code: 'merkle-leaf-invalid' });
      assert.equal(tree.proofs.length, vector.proofs.length);
      for (const expected of vector.proofs) {
        assert.equal(hex(tree.proofs[expected.capsuleIndex]), expected.proofHex);
        assert.equal(
          verifyExploratoryV3CohortMerkleProof({
            canonicalLeafEntry: leaves[expected.capsuleIndex],
            descriptor: tree.descriptor,
            digestProvider,
            proof: tree.proofs[expected.capsuleIndex],
          }).membership,
          'established',
        );
      }
    });
  }
});

function runNegativeCase(id) {
  const recipe = corpus.leafRecipe;
  const leaves = fixtureLeaves(recipe, 5);
  const tree = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves,
    digestProvider,
  });
  const verify = (canonicalLeafEntry, descriptor = tree.descriptor, proof = tree.proofs[0]) => (
    verifyExploratoryV3CohortMerkleProof({
      canonicalLeafEntry,
      descriptor,
      digestProvider,
      proof,
    })
  );
  switch (id) {
    case 'conflicting-duplicate-index': {
      const cohortRef = typedReference('custody-cohort', 0x77);
      const counter = createExploratoryV3CohortMerkleCapsuleCounter();
      counter.add({
        canonicalLeafEntry: leaves[0],
        cohortRef,
        descriptor: tree.descriptor,
        digestProvider,
        proof: tree.proofs[0],
      });
      const changedLeaves = fixtureLeaves({ ...recipe, distributionNonceHex: 'aa'.repeat(32) }, 5);
      const changedTree = buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: changedLeaves,
        digestProvider,
      });
      counter.add({
        canonicalLeafEntry: changedLeaves[0],
        cohortRef,
        descriptor: changedTree.descriptor,
        digestProvider,
        proof: changedTree.proofs[0],
      });
      return 'unexpected-accept';
    }
    case 'cross-distribution-substitution':
      verify(canonicalizeJsonToBytes(fixtureLeaf(recipe, 0, {
        distributionNonce: 'aa'.repeat(32),
      })));
      return 'unexpected-accept';
    case 'cross-state-substitution':
      verify(canonicalizeJsonToBytes(fixtureLeaf(recipe, 0, {
        stateRef: typedReference('archive-state', 0xaa),
      })));
      return 'unexpected-accept';
    case 'duplicate-last-alternate-shape': {
      const three = buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: fixtureLeaves(recipe, 3),
        digestProvider,
      });
      const left = hashExploratoryV3CohortMerkleNode({
        digestProvider,
        left: three.leafHashes[0],
        right: three.leafHashes[1],
      });
      const right = hashExploratoryV3CohortMerkleNode({
        digestProvider,
        left: three.leafHashes[2],
        right: three.leafHashes[2],
      });
      const alternate = wrapExploratoryV3CohortMerkleRoot({
        digestProvider,
        leafCount: 3,
        treeHash: hashExploratoryV3CohortMerkleNode({ digestProvider, left, right }),
      });
      verifyExploratoryV3CohortMerkleProof({
        canonicalLeafEntry: fixtureLeaves(recipe, 3)[0],
        descriptor: alternate,
        digestProvider,
        proof: three.proofs[0],
      });
      return 'unexpected-accept';
    }
    case 'half-null-participant-tuple':
      buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: [canonicalizeJsonToBytes(fixtureLeaf(recipe, 0, {
          holderKind: 'participant',
          participantId: '44'.repeat(32),
        }))],
        digestProvider,
      });
      return 'unexpected-accept';
    case 'identical-proof-reuse': {
      const counter = createExploratoryV3CohortMerkleCapsuleCounter();
      const record = {
        canonicalLeafEntry: leaves[0],
        cohortRef: typedReference('custody-cohort', 0x77),
        descriptor: tree.descriptor,
        digestProvider,
        proof: tree.proofs[0],
      };
      counter.add(record);
      return counter.add(record).counted ? 'unexpected-count' : 'count-once';
    }
    case 'noncanonical-leaf-json':
      buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: [new TextEncoder().encode(JSON.stringify(fixtureLeaf(recipe, 0), null, 2))],
        digestProvider,
      });
      return 'unexpected-accept';
    case 'proof-extra-sibling': {
      const proof = new Uint8Array(tree.proofs[0].byteLength + 64);
      proof.set(tree.proofs[0]);
      proof[0] += 1;
      verify(leaves[0], tree.descriptor, proof);
      return 'unexpected-accept';
    }
    case 'proof-missing-sibling': {
      const proof = tree.proofs[0].subarray(0, tree.proofs[0].byteLength - 64);
      proof[0] -= 1;
      verify(leaves[0], tree.descriptor, proof);
      return 'unexpected-accept';
    }
    case 'proof-sibling-reorder': {
      const proof = tree.proofs[0].slice();
      const first = proof.slice(1, 65);
      proof.copyWithin(1, 65, 129);
      proof.set(first, 65);
      verify(leaves[0], tree.descriptor, proof);
      return 'unexpected-accept';
    }
    case 'reordered-leaf-index':
      buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: [leaves[1], leaves[0]],
        digestProvider,
      });
      return 'unexpected-accept';
    case 'share-fragment-type-swap': {
      const leaf = fixtureLeaf(recipe, 0);
      [leaf.shareDigest, leaf.fragmentDigest] = [leaf.fragmentDigest, leaf.shareDigest];
      buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: [canonicalizeJsonToBytes(leaf)],
        digestProvider,
      });
      return 'unexpected-accept';
    }
    case 'tree-profile-case-alias':
      verify(leaves[0], {
        ...tree.descriptor,
        treeProfileId: tree.descriptor.treeProfileId.toLowerCase(),
      });
      return 'unexpected-accept';
    case 'tree-size-256':
      buildExploratoryV3CohortMerkleTree({
        canonicalLeafEntries: fixtureLeaves(recipe, 256),
        digestProvider,
      });
      return 'unexpected-accept';
    case 'tree-size-zero':
      buildExploratoryV3CohortMerkleTree({ canonicalLeafEntries: [], digestProvider });
      return 'unexpected-accept';
    default:
      assert.fail(`unknown Merkle corpus negative case ${id}`);
  }
}

test('JavaScript matches every committed Merkle rejection class and duplicate result', async (t) => {
  for (const vector of corpus.negativeCases) {
    await t.test(vector.id, () => {
      let result;
      try {
        result = runNegativeCase(vector.id);
      } catch (error) {
        result = error?.code;
      }
      assert.equal(result, vector.expected);
    });
  }
});
