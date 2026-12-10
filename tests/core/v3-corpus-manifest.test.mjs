import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  extractReviewInvariantIds,
  runV3CorpusManifestCheck,
  verifyV3CorpusManifest,
  verifyV3PreimageVectorIndex,
  verifyV3ProviderKatCorpus,
} from '../../scripts/verify-v3-corpus-manifest.mjs';
import { runV3LiveCorpus } from '../../scripts/verify-v3-live-corpus.mjs';

async function loadInputs() {
  const index = JSON.parse(await readFile('docs/schema/corpus/v3/index.json', 'utf8'));
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/review-invariants.json', 'utf8'));
  return { index, invariantIds: registry.invariants };
}

test('v3 corpus manifest covers every review invariant and all three lanes', async () => {
  const report = await runV3CorpusManifestCheck();
  assert.equal(report.invariants, 62);
  assert.equal(report.plannedCases, 186);
  assert.equal(report.criticalCases, 16);
  assert.equal(report.preimageVectors, 21);
  assert.equal(report.compositionKats, 1);
  assert.equal(report.keyObjectKats, 1);
  assert.equal(report.providerKats, 5);
  assert.equal(report.providerNegativeCases, 16);
  assert.equal(report.formatDecoderCases, 23);
  assert.equal(report.merkleTrees, 9);
  assert.equal(report.merkleProofs, 294);
  assert.equal(report.merkleNegativeCases, 15);
  assert.equal(report.m2MathematicsKats, 1);
  assert.equal(report.m2CreationKats, 1);
  assert.equal(report.m2LocalSpoolContextKats, 1);
  assert.equal(report.m2SealedCarrierContextKats, 1);
  assert.equal(report.m2BinaryCorpusVectors, 159);
  assert.equal(report.m2BinaryCorpusNegatives, 89);
  assert.equal(report.releaseEvidenceInstances, 1);
  assert.equal(report.liveHandlers, 15);
});

test('live corpus plan rejects a missing implementation handler', async () => {
  await assert.rejects(
    runV3LiveCorpus({ handlerRegistry: new Map() }),
    /v3 live corpus handler mismatch/,
  );
});

test('live corpus plan rejects handler-to-vector substitution', async () => {
  const { index, invariantIds } = await loadInputs();
  index.liveExecution.handlers[0].path = index.liveExecution.handlers[1].path;
  assert.throws(
    () => verifyV3CorpusManifest(index, invariantIds),
    /handler inventory or result lanes mismatch|not bound to its manifest vector/,
  );
});

test('provider KAT corpus is byte-bound to executable vectors and a closed negative inventory', async () => {
  const corpus = JSON.parse(await readFile('docs/schema/corpus/v3/providers/public-kats.json', 'utf8'));
  assert.deepEqual(verifyV3ProviderKatCorpus(corpus), { negativeCases: 16, vectors: 5 });

  const mutated = structuredClone(corpus);
  mutated.vectors.kmac.l64Hex = '00'.repeat(8);
  assert.throws(() => verifyV3ProviderKatCorpus(mutated), /differs from executable public vectors/);

  const missingNegative = structuredClone(corpus);
  missingNegative.negativeCases.pop();
  assert.throws(() => verifyV3ProviderKatCorpus(missingNegative), /negative-case inventory mismatch/);
});

test('preimage corpus index rejects duplicate file and source-schema bindings', async () => {
  const index = JSON.parse(await readFile('docs/schema/corpus/v3/preimages/index.json', 'utf8'));
  index.vectors[1].katPath = index.vectors[0].katPath;
  assert.throws(
    () => verifyV3PreimageVectorIndex(index),
    /katPath is invalid|invalid or duplicate path/,
  );

  const duplicateSchema = JSON.parse(await readFile('docs/schema/corpus/v3/preimages/index.json', 'utf8'));
  duplicateSchema.sourceContract.schemas.splice(1, 0, structuredClone(duplicateSchema.sourceContract.schemas[0]));
  assert.throws(
    () => verifyV3PreimageVectorIndex(duplicateSchema),
    /duplicate paths/,
  );
});

test('corpus manifest rejects release-evidence carrier identity or status substitution', async () => {
  const { index, invariantIds } = await loadInputs();
  index.releaseEvidenceInstances.carrierSha3_512 = '0'.repeat(127);
  assert.throws(
    () => verifyV3CorpusManifest(index, invariantIds),
    /release-evidence instance record mismatch/,
  );

  const statusMutation = (await loadInputs()).index;
  statusMutation.releaseEvidenceInstances.status = 'release-evidence';
  assert.throws(
    () => verifyV3CorpusManifest(statusMutation, invariantIds),
    /release-evidence instance record mismatch/,
  );
});

test('corpus manifest rejects sealed-carrier context KAT identity or status substitution', async () => {
  const { index, invariantIds } = await loadInputs();
  index.m2SealedCarrierContextKat.sha3_512 = '0'.repeat(127);
  assert.throws(
    () => verifyV3CorpusManifest(index, invariantIds),
    /sealed-carrier context KAT record mismatch/,
  );

  const statusMutation = (await loadInputs()).index;
  statusMutation.m2SealedCarrierContextKat.status = 'conformance-evidence';
  assert.throws(
    () => verifyV3CorpusManifest(statusMutation, invariantIds),
    /sealed-carrier context KAT record mismatch/,
  );
});

test('review invariant extraction preserves compound identifiers', () => {
  assert.deepEqual(
    extractReviewInvariantIds('| `INV-CAP-001` | a |\n| `INV-PROVIDER-AUDIT-001` | b |\n| `INV-BROWSER-EXEC-001` | c |'),
    ['INV-BROWSER-EXEC-001', 'INV-CAP-001', 'INV-PROVIDER-AUDIT-001'],
  );
});

test('review invariant extraction rejects a recycled ledger-row identifier', () => {
  assert.throws(
    () => extractReviewInvariantIds('| `INV-SLOT-001` | first |\n| `INV-SLOT-001` | different |'),
    /duplicate invariant ledger IDs: INV-SLOT-001/,
  );
});

test('v3 corpus manifest rejects a missing language/lane expectation', async () => {
  const { index, invariantIds } = await loadInputs();
  delete index.invariants[0].cases.negative;
  assert.throws(
    () => verifyV3CorpusManifest(index, invariantIds),
    /must name positive, boundary, and negative cases/,
  );
});

test('v3 corpus manifest rejects loss of a required critical substitution case', async () => {
  const { index, invariantIds } = await loadInputs();
  index.criticalCases = index.criticalCases.filter((entry) => entry.requirement !== 'package-objectbag-substitution');
  assert.throws(
    () => verifyV3CorpusManifest(index, invariantIds),
    /critical corpus coverage mismatch/,
  );
});
