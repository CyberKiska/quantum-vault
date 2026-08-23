import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3CorpusManifestCheck,
  verifyV3CorpusManifest,
} from '../../scripts/verify-v3-corpus-manifest.mjs';

async function loadInputs() {
  const index = JSON.parse(await readFile('docs/schema/corpus/v3/index.json', 'utf8'));
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/review-invariants.json', 'utf8'));
  return { index, invariantIds: registry.invariants };
}

test('v3 corpus manifest covers every review invariant and all three lanes', async () => {
  const report = await runV3CorpusManifestCheck();
  assert.equal(report.invariants, 55);
  assert.equal(report.plannedCases, 165);
  assert.equal(report.criticalCases, 13);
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
