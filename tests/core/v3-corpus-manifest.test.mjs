import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  extractReviewInvariantIds,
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
  assert.equal(report.invariants, 62);
  assert.equal(report.plannedCases, 186);
  assert.equal(report.criticalCases, 16);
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
