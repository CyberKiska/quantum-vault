import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  inspectAdrMarkdown,
  runV3AdrCompletenessCheck,
  verifyV3AdrCompleteness,
} from '../../scripts/verify-v3-adr-completeness.mjs';

async function loadInputs() {
  const directory = 'docs/schema/v3/registry';
  const readJson = async (name) => JSON.parse(await readFile(`${directory}/${name}`, 'utf8'));
  return {
    ledger: await readJson('adr-completeness.json'),
    dependencies: await readJson('adr-dependencies.json'),
    reviewDispositions: await readJson('review-dispositions.json'),
  };
}

test('v3 ADR completeness snapshot reports every acceptance blocker without enabling bytes', async () => {
  const report = await runV3AdrCompletenessCheck();
  assert.deepEqual(report, {
    adrs: 16,
    recordsWithMissingHeaders: 12,
    recordsWithMissingAreas: 6,
    unassignedOrMissingDecisionOwners: 16,
    unassignedOrMissingReviewers: 16,
    acceptanceEligible: 0,
    internalVerified: false,
  });
});

test('ADR completeness verification rejects an omitted decision record', async () => {
  const inputs = await loadInputs();
  inputs.ledger.records.splice(4, 1);
  assert.throws(() => verifyV3AdrCompleteness(inputs), /ADR completeness record set mismatch/);
});

test('ADR completeness verification rejects mechanical promotion to acceptance eligibility', async () => {
  const inputs = await loadInputs();
  inputs.ledger.records[0].acceptanceEligible = true;
  assert.throws(
    () => verifyV3AdrCompleteness(inputs),
    /cannot become acceptance-eligible through a mechanical audit/,
  );
});

test('ADR completeness verification rejects invented ownership that contradicts review dispositions', async () => {
  const inputs = await loadInputs();
  inputs.ledger.records[0].ownerStates.decisionOwner = 'named';
  assert.throws(
    () => verifyV3AdrCompleteness(inputs),
    /contradicts unassigned review ownership/,
  );
});

test('ADR heading scanner distinguishes missing structure from semantic review', () => {
  const markdown = `# ADR 999 — Synthetic\n\nStatus: proposed\nFormat generation: v3\nAcceptance dependencies: None\nBlocks: test\nSupersedes: None\n\n## Decision\n\nCandidate text.\n\n## Primary sources\n\nA source.\n`;
  const record = inspectAdrMarkdown(markdown, { adr: '999', grammarPreimageApplicable: true });
  assert.deepEqual(record.missingAreas, ['claimsNonclaims', 'grammarPreimage', 'limits', 'openBlockers', 'vectors']);
  assert.deepEqual(record.missingHeaders, [
    'decisionOwner',
    'implementationOwner',
    'independentReviewers',
    'lastUpdated',
    'supersededBy',
  ]);
  assert.equal(record.semanticCompleteness, 'not-independently-reviewed');
  assert.equal(record.acceptanceEligible, false);
});

test('ADR completeness verification requires rationale for every non-applicable grammar lane', async () => {
  const inputs = await loadInputs();
  delete inputs.ledger.grammarPreimageNotApplicableRationales['014'];
  assert.throws(
    () => verifyV3AdrCompleteness(inputs),
    /not-applicable rationales must exactly cover non-applicable ADRs/,
  );
});
