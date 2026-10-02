import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  inspectAdrMarkdown,
  runV3AdrCompletenessCheck,
  runV3AdrProgressCheck,
  scanInternalAdrDirectory,
  verifyV3AdrProgress,
  verifyV3AdrCompleteness,
} from '../../scripts/verify-v3-adr-completeness.mjs';
import { privateHandoff } from '../helpers/private-handoff.mjs';

async function loadInputs() {
  const directory = 'docs/schema/v3/registry';
  const readJson = async (name) => JSON.parse(await readFile(`${directory}/${name}`, 'utf8'));
  return {
    ledger: await readJson('adr-completeness.json'),
    dependencies: await readJson('adr-dependencies.json'),
    reviewDispositions: await readJson('review-dispositions.json'),
  };
}

test('live v3 ADR state is valid for the declared review phase', async () => {
  const { phase } = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  if (phase === 'g0-groundwork' || phase === 'm1-exploratory') {
    const report = await runV3AdrCompletenessCheck();
    assert.deepEqual(report, {
      adrs: 16,
      recordsWithMissingHeaders: 0,
      recordsWithMissingAreas: 0,
      unassignedOrMissingDecisionOwners: 16,
      unassignedOrMissingReviewers: 16,
      acceptanceEligible: 0,
      internalVerified: false,
    });
    return;
  }
  const report = await runV3AdrProgressCheck();
  assert.equal(report.adrs, 16);
  assert(report.accepted >= 0 && report.accepted <= 16);
  assert(report.acceptanceEligible >= report.accepted && report.acceptanceEligible <= 16);
  if (phase === 'm1-implementation') {
    assert.equal(report.accepted, 16);
    assert.equal(report.acceptanceEligible, 16);
  }
});

test('ADR completeness verification rejects an omitted decision record', async () => {
  const inputs = await loadInputs();
  inputs.ledger.records.splice(4, 1);
  assert.throws(() => verifyV3AdrCompleteness(inputs), /ADR completeness record set mismatch/);
});

test('ADR completeness v2 rejects legacy format and implementation-owner state replay', async () => {
  const legacyFormat = await loadInputs();
  legacyFormat.ledger.format = 'quantum-vault-v3-adr-completeness-registry/v1';
  assert.throws(() => verifyV3AdrCompleteness(legacyFormat), /format mismatch/);

  const legacyState = await loadInputs();
  legacyState.ledger.records[0].ownerStates.implementationOwner = 'named';
  assert.throws(() => verifyV3AdrCompleteness(legacyState), /principal states member set mismatch/);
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
  const markdown = `# ADR 999 — Synthetic\n\nStatus: proposed\nFormat generation: v3\nGrammar/preimage applicability: applicable\nAcceptance dependencies: None\nBlocks: test\nSupersedes: None\n\n## Decision\n\nCandidate text.\n\n## Primary sources\n\nA source.\n`;
  const record = inspectAdrMarkdown(markdown, { adr: '999' });
  assert.deepEqual(record.missingAreas, ['claimsNonclaims', 'grammarPreimage', 'limits', 'openBlockers', 'vectors']);
  assert.deepEqual(record.missingHeaders, [
    'decisionOwner',
    'implementationPrincipal',
    'implementationScope',
    'independentReviewers',
    'lastUpdated',
    'supersededBy',
  ]);
  assert.equal(record.semanticCompleteness, 'not-independently-reviewed');
  assert.equal(record.acceptanceEligible, false);
});

test('ADR metadata scanning rejects duplicate headers instead of accepting last-write wins', () => {
  assert.throws(
    () => inspectAdrMarkdown([
      '# ADR 000 — duplicate',
      'Status: proposed',
      'Status: accepted',
      '',
      '## Claims and nonclaims',
    ].join('\n'), { adr: '000' }),
    /duplicate ADR metadata header "status"/,
  );
});

test('ADR completeness verification requires rationale for every non-applicable grammar lane', async () => {
  const inputs = await loadInputs();
  delete inputs.ledger.grammarPreimageNotApplicableRationales['014'];
  assert.throws(
    () => verifyV3AdrCompleteness(inputs),
    /not-applicable rationales must exactly cover non-applicable ADRs/,
  );
});

test('ADR applicability is derived from the private source and cannot be weakened in the ledger', privateHandoff, async () => {
  const inputs = await loadInputs();
  inputs.internalRecords = await scanInternalAdrDirectory('docs/internal/rework-v3/decisions');
  inputs.ledger.records[1].grammarPreimageApplicable = false;
  inputs.ledger.grammarPreimageNotApplicableRationales['001'] = 'synthetic ledger-only bypass rationale';
  assert.throws(() => verifyV3AdrCompleteness(inputs), /private ADR sources differ/);
});

test('an applicable ADR cannot self-exempt its grammar lane with generic prose', privateHandoff, async () => {
  const markdown = (await readFile('docs/internal/rework-v3/decisions/001-digest-profile.md', 'utf8'))
    .replace(
      'Grammar/preimage applicability: applicable',
      'Grammar/preimage applicability: not-applicable — this decision now claims that it defines no normative bytes',
    );
  assert.throws(
    () => inspectAdrMarkdown(markdown, { adr: '001' }),
    /differs from the verifier-owned G0 classification/,
  );
});

test('a verifier-classified non-applicable ADR cannot weaken its exact rationale', privateHandoff, async () => {
  const markdown = (await readFile('docs/internal/rework-v3/decisions/012-transaction-and-secret-release.md', 'utf8'))
    .replace(
      /Grammar\/preimage applicability: not-applicable — .+/,
      'Grammar/preimage applicability: not-applicable — this ADR does not define artifact bytes at this time',
    );
  assert.throws(
    () => inspectAdrMarkdown(markdown, { adr: '012' }),
    /differs from the verifier-owned G0 classification/,
  );
});

test('ADR progress validation permits one consistently accepted layer record', privateHandoff, async () => {
  const inputs = await loadInputs();
  inputs.internalRecords = await scanInternalAdrDirectory('docs/internal/rework-v3/decisions');
  inputs.ledger.status = 'g0-review-in-progress';
  const record = inputs.ledger.records[0];
  const source = inputs.internalRecords[0];
  const disposition = inputs.reviewDispositions.decisionDispositions[0];
  for (const target of [record, source]) {
    target.sourceStatus = 'accepted';
    target.ownerStates = { decisionOwner: 'named', implementationPrincipal: 'named', independentReviewers: 'named' };
    target.missingHeaders = [];
    target.missingAreas = [];
  }
  record.semanticCompleteness = 'independently-reviewed';
  record.acceptanceEligible = true;
  disposition.status = 'accepted';
  disposition.accountableOwner = 'principal:fixture-owner';
  disposition.implementationPrincipal = 'principal:fixture-implementer';
  disposition.independentReviewers = ['principal:fixture-reviewer'];
  disposition.g0DecisionFindingsDispositioned = true;
  source.sourceHeaders.decisionOwner = disposition.accountableOwner;
  source.sourceHeaders.implementationPrincipal = disposition.implementationPrincipal;
  source.sourceHeaders.independentReviewers = disposition.independentReviewers.join(', ');
  assert.deepEqual(verifyV3AdrProgress(inputs), {
    adrs: 16,
    accepted: 1,
    acceptanceEligible: 1,
  });
});

test('accepted ADRs require an exact canonical implementation principal distinct from reviewers', privateHandoff, async () => {
  const inputs = await loadInputs();
  inputs.internalRecords = await scanInternalAdrDirectory('docs/internal/rework-v3/decisions');
  inputs.ledger.status = 'g0-review-in-progress';
  const record = inputs.ledger.records[0];
  const source = inputs.internalRecords[0];
  const disposition = inputs.reviewDispositions.decisionDispositions[0];
  for (const target of [record, source]) {
    target.sourceStatus = 'accepted';
    target.ownerStates = { decisionOwner: 'named', implementationPrincipal: 'named', independentReviewers: 'named' };
    target.missingHeaders = [];
    target.missingAreas = [];
  }
  record.semanticCompleteness = 'independently-reviewed';
  record.acceptanceEligible = true;
  disposition.status = 'accepted';
  disposition.accountableOwner = 'principal:fixture-owner';
  disposition.implementationPrincipal = 'principal:fixture-implementer';
  disposition.independentReviewers = ['principal:fixture-implementer'];
  disposition.g0DecisionFindingsDispositioned = true;
  source.sourceHeaders.decisionOwner = disposition.accountableOwner;
  source.sourceHeaders.implementationPrincipal = disposition.implementationPrincipal;
  source.sourceHeaders.independentReviewers = disposition.independentReviewers.join(', ');

  assert.throws(
    () => verifyV3AdrProgress(inputs),
    /independent reviewers must differ from the decision owner and implementation principal/,
  );
});
