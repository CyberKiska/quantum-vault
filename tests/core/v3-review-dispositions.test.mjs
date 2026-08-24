import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3ReviewDispositionCheck,
  verifyV3ReviewDispositions,
  verifyV3ReviewProgress,
} from '../../scripts/verify-v3-review-dispositions.mjs';
import { runV3ReviewStateCheck } from '../../scripts/verify-v3-review-state.mjs';

async function loadInputs() {
  const registryDirectory = 'docs/schema/v3/registry';
  const readRegistry = async (name) => JSON.parse(await readFile(`${registryDirectory}/${name}`, 'utf8'));
  return {
    ledger: await readRegistry('review-dispositions.json'),
    findingsRegistry: await readRegistry('review-findings.json'),
    dependencies: await readRegistry('adr-dependencies.json'),
    reviewInvariants: await readRegistry('review-invariants.json'),
    corpusIndex: JSON.parse(await readFile('docs/schema/corpus/v3/index.json', 'utf8')),
  };
}

test('live v3 review dispositions are valid for the declared review phase', async () => {
  const { phase } = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  if (phase === 'g0-groundwork' || phase === 'm1-exploratory') {
    const report = await runV3ReviewDispositionCheck();
    assert.deepEqual(report, {
      decisions: 16,
      findings: 10,
      openBlocking: 10,
      unassignedFindings: 10,
      unregisteredInvariantReferences: 0,
      signedOffGates: 0,
      enabledBytes: 0,
    });
    return;
  }
  if (phase === 'g0-review') {
    const inputs = await loadInputs();
    if (inputs.ledger.status === 'g0-accepted-later-gates-blocked') {
      const report = await runV3ReviewStateCheck();
      assert.equal(report.phase, 'g0-review');
      assert.equal(report.requireProgressState, true);
      return;
    }
    const report = await runV3ReviewProgressCheck();
    assert.equal(report.decisions, 16);
    assert(report.acceptedDecisions >= 0 && report.acceptedDecisions <= 16);
    assert(report.closedG0Findings >= 0 && report.closedG0Findings <= 5);
    return;
  }
  const report = await runV3ReviewStateCheck();
  assert.equal(report.phase, 'm1-implementation');
  assert.equal(report.requireG0Readiness, true);
});

test('review disposition verification rejects an omitted finding', async () => {
  const inputs = await loadInputs();
  inputs.ledger.findings.splice(2, 1);
  assert.throws(() => verifyV3ReviewDispositions(inputs), /review finding set mismatch/);
});

test('review disposition v2 rejects legacy format and decision shape replay', async () => {
  const legacyFormat = await loadInputs();
  legacyFormat.ledger.format = 'quantum-vault-v3-review-disposition-registry/v1';
  assert.throws(() => verifyV3ReviewDispositions(legacyFormat), /format mismatch/);

  const legacyDecision = await loadInputs();
  delete legacyDecision.ledger.decisionDispositions[0].implementationPrincipal;
  legacyDecision.ledger.decisionDispositions[0].implementationOwner = 'module-team';
  assert.throws(() => verifyV3ReviewDispositions(legacyDecision), /decision disposition member set mismatch/);
});

test('review dispositions cannot weaken a bundle-bound finding definition', async () => {
  const inputs = await loadInputs();
  inputs.ledger.findings[2].riskAcceptanceAllowed = true;
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /alters its immutable finding definition/,
  );
});

test('review disposition verification requires exact disclosure of invariant registry conflicts', async () => {
  const inputs = await loadInputs();
  inputs.reviewInvariants.invariants = inputs.reviewInvariants.invariants.filter(
    (id) => id !== 'INV-PROVIDER-AUDIT-001',
  );
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /review and corpus invariant sets differ|must exactly report finding\/registry conflicts/,
  );
});

test('review disposition verification rejects a gate sign-off while findings remain open', async () => {
  const inputs = await loadInputs();
  const gate = inputs.ledger.gateSignoffs.find((entry) => entry.gate === 'G0');
  gate.status = 'accepted';
  gate.findingsClosed = true;
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /cannot claim findings are closed|cannot be signed off/,
  );
});

test('review disposition verification rejects invented ADR ownership or conforming bytes', async () => {
  const inputs = await loadInputs();
  inputs.ledger.decisionDispositions[0].accountableOwner = 'implementation-agent';
  inputs.ledger.decisionDispositions[0].implementationPrincipal = 'principal:invented-implementer';
  inputs.ledger.decisionDispositions[0].conformingBytesEnabled = true;
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /must not invent an accountable owner|must not invent an implementation principal|must not enable conforming bytes/,
  );
});

test('review disposition verification requires an honest closed private-revision placeholder', async () => {
  const inputs = await loadInputs();
  inputs.ledger.reviewRevision.digestValue = '00'.repeat(64);
  inputs.ledger.reviewRevision.mutableBranch = 'reworkV3';
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /private review revision binding must have an exact closed shape|must not invent a private review-bundle digest/,
  );
});

test('review progress validation permits truthful partial ownership and assignment progress', async () => {
  const inputs = await loadInputs();
  inputs.ledger.status = 'g0-review-in-progress';
  inputs.ledger.decisionDispositions[0].accountableOwner = 'principal:fixture-owner';
  inputs.ledger.decisionDispositions[0].independentReviewers = ['principal:fixture-reviewer'];
  inputs.ledger.findings[0].assignedOwner = 'principal:fixture-finding-owner';
  inputs.ledger.findings[0].ownerAssignmentStatus = 'assigned';
  assert.deepEqual(verifyV3ReviewProgress(inputs), {
    decisions: 16,
    acceptedDecisions: 0,
    closedG0Findings: 0,
  });
});

test('accepted review dispositions require a canonical implementation principal and reviewer separation', async () => {
  const missing = await loadInputs();
  missing.ledger.status = 'g0-review-in-progress';
  const decision = missing.ledger.decisionDispositions[0];
  decision.status = 'accepted';
  decision.accountableOwner = 'principal:fixture-owner';
  decision.independentReviewers = ['principal:fixture-reviewer'];
  decision.g0DecisionFindingsDispositioned = true;
  assert.throws(
    () => verifyV3ReviewProgress(missing),
    /requires an accountable implementation principal/,
  );

  decision.implementationPrincipal = 'principal:fixture-reviewer';
  assert.throws(
    () => verifyV3ReviewProgress(missing),
    /must differ from the decision owner and implementation principal/,
  );
});

test('review progress cannot self-assert terminal G0 acceptance or an accepted sign-off', async () => {
  const terminal = await loadInputs();
  terminal.ledger.status = 'g0-accepted-later-gates-blocked';
  assert.throws(() => verifyV3ReviewProgress(terminal), /cannot assert terminal G0 acceptance/);

  const signoff = await loadInputs();
  signoff.ledger.status = 'g0-review-in-progress';
  signoff.ledger.gateSignoffs[0].status = 'accepted';
  assert.throws(() => verifyV3ReviewProgress(signoff), /must remain blocked during nonterminal G0 review/);
});

test('review progress rejects unknown immutable finding references even when mutable and immutable copies agree', async () => {
  const inputs = await loadInputs();
  inputs.ledger.status = 'g0-review-in-progress';
  inputs.findingsRegistry.findings[1].invariantIds = ['INV-NOT-REGISTERED'];
  inputs.ledger.findings[1].invariantIds = ['INV-NOT-REGISTERED'];
  assert.throws(() => verifyV3ReviewProgress(inputs), /unknown invariant/);
});
