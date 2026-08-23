import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3ReviewDispositionCheck,
  verifyV3ReviewDispositions,
} from '../../scripts/verify-v3-review-dispositions.mjs';

async function loadInputs() {
  const registryDirectory = 'docs/schema/v3/registry';
  const readRegistry = async (name) => JSON.parse(await readFile(`${registryDirectory}/${name}`, 'utf8'));
  return {
    ledger: await readRegistry('review-dispositions.json'),
    dependencies: await readRegistry('adr-dependencies.json'),
    reviewInvariants: await readRegistry('review-invariants.json'),
    corpusIndex: JSON.parse(await readFile('docs/schema/corpus/v3/index.json', 'utf8')),
  };
}

test('v3 review disposition ledger reports all human and review blockers without enabling bytes', async () => {
  const report = await runV3ReviewDispositionCheck();
  assert.deepEqual(report, {
    decisions: 16,
    findings: 6,
    openBlocking: 6,
    unassignedFindings: 6,
    unregisteredInvariantReferences: 0,
    signedOffGates: 0,
    enabledBytes: 0,
  });
});

test('review disposition verification rejects an omitted finding', async () => {
  const inputs = await loadInputs();
  inputs.ledger.findings.splice(2, 1);
  assert.throws(() => verifyV3ReviewDispositions(inputs), /review finding set mismatch/);
});

test('review disposition verification requires exact disclosure of invariant registry conflicts', async () => {
  const inputs = await loadInputs();
  inputs.reviewInvariants.invariants = inputs.reviewInvariants.invariants.filter(
    (id) => id !== 'INV-PROVIDER-AUDIT-001',
  );
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /must exactly report finding\/registry conflicts/,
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
  inputs.ledger.decisionDispositions[0].conformingBytesEnabled = true;
  assert.throws(
    () => verifyV3ReviewDispositions(inputs),
    /must not invent an accountable owner|must not enable conforming bytes/,
  );
});
