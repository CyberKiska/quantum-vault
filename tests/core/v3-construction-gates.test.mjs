import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3ConstructionGateCheck,
  verifyV3ConstructionGates,
} from '../../scripts/verify-v3-construction-gates.mjs';

async function loadInputs() {
  const directory = 'docs/schema/v3/registry';
  const readJson = async (name) => JSON.parse(await readFile(`${directory}/${name}`, 'utf8'));
  return {
    gateRegistry: await readJson('construction-gates.json'),
    algorithms: await readJson('algorithms.json'),
    signaturePurposes: await readJson('signature-purposes.json'),
    providerOperations: await readJson('provider-operations.json'),
    providerCandidates: await readJson('provider-candidates.json'),
  };
}

function promoteAcceptedDisabled(inputs) {
  inputs.gateRegistry.status = 'accepted-disabled';
  for (const entry of inputs.algorithms.algorithms) {
    if (entry.eligibility === 'proposed-disabled') entry.eligibility = 'accepted-disabled';
  }
  for (const entry of inputs.signaturePurposes.purposes) {
    if (entry.eligibility === 'proposed-disabled') entry.eligibility = 'accepted-disabled';
  }
  for (const entry of inputs.providerOperations.operations) {
    if (entry.status === 'proposed-disabled') entry.status = 'accepted-disabled';
  }
  return inputs;
}

test('v3 construction gates record blockers without enabling bytes', async () => {
  const report = await runV3ConstructionGateCheck();
  assert.deepEqual(report, { gates: 5, open: 4, partial: 1, enabledBytes: 0 });
});

test('accepted-disabled construction mode preserves later qualification blockers', async () => {
  const inputs = promoteAcceptedDisabled(await loadInputs());
  const report = verifyV3ConstructionGates(inputs, { validationMode: 'accepted-disabled' });
  assert.equal(report.enabledBytes, 0);
});

test('progress construction mode accepts only the status transition over the exact groundwork contract', async () => {
  const inputs = await loadInputs();
  inputs.gateRegistry.status = 'accepted-disabled';
  inputs.algorithms.algorithms.find((entry) => entry.eligibility === 'proposed-disabled').eligibility = 'accepted-disabled';
  inputs.signaturePurposes.purposes.find((entry) => entry.eligibility === 'proposed-disabled').eligibility = 'accepted-disabled';
  inputs.providerOperations.operations.find((entry) => entry.status === 'proposed-disabled').status = 'accepted-disabled';
  const report = verifyV3ConstructionGates(inputs, { validationMode: 'progress' });
  assert.equal(report.enabledBytes, 0);
});

test('accepted-disabled construction mode rejects a changed claim under an unchanged decision status', async () => {
  const inputs = promoteAcceptedDisabled(await loadInputs());
  inputs.gateRegistry.claimLimits[0] = 'prototype success accepts a construction';
  assert.throws(
    () => verifyV3ConstructionGates(inputs, { validationMode: 'accepted-disabled' }),
    /construction-gates transition-invariant registry contract digest mismatch/,
  );
});

test('construction gate verification fails closed on an unknown validation mode', async () => {
  const inputs = promoteAcceptedDisabled(await loadInputs());
  assert.throws(
    () => verifyV3ConstructionGates(inputs, { validationMode: 'acceptedish' }),
    /unknown construction-gate validation mode acceptedish/,
  );
});

test('groundwork construction mode rejects accepted-looking dependent decision rows', async () => {
  const inputs = await loadInputs();
  inputs.algorithms.algorithms.find(
    (entry) => entry.id === 'QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1',
  ).eligibility = 'accepted-disabled';
  assert.throws(
    () => verifyV3ConstructionGates(inputs, { validationMode: 'groundwork' }),
    /phase-consistent decision status while AES-KW is gated/,
  );
});

test('construction gate verification rejects public AES-KW success as final authentication', async () => {
  const inputs = await loadInputs();
  const gate = inputs.gateRegistry.gates.find((entry) => entry.id === 'aes-kw-fixed-dek');
  gate.requiredEvidence = gate.requiredEvidence.filter((entry) => entry !== 'slot-set-tag-and-payload-authentication-vectors');
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /must not treat KW integrity as final DEK authentication/,
  );
});

test('construction gate verification rejects a protected-key or password fallback invented before review', async () => {
  const inputs = await loadInputs();
  const gate = inputs.gateRegistry.gates.find((entry) => entry.id === 'recipient-key-path');
  gate.candidate.generatedProtectedKeyProfile = 'password-wrapped-v1';
  gate.candidate.passwordFallbackAllowed = true;
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /protected recipient-key profile must remain unselected|password fallback must remain forbidden/,
  );
});

test('construction gate verification rejects legacy or drifted erasure behavior as normative V3', async () => {
  const inputs = await loadInputs();
  const gate = inputs.gateRegistry.gates.find((entry) => entry.id === 'erasure-codec-profile');
  gate.candidate = { codec: 'prototype-vendored-rs' };
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /candidate differs from the exact proposed-disabled QVFR profile/,
  );
});

test('construction gate verification rejects drift in the selected disabled QSIG suite', async () => {
  const inputs = await loadInputs();
  const gate = inputs.gateRegistry.gates.find((entry) => entry.id === 'signature-suite');
  gate.candidate.nativeContextHex = '5156';
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /signature gate candidate suite, key, and wrapper contract mismatch|transition-invariant registry contract digest mismatch/,
  );
});

test('construction gate verification rejects any premature byte enablement', async () => {
  const inputs = await loadInputs();
  inputs.gateRegistry.gates[0].bytesEnabled = true;
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /must not enable bytes/,
  );
});
