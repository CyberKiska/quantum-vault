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

test('v3 construction gates record blockers without enabling bytes', async () => {
  const report = await runV3ConstructionGateCheck();
  assert.deepEqual(report, { gates: 5, open: 4, partial: 1, enabledBytes: 0 });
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

test('construction gate verification rejects prototype erasure behavior as normative V3', async () => {
  const inputs = await loadInputs();
  const gate = inputs.gateRegistry.gates.find((entry) => entry.id === 'erasure-codec-profile');
  gate.candidate = { codec: 'prototype-vendored-rs' };
  assert.throws(
    () => verifyV3ConstructionGates(inputs),
    /prototype erasure behavior must not become a V3 candidate profile/,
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
