import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const EXPECTED_GATES = [
  'aes-kw-fixed-dek',
  'control-closure-carrier',
  'erasure-codec-profile',
  'recipient-key-path',
  'signature-suite',
];
const OPEN_STATUSES = new Set([
  'blocked-portable-key-profile-unselected',
  'blocked-profile-unselected',
  'blocked-suite-unselected',
  'deferred-owner-decisions-absent',
  'partial-public-probe-only',
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertSortedUnique(values, label) {
  assert(Array.isArray(values), `${label} must be an array`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

export function verifyV3ConstructionGates({ gateRegistry, algorithms, signaturePurposes, providerOperations, providerCandidates }) {
  assert(gateRegistry.format === 'quantum-vault-v3-construction-gate-registry/v1', 'construction gate registry format mismatch');
  assert(gateRegistry.status === 'prototype-gates-open', 'construction gates must remain open');
  const gateIds = gateRegistry.gates.map((gate) => gate.id);
  assert(sameJson(gateIds, EXPECTED_GATES), 'construction gate set mismatch');
  for (const gate of gateRegistry.gates) {
    assert(OPEN_STATUSES.has(gate.status), `${gate.id} has a closed or unknown status`);
    assert(gate.bytesEnabled === false, `${gate.id} must not enable bytes`);
    assert(gate.releaseEnabled === false, `${gate.id} must not enable release`);
    assertSortedUnique(gate.ownerAdrs, `${gate.id}.ownerAdrs`);
    assert(gate.ownerAdrs.every((id) => /^\d{3}$/.test(id)), `${gate.id} has an invalid owner ADR`);
    assertSortedUnique(gate.availableEvidence, `${gate.id}.availableEvidence`);
    assertSortedUnique(gate.requiredEvidence, `${gate.id}.requiredEvidence`);
    assertSortedUnique(gate.blockers, `${gate.id}.blockers`);
    assert(gate.requiredEvidence.length > 0 && gate.blockers.length > 0, `${gate.id} must name evidence and blockers`);
  }

  const aesKw = gateRegistry.gates.find((gate) => gate.id === 'aes-kw-fixed-dek');
  assert(aesKw.status === 'partial-public-probe-only', 'AES-KW gate may claim only partial public probe evidence');
  assert(aesKw.candidate.algorithm === 'AES-256-KW', 'AES-KW candidate algorithm mismatch');
  assert(aesKw.candidate.plaintextBytes === 32 && aesKw.candidate.wrappedBytes === 40, 'AES-KW candidate must be exact 32-to-40-byte wrapping');
  assert(aesKw.candidate.aesKwpAllowed === false, 'AES-KWP must remain excluded');
  assert(aesKw.requiredEvidence.includes('slot-set-tag-and-payload-authentication-vectors'), 'AES-KW gate must not treat KW integrity as final DEK authentication');

  const algorithmEntries = new Map(algorithms.algorithms.map((entry) => [entry.id, entry]));
  for (const id of [
    'QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1',
    'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
  ]) {
    assert(algorithmEntries.get(id)?.eligibility === 'proposed-disabled', `${id} must remain disabled while AES-KW is gated`);
  }
  assert(!algorithms.algorithms.some((entry) => /(?:ML|SLH)-DSA/.test(entry.id)), 'signature algorithms must not be registered before suite selection');
  assert(signaturePurposes.purposes.every((entry) => ['proposed-disabled', 'reserved-disabled'].includes(entry.eligibility)), 'signature purpose row became enabled before suite acceptance');

  const operationIndex = new Map(providerOperations.operations.map((entry) => [entry.id, entry]));
  assert(operationIndex.get('aes-256-kw-wrap-32')?.status === 'proposed-disabled', 'AES-KW wrap operation must remain disabled');
  assert(operationIndex.get('aes-256-kw-unwrap-32')?.status === 'proposed-disabled', 'AES-KW unwrap operation must remain disabled');
  for (const id of ['ml-dsa-sign', 'ml-dsa-verify', 'slh-dsa-sign', 'slh-dsa-verify']) {
    assert(operationIndex.get(id)?.status === 'reserved-disabled', `${id} must remain reserved-disabled`);
  }

  const bundledPq = providerCandidates.providers.find((entry) => entry.id === 'browser-noble-pq-0.7.0');
  assert(bundledPq?.qualification === 'fail', 'browser PQ provider must remain failed while its hard audit predicate is open');
  assert(bundledPq?.releaseDisposition === 'unsupported-for-release', 'browser PQ provider must remain unsupported for release');

  const recipient = gateRegistry.gates.find((gate) => gate.id === 'recipient-key-path');
  assert(recipient.candidate.generatedProtectedKeyProfile === null, 'protected recipient-key profile must remain unselected');
  assert(recipient.candidate.passwordFallbackAllowed === false, 'password fallback must remain forbidden');
  const erasure = gateRegistry.gates.find((gate) => gate.id === 'erasure-codec-profile');
  assert(erasure.candidate === null, 'prototype erasure behavior must not become a V3 candidate profile');
  const controlClosure = gateRegistry.gates.find((gate) => gate.id === 'control-closure-carrier');
  assert(controlClosure.ownerAdrs.includes('110') && controlClosure.ownerAdrs.includes('120'), 'later control/evidence carriers must retain future owner gates');
  assert(controlClosure.candidate === null, 'future control-closure carrier bytes must remain unselected');

  return {
    gates: gateIds.length,
    open: gateRegistry.gates.filter((gate) => gate.status !== 'partial-public-probe-only').length,
    partial: gateRegistry.gates.filter((gate) => gate.status === 'partial-public-probe-only').length,
    enabledBytes: gateRegistry.gates.filter((gate) => gate.bytesEnabled).length,
  };
}

export async function runV3ConstructionGateCheck({ registryDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const readJson = async (name) => JSON.parse(await readFile(resolve(resolvedRegistryDir, name), 'utf8'));
  return verifyV3ConstructionGates({
    gateRegistry: await readJson('construction-gates.json'),
    algorithms: await readJson('algorithms.json'),
    signaturePurposes: await readJson('signature-purposes.json'),
    providerOperations: await readJson('provider-operations.json'),
    providerCandidates: await readJson('provider-candidates.json'),
  });
}

async function main() {
  const report = await runV3ConstructionGateCheck();
  console.log(`V3 construction gates: PASS (${report.gates} gates: ${report.open} blocked/deferred, ${report.partial} partial public probe, ${report.enabledBytes} byte paths enabled)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 construction gates: FAIL: ${error.message}`);
    process.exit(1);
  });
}
