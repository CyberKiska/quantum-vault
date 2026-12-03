import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const EXPECTED_GATES = [
  'aes-kw-fixed-dek',
  'control-closure-carrier',
  'erasure-codec-profile',
  'recipient-key-path',
  'signature-suite',
];
const OPEN_STATUSES = new Set([
  'blocked-portable-key-profile-unqualified',
  'blocked-portable-key-profile-unselected',
  'blocked-independent-implementation-evidence',
  'blocked-profile-unselected',
  'blocked-provider-and-purpose-qualification',
  'blocked-suite-unselected',
  'deferred-owner-decisions-absent',
  'partial-public-probe-only',
]);
const AUTHORITATIVE_CONSTRUCTION_GATE_TRANSITION_SHA3_512 =
  '40f0768aff0deb84b96959e5dd31fb16eab5a4d4697f941a16a8018a088c59583bc21edfeddbb33ab751e94d94ed0173509446c761bc8b43041bb48faf0930a2';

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

function assertAuthoritativeConstructionGateTransitionContract(gateRegistry) {
  const projection = structuredClone(gateRegistry);
  // The registry-level decision status is the only field permitted to change at
  // the G0 phase transition. Gate semantics and blocker/evidence claims remain
  // byte-for-byte JCS-bound by this projection.
  projection.status = 'phase-transition-status';
  const actualDigest = createHash('sha3-512')
    .update(canonicalizeJsonToBytes(projection))
    .digest('hex');
  assert(
    actualDigest === AUTHORITATIVE_CONSTRUCTION_GATE_TRANSITION_SHA3_512,
    'construction-gates transition-invariant registry contract digest mismatch',
  );
}

export function verifyV3ConstructionGates(
  { gateRegistry, algorithms, signaturePurposes, providerOperations, providerCandidates },
  { validationMode = 'groundwork' } = {},
) {
  assert(gateRegistry.format === 'quantum-vault-v3-construction-gate-registry/v1', 'construction gate registry format mismatch');
  const registryStatusesByMode = {
    groundwork: ['prototype-gates-open'],
    progress: ['accepted-disabled', 'prototype-gates-open'],
    'accepted-disabled': ['accepted-disabled'],
  };
  const allowedRegistryStatuses = registryStatusesByMode[validationMode];
  assert(allowedRegistryStatuses, `unknown construction-gate validation mode ${validationMode}`);
  assert(allowedRegistryStatuses.includes(gateRegistry.status), `construction gate registry status is invalid for ${validationMode}`);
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
  const candidateDecisionStatuses = validationMode === 'groundwork'
    ? ['proposed-disabled']
    : validationMode === 'progress'
      ? ['accepted-disabled', 'proposed-disabled']
      : ['accepted-disabled'];
  for (const id of [
    'QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1',
    'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
  ]) {
    assert(
      candidateDecisionStatuses.includes(algorithmEntries.get(id)?.eligibility),
      `${id} must remain disabled with a phase-consistent decision status while AES-KW is gated`,
    );
  }
  const mlDsaAlgorithm = algorithmEntries.get('ML-DSA-87-FIPS204-PURE-v1');
  assert(candidateDecisionStatuses.includes(mlDsaAlgorithm?.eligibility),
    'ML-DSA-87 suite must remain disabled with a phase-consistent decision status');
  assert(mlDsaAlgorithm?.kind === 'signature-suite'
    && mlDsaAlgorithm?.standardEdition === 'NIST-FIPS-204-final-2024-08-13'
    && mlDsaAlgorithm?.parameterSet === 'ML-DSA-87'
    && mlDsaAlgorithm?.mode === 'Pure-ML-DSA'
    && mlDsaAlgorithm?.nativeContextHex === ''
    && mlDsaAlgorithm?.prehashAllowed === false
    && mlDsaAlgorithm?.publicKeyBytes === 2592
    && mlDsaAlgorithm?.signatureBytes === 4627
    && mlDsaAlgorithm?.keyObjectProfile === 'quantum-vault-v3-ml-dsa-87-key-profile/v1',
  'ML-DSA-87 suite registry contract mismatch');
  assert(!algorithms.algorithms.some((entry) => /SLH-DSA/.test(entry.id)),
    'SLH-DSA must remain unregistered while its exact suite is unselected');
  const allowedPurposeEligibility = [...candidateDecisionStatuses, 'reserved-disabled'];
  assert(signaturePurposes.purposes.every((entry) => allowedPurposeEligibility.includes(entry.eligibility)), 'signature purpose row became enabled or retained a phase-inconsistent decision status before suite acceptance');

  const operationIndex = new Map(providerOperations.operations.map((entry) => [entry.id, entry]));
  for (const id of ['aes-256-kw-wrap-32', 'aes-256-kw-unwrap-32']) {
    assert(
      candidateDecisionStatuses.includes(operationIndex.get(id)?.status),
      `${id} must remain disabled with a phase-consistent decision status`,
    );
  }
  for (const id of ['ml-dsa-sign', 'ml-dsa-verify']) {
    assert(candidateDecisionStatuses.includes(operationIndex.get(id)?.status),
      `${id} must remain disabled with a phase-consistent decision status`);
  }
  for (const id of ['slh-dsa-sign', 'slh-dsa-verify']) {
    assert(operationIndex.get(id)?.status === 'reserved-disabled', `${id} must remain reserved-disabled`);
  }

  const bundledPq = providerCandidates.providers.find((entry) => entry.id === 'browser-noble-pq-0.7.1');
  assert(bundledPq?.qualification === 'fail', 'browser PQ provider must remain failed while its hard audit predicate is open');
  assert(bundledPq?.releaseDisposition === 'unsupported-for-release', 'browser PQ provider must remain unsupported for release');

  const recipient = gateRegistry.gates.find((gate) => gate.id === 'recipient-key-path');
  assert(recipient.status === 'blocked-portable-key-profile-unqualified', 'recipient-key gate must distinguish selected semantics from provider/recovery qualification');
  assert(recipient.candidate.kem === 'ML-KEM-1024-FIPS203-v1'
    && recipient.candidate.canonicalPublicEncodingId === 'ML-KEM-1024-RAW-EK-v1'
    && recipient.candidate.publicImportWrapperEncodingId === 'ML-KEM-1024-RFC9935-SPKI-DER-v1'
    && recipient.candidate.portablePrivateInterchangeEncodingId === 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1'
    && recipient.candidate.portablePrivateProtection === 'unprotected-sensitive-interchange-only', 'recipient-key gate must bind the exact ADR 005 candidate encodings and non-protection claim');
  assert(!recipient.blockers.includes('portable-private-key-object-unselected'), 'recipient-key gate cannot retain the closed representation-selection blocker');
  assert(recipient.candidate.generatedProtectedKeyProfile === null, 'protected recipient-key profile must remain unselected');
  assert(recipient.candidate.passwordFallbackAllowed === false, 'password fallback must remain forbidden');
  const erasure = gateRegistry.gates.find((gate) => gate.id === 'erasure-codec-profile');
  assert(erasure.status === 'blocked-independent-implementation-evidence',
    'erasure profile selection must not be mistaken for implementation evidence');
  assert(erasure.candidate.profileId === 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1'
    && erasure.candidate.codecCode === 1
    && erasure.candidate.fieldPolynomial === '0x11d'
    && erasure.candidate.primitiveElement === '0x02'
    && erasure.candidate.generator === 'G=inverse(V[:,0..k-1])*V[:,0..n-1]'
    && erasure.candidate.sourceSymbolBytes === 4096
    && erasure.candidate.minimumRecoveryCount === 2
    && erasure.candidate.maximumRecoveryCount === 254
    && erasure.candidate.minimumFragmentCount === 3
    && erasure.candidate.maximumFragmentCount === 255
    && erasure.candidate.qvfrMagic === 'QVFR'
    && erasure.candidate.qvfrHeaderBytes === 36
    && erasure.candidate.fragmentMinimumBytes === 4132
    && erasure.candidate.fragmentMaximumBytes === 8_590_659_620
    && erasure.candidate.profileRegistryPath === 'docs/schema/v3/m2/wire-profiles.json'
    && erasure.candidate.mathematicsKatPath === 'docs/schema/corpus/v3/m2/mathematics.kat.json',
  'erasure gate candidate differs from the exact proposed-disabled QVFR profile');
  assert(erasure.blockers.includes('prototype-erasure-code-is-not-normative')
    && erasure.blockers.includes('independent-js-rust-codec-parity-absent'),
  'erasure gate must reject the prototype codec and retain independent parity as a blocker');
  const controlClosure = gateRegistry.gates.find((gate) => gate.id === 'control-closure-carrier');
  assert(controlClosure.ownerAdrs.includes('110') && controlClosure.ownerAdrs.includes('120'), 'later control/evidence carriers must retain future owner gates');
  assert(controlClosure.candidate === null, 'future control-closure carrier bytes must remain unselected');
  const signature = gateRegistry.gates.find((gate) => gate.id === 'signature-suite');
  assert(signature.status === 'blocked-provider-and-purpose-qualification',
    'signature gate must distinguish selected semantics from provider and purpose qualification');
  assert(signature.candidate.suiteId === 'ML-DSA-87-FIPS204-PURE-v1'
    && signature.candidate.suiteCode === 1
    && signature.candidate.standardEdition === 'NIST-FIPS-204-final-2024-08-13'
    && signature.candidate.parameterSet === 'ML-DSA-87'
    && signature.candidate.mode === 'Pure-ML-DSA'
    && signature.candidate.nativeContextHex === ''
    && signature.candidate.prehashAllowed === false
    && signature.candidate.publicKeyBytes === 2592
    && signature.candidate.signatureBytes === 4627
    && signature.candidate.keyObjectGenerationId === 'QV-KEY-OBJECT-GENERATION-1'
    && signature.candidate.canonicalPublicEncodingId === 'ML-DSA-87-RAW-PK-v1'
    && signature.candidate.publicImportWrapperEncodingId === 'ML-DSA-87-RFC9881-SPKI-DER-v1'
    && signature.candidate.wrapperMagicAscii === 'QVSG'
    && signature.candidate.wrapperVersion === 1
    && signature.candidate.formatGeneration === 3
    && signature.candidate.producerContractId === 'QV-QUANTUM-SIGNER-ML-DSA-87-v1',
  'signature gate candidate suite, key, and wrapper contract mismatch');
  assert(!signature.blockers.some((blocker) => /unselected/.test(blocker)),
    'signature gate cannot retain a closed selection blocker');

  assertAuthoritativeConstructionGateTransitionContract(gateRegistry);

  return {
    gates: gateIds.length,
    open: gateRegistry.gates.filter((gate) => gate.status !== 'partial-public-probe-only').length,
    partial: gateRegistry.gates.filter((gate) => gate.status === 'partial-public-probe-only').length,
    enabledBytes: gateRegistry.gates.filter((gate) => gate.bytesEnabled).length,
  };
}

export async function runV3ConstructionGateCheck({ registryDir, rootDir, phase } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(resolvedRoot, 'docs/schema/v3/registry');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRoot, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const readJson = async (name) => readJsonStrict(resolve(resolvedRegistryDir, name));
  return verifyV3ConstructionGates({
    gateRegistry: await readJson('construction-gates.json'),
    algorithms: await readJson('algorithms.json'),
    signaturePurposes: await readJson('signature-purposes.json'),
    providerOperations: await readJson('provider-operations.json'),
    providerCandidates: await readJson('provider-candidates.json'),
  }, { validationMode });
}

async function main() {
  const report = await runV3ConstructionGateCheck();
  console.log(`V3 construction gates: VALID PHASE STATE (${report.gates} gates: ${report.open} blocked/deferred, ${report.partial} partial public probe, ${report.enabledBytes} byte paths enabled)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 construction gates: FAIL: ${error.message}`);
    process.exit(1);
  });
}
