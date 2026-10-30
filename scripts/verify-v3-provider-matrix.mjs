import { createHash } from 'node:crypto';
import { access } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const ID = /^[a-z0-9][a-z0-9.-]*$/;
const DISABLED_CANDIDATE_OPERATION_STATUSES = new Set(['accepted-disabled', 'proposed-disabled']);
const BASE_EXECUTABLE_PROBES = [
  'boundary-lengths',
  'cancellation-cleanup',
  'error-normalization',
  'failure-no-fallback',
  'offline-production-bundle',
  'resource-concurrency',
];
const KMAC256_L256_CUSTOMIZATIONS = Object.freeze([
  'QV-v3 payload encryption key',
  'QV-v3 payload IV key',
  'QV-v3 sealed carrier key check',
  'QV-v3 sealed carrier record root',
  'QV-v3 sealed carrier IV key',
  'QV-v3 sealed carrier record key',
  'QV-v3 slot KEK',
  'QV-v3 slot-set tag',
  'QV-v3 slot-set tag key',
]);
const KMAC256_L64_CUSTOMIZATIONS = Object.freeze([
  'QV-v3 payload nonce prefix',
  'QV-v3 sealed carrier nonce prefix',
]);
const AUTHORITATIVE_OPERATION_SEMANTIC_CONTRACT_SHA3_512 = Object.freeze({
  'aes-256-gcm-decrypt': '4558bb894f51e4751463f68ed3269ba6837418b89e7d5eb7b6f72e500a8f1b9472d4b5de972ce315c284e0475d93b0ad043f366b74a8d4a53e7b5b9bffb011d9',
  'aes-256-gcm-encrypt': '203aa74c55f3d6fe511781e0908e705111769d06c2d0c176d1f30c0a346faedfe854e7fb5f271c472e597b26934b092609e0d4eb09927b33d15f973b4887ddb8',
  'aes-256-kw-unwrap-32': '4297c683127368cccad6de2a66ddb7311e8a4119a266e34da7db557bf7670c058a034a5ef9acee26a11f04237b84565b702ba350c19ab265f23e2ddbbfcd706f',
  'aes-256-kw-wrap-32': '4fd2951c11d66aaafbbdf6b3253013e40a92108c1656e39a67dde04675fead5af277eaa689124b3ae4cc77ef412e9d71384d54e80126945c3d37c56d4d76ae96',
  'kmac256-l256': '0ce7b1e24e360ca2db6657ad865361be993ecf48627e3822e1c600e5676f1647a44b539323164baac8e254008f8fcd805759e9259cf5b835b83b6c9eadad5da7',
  'kmac256-l64': '32d39b630569f52492a39cb5e69baa9e3c515c1dc22489042a1b7d1fe10141e0cdd0f4d583f3ec6669842b58621905afc63c4bb94c8374e09f9b8add9fc800c8',
  'ml-dsa-sign': '97076cd81fb1708607b58be1558dfdc8ce616aefceae485e91bfca1ea241af6063096d6a3ff868b52fdcadef0c49aa8af027294f7841100de48a3c1920f26bc3',
  'ml-dsa-verify': 'bb04463d88138f2f6f532a458a3f011986c9fed25958dc3dbaf85576f059ad1b3df29e3436a292cbc4d382b3d5773e7270fc29d599b3613e7a493db407f35892',
  'ml-kem-1024-decapsulate': '80d2ff2dce423351ab6126aad823897586ebbc062517edddbbd33b7dd2c33837624696918f0a59e258a42b1a8167b262353f37d3618c7eb7e75d28e8033a1a79',
  'ml-kem-1024-encapsulate': 'cd4e969aa2e9b3a63eede067bfea88f9de6d4c4e1966d689a4e2b179c515bf08f1af22fb2c56b4d356da54ba3929454a8d1c1bde3be83cf5ebd16d6c4f6420f9',
  'ml-kem-1024-keygen': '7536359b74eebbe3f516c07bb7e7f6a5f6dc733728432caa17a764da651a4410ec0f42280e5620dc4b18c5b42b51446663fe0acafac0226260616968d3c99f4f',
  'ml-kem-1024-seed-expand': 'c165800dedd3989582464b976f817e0a3e7a96bc587706b088d7ac37f2a747a5eb51d979aee5d60769f4fd4914b634f7cd02e620341c558d0d8bad89fc352fa5',
  'random-bytes': 'c888d29ecb07f9762b6847c4166361d01bdcc73887a7641ae493281474e587d890bab9f8deceb32cbc9a5106826883a7db938745653948678f3bde9238521643',
  'sha3-512-one-shot': '7b7cbc574929a7c5c798d273eaf1189efc2df5fb77173480bcd4ec981c31b9c4dd72f1c97d50ebe18b736e0218f58e2b7614d9f3a919726ff8e4f158f0ccc38b',
  'sha3-512-stream': '9e0b4ffc508235d36cf06e2e85797c30c0e57a5e07a8c7a2f15cd92e6a1bb82dc764ef05d5c98560f12360fa110b73a48ba64b74dd8e0a64552541615e20688b',
});
const AUTHORITATIVE_PROVIDER_REGISTRY_TRANSITION_SHA3_512 = Object.freeze({
  audit: '9619c1ec73c81b71f6cf3c64cc542bdf1a18f97ebb51a4e3aac4956b5f51b6a3047a02dd0307d861b3d21bfbb015858e99dcc02150b6169d54886474deea336d',
  candidates: '89d50f8a7f65fd392c4e6fd2b074f244188ef32b4599d92b88a25b41331b81d6918bc2190747fc81eeb11a2a1a788b42a0f5748c834b47574dd02fd96819087f',
  operations: '0e88a2d1afd0ccac9b45c3db64a79286ca3d6018c2b320820c039bb365a55891dd4016b2b656ff7b35bcd9146792eed5b5a86b037d4112b038d4664e9be86886',
  probes: '73f38fa8b4b64285d9f157f8e14b6ead007c0956cab88b8735da80f4be67030502c8ab592607ddc383ac9ea220c0381fb9a33e5ca037652f331d4fa25a332109',
});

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
  assert(values.every((value) => typeof value === 'string'), `${label} must contain strings`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

function assertSortedUniqueRecords(records, label) {
  assert(Array.isArray(records) && records.length > 0, `${label} must be a non-empty array`);
  const ids = records.map((record) => record.id);
  assert(ids.every((id) => ID.test(id)), `${label} contains an invalid ID`);
  assertSortedUnique(ids, `${label} IDs`);
}

function providerRegistryTransitionProjection(registryName, document) {
  const projection = structuredClone(document);
  // Only the registry decision state, and the proposed -> accepted decision
  // state of non-reserved operations, may change at G0. Candidate
  // qualifications, audit outcomes, probe semantics, and every other field are
  // deliberately preserved in the authoritative projection.
  projection.status = 'phase-transition-status';
  if (registryName === 'operations') {
    for (const operation of projection.operations) {
      if (operation.status === 'proposed-disabled' || operation.status === 'accepted-disabled') {
        operation.status = 'candidate-disabled';
      }
    }
  }
  return projection;
}

function assertAuthoritativeProviderRegistryTransitionContracts(registries) {
  for (const [registryName, expectedDigest] of Object.entries(AUTHORITATIVE_PROVIDER_REGISTRY_TRANSITION_SHA3_512)) {
    const actualDigest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(providerRegistryTransitionProjection(registryName, registries[registryName])))
      .digest('hex');
    assert(actualDigest === expectedDigest, `${registryName} transition-invariant provider registry contract digest mismatch`);
  }
}

function auditPredicatePasses(record) {
  if (!record) return false;
  if (record.findingDispositionStatus !== 'complete'
    || record.releaseDisposition !== 'supported-for-release') {
    return false;
  }
  if (!record.hardPredicateApplies) return true;
  const exactAudit = record.independentAuditStatus === 'pass-exact-scope';
  const reviewedDelta = record.independentAuditStatus === 'base-revision-covered'
    && record.deltaReviewStatus === 'independent-review-accepted';
  return exactAudit || reviewedDelta;
}

function nonviableCandidateEvaluation(issues) {
  return Object.freeze({
    candidateViable: false,
    candidateAssignments: Object.freeze([]),
    issues: Object.freeze([...issues]),
  });
}

// This evaluates disabled groundwork candidates only. It is deliberately not a
// production provider-plan resolver and grants no operation or release use.
export function evaluateDisabledCandidateProviderPlan({
  runtimeKind,
  operationIds,
  operations,
  providers,
  auditRecords,
}) {
  const issues = [];
  const assignments = [];
  const operationById = new Map();
  for (const operation of operations || []) {
    if (operationById.has(operation.id)) {
      issues.push(`${operation.id} has more than one operation-registry record`);
      continue;
    }
    operationById.set(operation.id, operation);
  }
  const auditByProvider = new Map();
  for (const record of auditRecords) {
    if (auditByProvider.has(record.providerId)) {
      issues.push(`${record.providerId} has more than one audit/disposition record`);
      continue;
    }
    auditByProvider.set(record.providerId, record);
  }

  if (operationIds.length === 0) {
    issues.push('disabled-candidate evaluation must contain at least one operation ID');
  }
  if (new Set(operationIds).size !== operationIds.length) {
    issues.push('disabled-candidate evaluation contains duplicate operation IDs');
  }

  for (const operationId of operationIds) {
    const operation = operationById.get(operationId);
    if (!operation) {
      issues.push(`${operationId} is not registered as a provider operation`);
      continue;
    }
    if (!DISABLED_CANDIDATE_OPERATION_STATUSES.has(operation.status)) {
      issues.push(`${operationId} is not an eligible proposed/accepted-disabled candidate operation`);
      continue;
    }
    const candidates = providers.filter((provider) => provider.runtimeKind === runtimeKind
      && provider.role === 'production-primary-candidate'
      && provider.operationIds.includes(operationId));
    if (candidates.length !== 1) {
      issues.push(`${runtimeKind}/${operationId} must resolve to exactly one primary candidate; found ${candidates.length}`);
      continue;
    }
    const provider = candidates[0];
    const audit = auditByProvider.get(provider.id);
    const hardPredicateRequired = provider.runtimeKind === 'browser'
      && provider.providerKind === 'bundled-library';
    if (audit?.hardPredicateApplies !== hardPredicateRequired) {
      issues.push(`${provider.id} audit hard-predicate applicability conflicts with provider kind/runtime`);
      continue;
    }
    if (provider.qualification !== 'qualified') {
      issues.push(`${provider.id} is not qualified`);
      continue;
    }
    if (provider.releaseDisposition !== 'supported-for-release') {
      issues.push(`${provider.id} is not supported for release`);
      continue;
    }
    if (!auditPredicatePasses(audit)) {
      issues.push(`${provider.id} fails its audit/release-disposition predicate`);
      continue;
    }
    assignments.push(Object.freeze({ operationId, providerId: provider.id }));
  }

  if (issues.length > 0) {
    return nonviableCandidateEvaluation(issues);
  }
  return Object.freeze({
    candidateViable: true,
    candidateAssignments: Object.freeze(assignments),
    issues: Object.freeze([]),
  });
}

export function verifyV3ProviderMatrix(
  { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry },
  { validationMode = 'groundwork' } = {},
) {
  assert(operationsRegistry.format === 'quantum-vault-v3-provider-operation-registry/v1', 'provider operation registry format mismatch');
  const statusProfiles = {
    groundwork: {
      audit: ['proposed-blocker-ledger'],
      candidates: ['proposed-disabled'],
      operations: ['proposed-disabled'],
      probes: ['planned-no-production-qualification'],
    },
    progress: {
      audit: ['accepted-blocker-ledger', 'proposed-blocker-ledger'],
      candidates: ['accepted-candidate-set-no-qualified-providers', 'proposed-disabled'],
      operations: ['accepted-disabled', 'proposed-disabled'],
      probes: ['accepted-qualification-plan-no-production-qualification', 'planned-no-production-qualification'],
    },
    'accepted-disabled': {
      audit: ['accepted-blocker-ledger'],
      candidates: ['accepted-candidate-set-no-qualified-providers'],
      operations: ['accepted-disabled'],
      probes: ['accepted-qualification-plan-no-production-qualification'],
    },
  };
  const allowedStatuses = statusProfiles[validationMode];
  assert(allowedStatuses, `unknown provider validation mode ${validationMode}`);
  assert(allowedStatuses.operations.includes(operationsRegistry.status), `provider operation registry status is invalid for ${validationMode}`);
  assertSortedUniqueRecords(operationsRegistry.operations, 'provider operations');

  assert(probesRegistry.format === 'quantum-vault-v3-provider-probe-registry/v1', 'provider probe registry format mismatch');
  assert(allowedStatuses.probes.includes(probesRegistry.status), `provider probe registry status is invalid for ${validationMode}`);
  assertSortedUniqueRecords(probesRegistry.probes, 'provider probes');
  const probeIds = new Set(probesRegistry.probes.map((probe) => probe.id));
  const executableProbeIds = new Set(probesRegistry.probes
    .filter((probe) => probe.evidenceKind === 'executable')
    .map((probe) => probe.id));
  assert(probesRegistry.probes.find((probe) => probe.id === 'api-version-hint')?.evidenceKind === 'hint-only', 'API/version evidence must remain hint-only');
  assert(probesRegistry.probes.find((probe) => probe.id === 'audit-scope-hard-predicate')?.evidenceKind === 'release-gate', 'audit scope must remain a release gate');
  const profileIds = Object.keys(probesRegistry.profiles);
  assertSortedUnique(profileIds, 'probe profile IDs');
  for (const profileId of profileIds) {
    const profileProbeIds = probesRegistry.profiles[profileId];
    assertSortedUnique(profileProbeIds, `probe profile ${profileId}`);
    for (const probeId of profileProbeIds) assert(probeIds.has(probeId), `${profileId} references unknown probe ${probeId}`);
    for (const required of BASE_EXECUTABLE_PROBES) {
      assert(profileProbeIds.includes(required), `${profileId} lacks baseline executable probe ${required}`);
    }
    assert(profileProbeIds.some((probeId) => executableProbeIds.has(probeId)), `${profileId} cannot rely only on hints`);
  }
  assert(probesRegistry.bundledBrowserAdditionalProbe === 'audit-scope-hard-predicate', 'bundled browser providers must require the hard audit predicate');

  const operationIds = new Set(operationsRegistry.operations.map((operation) => operation.id));
  for (const operation of operationsRegistry.operations) {
    const allowedOperationStatuses = validationMode === 'groundwork'
      ? ['proposed-disabled', 'reserved-disabled']
      : validationMode === 'progress'
        ? ['accepted-disabled', 'proposed-disabled', 'reserved-disabled']
        : ['accepted-disabled', 'reserved-disabled'];
    assert(allowedOperationStatuses.includes(operation.status), `${operation.id} is not disabled with a phase-consistent decision status`);
    assert(/^\d{3}$/.test(operation.ownerAdr), `${operation.id} has an invalid owner ADR`);
    assert(typeof operation.secretBearing === 'boolean', `${operation.id} lacks secret-bearing classification`);
    assert(typeof operation.deterministicForCompleteInputs === 'boolean', `${operation.id} lacks complete-input determinism classification`);
    assert(['none', 'provider-required-production-randomness'].includes(operation.randomnessOwnership), `${operation.id} has an invalid randomness ownership`);
    assert(
      operation.deterministicForCompleteInputs === (operation.randomnessOwnership === 'none'),
      `${operation.id} determinism and randomness ownership conflict`,
    );
    assert(probesRegistry.profiles[operation.probeProfile], `${operation.id} references unknown probe profile`);
  }
  assert(
    operationsRegistry.semanticContractVersion === 'quantum-vault-v3-provider-operation-semantics/v1',
    'provider operation semantic contract version mismatch',
  );
  assert(
    operationsRegistry.acceptedDisabledSemanticPolicy === 'all-candidate-operation-contracts-complete-with-no-blockers',
    'provider accepted-disabled semantic policy mismatch',
  );
  const candidateOperations = operationsRegistry.operations.filter((operation) => operation.status !== 'reserved-disabled');
  assert(
    sameJson(candidateOperations.map((operation) => operation.id), Object.keys(AUTHORITATIVE_OPERATION_SEMANTIC_CONTRACT_SHA3_512)),
    'candidate operation semantic-contract inventory mismatch',
  );
  const semanticBlockers = [];
  const acceptedSemanticBlockers = [];
  for (const operation of candidateOperations) {
    const contract = operation.semanticContract;
    assert(contract && typeof contract === 'object' && !Array.isArray(contract), `${operation.id} lacks an exact semantic contract`);
    const digest = createHash('sha3-512').update(canonicalizeJsonToBytes(contract)).digest('hex');
    assert(
      digest === AUTHORITATIVE_OPERATION_SEMANTIC_CONTRACT_SHA3_512[operation.id],
      `${operation.id} semantic contract differs from the reviewed standards-grounded contract`,
    );
    assert(['complete', 'incomplete-blocked'].includes(contract.closure), `${operation.id} has an invalid semantic closure`);
    assertSortedUnique(contract.blockers, `${operation.id}.semanticContract.blockers`);
    if (contract.closure === 'complete') {
      assert(contract.blockers.length === 0, `${operation.id} complete semantic contract retains blockers`);
    } else {
      assert(contract.blockers.length > 0, `${operation.id} incomplete semantic contract lacks a non-clearable blocker`);
      semanticBlockers.push(...contract.blockers.map((blocker) => `${operation.id}:${blocker}`));
    }
    if (operation.status === 'accepted-disabled'
      && (contract.closure !== 'complete' || contract.blockers.length !== 0)) {
      acceptedSemanticBlockers.push(
        ...contract.blockers.map((blocker) => `${operation.id}:${blocker}`),
      );
    }
  }
  assert(
    acceptedSemanticBlockers.length === 0,
    `accepted-disabled operations retain incomplete semantic contracts: ${acceptedSemanticBlockers.join(', ')}`,
  );
  if (operationsRegistry.status === 'accepted-disabled') {
    const nonacceptedCandidateIds = candidateOperations
      .filter((operation) => operation.status !== 'accepted-disabled')
      .map((operation) => operation.id);
    assert(
      nonacceptedCandidateIds.length === 0 && semanticBlockers.length === 0,
      `accepted-disabled provider operation registry requires every candidate operation to be accepted-disabled with complete unblocked semantics; nonaccepted=${nonacceptedCandidateIds.join(',')}; blockers=${semanticBlockers.join(',')}`,
    );
  }
  for (const operation of operationsRegistry.operations.filter((entry) => entry.status === 'reserved-disabled')) {
    assert(operation.semanticContract === undefined, `${operation.id} reserved operation must not masquerade as semantically closed`);
  }

  const aesGcmContracts = operationsRegistry.operations
    .filter((operation) => operation.id.startsWith('aes-256-gcm-'))
    .map((operation) => operation.semanticContract);
  for (const contract of aesGcmContracts) {
    assert(contract?.standardEdition === 'NIST-SP-800-38D-final-2007-11-28', 'AES-GCM must bind the dated final SP 800-38D edition');
    assert(
      contract?.laterRevisionDisposition === '2025-01-06-initial-pre-draft-call-obsoleted-2026-06-01;2026-06-01-second-pre-draft-call-no-draft-document-or-normative-bytes-available-or-incorporated',
      'AES-GCM must classify both SP 800-38D Rev. 1 pre-draft calls without incorporating nonexistent draft bytes',
    );
    assert(contract?.qvAadMaximumBytesPerInvocation === 4096
      && contract?.resourceProfile === 'quantum-vault-v3-resource-limit-profile/v1',
    'AES-GCM must bind the exact ADR 008 resource profile');
    assert(sameJson(contract?.compositionBindings?.map(({ id }) => id), [
      'payload-records-v1',
      'sealed-carrier-records-v1',
      'local-rollback-spool-records-v1',
    ]), 'AES-GCM must expose exactly the payload, sealed-carrier, and local-spool composition bindings');
    const payload = contract.compositionBindings[0];
    const sealed = contract.compositionBindings[1];
    const localSpool = contract.compositionBindings[2];
    assert(payload.status === 'proposed-disabled'
      && payload.compositionProfile === 'quantum-vault-v3-crypto-suite-composition/v1'
      && payload.aadPurpose === 'payload-chunk-aad/v1'
      && payload.aadFieldTable === '1:CANONICAL_JCS:exact-payload-header;2:UINT64:record-index;3:UINT64:plaintext-length;4:UINT64:ciphertext-length-excluding-tag;5:UINT64:record-count'
      && payload.nonceConstruction === 'kmac256-derived-8-byte-prefix-concatenated-with-u32be-record-index'
      && payload.recordBody === 'ciphertext-exact-declared-length-then-16-byte-tag'
      && payload.recordIndexMaximum === 16383,
    'AES-GCM payload composition binding mismatch');
    assert(sealed.status === 'proposed-disabled'
      && sealed.compositionProfile === 'quantum-vault-v3-m2-sealed-carrier-registry/v1'
      && sealed.compositionRegistry === 'docs/schema/v3/m2/sealed-carrier-registry.json'
      && sealed.recordKeyContextPurpose === 'sealed-carrier-record-key-context/v1'
      && sealed.aadPurpose === 'sealed-carrier-record-aad/v1'
      && sealed.aadFieldTable === '1:OCTETS:exact-complete-1668-byte-QVCS-header;2:UINT64:record-index;3:UINT64:plaintext-length;4:UINT64:ciphertext-length-excluding-tag;5:UINT64:record-count'
      && sealed.nonceConstruction === 'sealed-key-context-derived-8-byte-prefix-concatenated-with-u32be-record-index'
      && sealed.recordBody === 'ciphertext-exact-declared-length-then-16-byte-tag'
      && sealed.recordIndexMaximum === 12287,
    'AES-GCM sealed-carrier composition binding mismatch');
    assert(localSpool.status === 'proposed-disabled'
      && localSpool.compositionProfile === 'quantum-vault-v3-m2-wire-profile-registry/v1'
      && localSpool.compositionRegistry === 'docs/schema/v3/m2/wire-profiles.json'
      && localSpool.aadContextId === 'localRollbackSpoolRecordAad'
      && localSpool.aadPurpose === 'local-spool-record-aad/v1'
      && localSpool.aadFieldTable === '1:ASCII_ID:spool-purpose;2:OCTETS:purpose-specific-source-binding-SHA3-512-exact-64;3:UINT64:record-index;4:UINT64:record-count;5:UINT64:current-record-plaintext-length;6:UINT64:total-plaintext-length'
      && localSpool.nonceConstruction === 'fresh-qualified-CSPRNG-8-byte-spool-prefix-concatenated-with-u32be-record-index-under-one-fresh-32-byte-spool-key'
      && localSpool.recordBody === 'local-prefix-u32be-index-u32be-plaintext-length-then-ciphertext-of-identical-length-then-16-byte-tag'
      && localSpool.recordIndexMaximum === 16385,
    'AES-GCM local rollback-spool composition binding mismatch');
  }
  const aesGcmEncrypt = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-gcm-encrypt')?.semanticContract;
  const aesGcmDecrypt = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-gcm-decrypt')?.semanticContract;
  const payloadEncrypt = aesGcmEncrypt?.compositionBindings?.[0];
  const sealedEncrypt = aesGcmEncrypt?.compositionBindings?.[1];
  const localSpoolEncrypt = aesGcmEncrypt?.compositionBindings?.[2];
  const payloadDecrypt = aesGcmDecrypt?.compositionBindings?.[0];
  const sealedDecrypt = aesGcmDecrypt?.compositionBindings?.[1];
  const localSpoolDecrypt = aesGcmDecrypt?.compositionBindings?.[2];
  assert(aesGcmEncrypt?.qvPlaintextMaximumBytesPerInvocation === 1048576
    && payloadEncrypt?.plaintextMinimumBytesPerInvocation === 0
    && payloadEncrypt?.plaintextMaximumBytesPerInvocation === 1048576
    && payloadEncrypt?.totalDistinctPlaintextBytesPerKey === 17179869184
    && payloadEncrypt?.distinctMessageMaximumCountPerKey === 16384
    && payloadEncrypt?.encryptionInvocationMaximumCountPerMessage === 1,
  'AES-GCM encryption limits mismatch');
  assert(aesGcmDecrypt?.qvCiphertextMaximumBytesPerInvocation === 1048576
    && payloadDecrypt?.ciphertextMinimumBytesPerInvocation === 0
    && payloadDecrypt?.ciphertextMaximumBytesPerInvocation === 1048576
    && payloadDecrypt?.totalDistinctCiphertextBytesPerKey === 17179869184
    && payloadDecrypt?.distinctMessageMaximumCountPerKey === 16384,
  'AES-GCM decryption limits mismatch');
  assert(sealedEncrypt?.plaintextMinimumBytesPerInvocation === 1
    && sealedEncrypt?.plaintextMaximumBytesPerInvocation === 1048576
    && sealedEncrypt?.totalDistinctPlaintextBytesPerDerivedRecordKey === 1048576
    && sealedEncrypt?.distinctMessageMaximumCountPerDerivedRecordKey === 1
    && sealedEncrypt?.encryptionInvocationMaximumCountPerDerivedRecordKey === 1
    && sealedEncrypt?.nonceUniqueness === 'one-derived-record-key-and-one-derived-nonce-pair-binds-exactly-one-distinct-message;creation-must-never-repeat-encryption-under-that-pair'
    && sealedEncrypt?.providerFailureResult === 'abort-creation-no-carrier-output',
  'AES-GCM sealed-carrier encryption key/nonce-use contract mismatch');
  assert(sealedDecrypt?.ciphertextMinimumBytesPerInvocation === 1
    && sealedDecrypt?.ciphertextMaximumBytesPerInvocation === 1048576
    && sealedDecrypt?.totalDistinctCiphertextBytesPerDerivedRecordKey === 1048576
    && sealedDecrypt?.distinctMessageMaximumCountPerDerivedRecordKey === 1
    && sealedDecrypt?.repeatDecryption === 'permitted-only-for-the-byte-identical-nonce-aad-ciphertext-and-tag-of-the-one-message-bound-to-that-derived-record-key;successful-small-open-invokes-once;successful-large-open-invokes-exactly-twice;later-reopen-may-repeat-only-that-identical-message'
    && sealedDecrypt?.failureSchedule === 'increasing-record-index-fail-fast-per-pass;stop-after-first-pre-provider-validation-failure-tag-mismatch-provider-exception-or-cancellation;wipe-and-rollback;no-later-record-call;no-failing-index-disclosure'
    && sealedDecrypt?.carrierDependentProviderFailurePublicResult === 'locked-or-corrupt'
    && sealedDecrypt?.stagingPolicy === 'small-open-stage-without-release-until-all-tags-and-suite-verification;large-open-pass-one-discard-authenticated-plaintext-and-parse-nothing-pass-two-use-rollback-capable-no-release-transaction',
  'AES-GCM sealed-carrier repeat-decrypt, fail-fast, or no-release contract mismatch');
  assert(localSpoolEncrypt?.plaintextMinimumBytesPerInvocation === 1
    && localSpoolEncrypt?.plaintextMaximumBytesPerInvocation === 1048576
    && localSpoolEncrypt?.totalPlaintextMaximumBytesPerSpoolKey === 17181311000
    && localSpoolEncrypt?.distinctMessageMaximumCountPerSpoolKey === 16386
    && localSpoolEncrypt?.encryptionInvocationMaximumCountPerMessage === 1
    && sameJson(localSpoolEncrypt?.purposeSpecificLimits, [
      { spoolPurpose: 'authenticated-qvfr-from-qvct-source', totalPlaintextMaximumBytesPerSpoolKey: 8590659620, distinctMessageMaximumCountPerSpoolKey: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'authenticated-qvfr-from-qvcs-pass2', totalPlaintextMaximumBytesPerSpoolKey: 8590659620, distinctMessageMaximumCountPerSpoolKey: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'validated-qvrp-before-stage12-release', totalPlaintextMaximumBytesPerSpoolKey: 17179869184, distinctMessageMaximumCountPerSpoolKey: 16384, recordIndexMaximum: 16383 },
      { spoolPurpose: 'reconstructed-qvpl-before-payload-authentication', totalPlaintextMaximumBytesPerSpoolKey: 17181311000, distinctMessageMaximumCountPerSpoolKey: 16386, recordIndexMaximum: 16385 },
    ])
    && localSpoolEncrypt?.providerFailureResult.includes('staging-failed'),
  'AES-GCM local-spool encryption contract mismatch');
  assert(localSpoolDecrypt?.ciphertextMinimumBytesPerInvocation === 1
    && localSpoolDecrypt?.ciphertextMaximumBytesPerInvocation === 1048576
    && localSpoolDecrypt?.totalCiphertextMaximumBytesPerSpoolKey === 17181311000
    && localSpoolDecrypt?.distinctMessageMaximumCountPerSpoolKey === 16386
    && sameJson(localSpoolDecrypt?.purposeSpecificLimits, [
      { spoolPurpose: 'authenticated-qvfr-from-qvct-source', totalCiphertextMaximumBytesPerSpoolKey: 8590659620, distinctMessageMaximumCountPerSpoolKey: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'authenticated-qvfr-from-qvcs-pass2', totalCiphertextMaximumBytesPerSpoolKey: 8590659620, distinctMessageMaximumCountPerSpoolKey: 8193, recordIndexMaximum: 8192 },
      { spoolPurpose: 'validated-qvrp-before-stage12-release', totalCiphertextMaximumBytesPerSpoolKey: 17179869184, distinctMessageMaximumCountPerSpoolKey: 16384, recordIndexMaximum: 16383 },
      { spoolPurpose: 'reconstructed-qvpl-before-payload-authentication', totalCiphertextMaximumBytesPerSpoolKey: 17181311000, distinctMessageMaximumCountPerSpoolKey: 16386, recordIndexMaximum: 16385 },
    ])
    && localSpoolDecrypt?.repeatDecryption.includes('byte-identical-nonce-aad-ciphertext-and-tag')
    && localSpoolDecrypt?.failureResult.includes('staging-failed'),
  'AES-GCM local-spool decryption contract mismatch');

  const kmac64 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l64')?.semanticContract;
  const kmac256 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l256')?.semanticContract;
  for (const [contract, outputBits, outputBytes] of [[kmac64, 64, 8], [kmac256, 256, 32]]) {
    assert(contract?.keyBytes === 32, 'KMAC256 must use an exact 32-byte key');
    assert(contract?.outputBits === outputBits && contract?.outputBytes === outputBytes, 'KMAC256 fixed-output L/byte geometry mismatch');
    assert(contract?.xof === false && contract?.outputLengthCallerControlled === false, 'KMAC256 must prohibit XOF and caller-sized output');
    assert(contract?.qvInputMaximumBytes === 1048576
      && contract?.resourceProfile === 'quantum-vault-v3-resource-limit-profile/v1',
    'KMAC256 must bind the exact ADR 008 input ceiling');
  }
  assert(sameJson(kmac64.registeredCustomizations, KMAC256_L64_CUSTOMIZATIONS), 'kmac256-l64 customization set mismatch');
  assert(sameJson(kmac256.registeredCustomizations, KMAC256_L256_CUSTOMIZATIONS), 'kmac256-l256 customization set mismatch');

  const sha3OneShot = operationsRegistry.operations.find((operation) => operation.id === 'sha3-512-one-shot')?.semanticContract;
  const sha3Stream = operationsRegistry.operations.find((operation) => operation.id === 'sha3-512-stream')?.semanticContract;
  assert(sha3OneShot?.qvInputMaximumBytes === 16777216
    && sha3OneShot?.resourceProfile === 'quantum-vault-v3-resource-limit-profile/v1',
  'SHA3-512 one-shot input ceiling mismatch');
  assert(sha3Stream?.qvTotalInputMaximumBytes === 68719476736
    && sha3Stream?.qvUpdateMaximumBytes === 1048576
    && sha3Stream?.qvCancellationCheckMaximumBytes === 1048576
    && sha3Stream?.qvCooperativeYieldMaximumBytes === 4194304
    && sha3Stream?.resourceProfile === 'quantum-vault-v3-resource-limit-profile/v1',
  'SHA3-512 stream/cancellation ceilings mismatch');

  const aesKwWrap = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-kw-wrap-32')?.semanticContract;
  const aesKwUnwrap = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-kw-unwrap-32')?.semanticContract;
  assert(aesKwWrap?.kekBytes === 32 && aesKwWrap?.inputBytes === 32 && aesKwWrap?.outputBytes === 40, 'aes-256-kw-wrap-32 must bind exact 32-byte KEK and 32-to-40-byte geometry');
  assert(aesKwUnwrap?.kekBytes === 32 && aesKwUnwrap?.inputBytes === 40 && aesKwUnwrap?.outputBytes === 32, 'aes-256-kw-unwrap-32 must bind exact 32-byte KEK and 40-to-32-byte geometry');
  for (const contract of [aesKwWrap, aesKwUnwrap]) {
    assert(
      sameJson(contract?.standards, ['NIST-SP-800-38F-final-2012-12-13-KW', 'RFC-3394-2002-09']),
      'AES-KW must bind the exact final NIST and immutable RFC editions',
    );
    assert(
      contract?.nistRevisionDisposition === '2026-05-05-initial-preliminary-pre-draft-call-no-publication-or-normative-bytes-available-or-incorporated',
      'AES-KW must classify the SP 800-38F Rev. 1 pre-draft call without incorporating nonexistent publication bytes',
    );
    assert(
      contract?.rfcErrataDisposition === 'verified-editorial-3671-5777-6942-incorporated-held-284-8468-and-rejected-3358-3361-excluded',
      'AES-KW must bind the reviewed RFC 3394 errata set and disposition',
    );
    assert(contract?.defaultInitialValueHex === 'a6a6a6a6a6a6a6a6', 'AES-KW must bind the RFC 3394 default initial value');
    assert(contract?.alternativeInitialValueAllowed === false, 'AES-KW must reject alternative initial values');
    assert(contract?.paddingVariantAllowed === false, 'AES-KW must prohibit KWP');
  }
  assert(
    aesKwUnwrap?.assuranceBoundary === 'early-key-data-integrity-only-not-qv-context-authentication-or-authorization',
    'AES-KW unwrap must remain only an early key-data integrity check',
  );
  assert(
    aesKwUnwrap?.unwrapOutput === 'internal-authorized-secret-work-transaction-scoped-candidate-dek-only'
      && aesKwUnwrap?.candidateDekAcceptance === 'prohibited-until-slot-set-tag-authentication-and-conflicting-dek-checks-succeed'
      && aesKwUnwrap?.candidateDekExposure === 'never-exported-outside-authorized-open-or-payload-preserving-rewrap-transaction',
    'AES-KW unwrap must keep the candidate DEK internal to an authorized open or payload-preserving rewrap transaction',
  );
  assert(
    aesKwUnwrap?.openPathPlaintextRelease === 'staged-until-payload-gcm-and-complete-suite-verification-succeed',
    'AES-KW unwrap open path must not permit plaintext release before GCM and complete-suite verification',
  );
  assert(
    aesKwUnwrap?.rewrapPath === 'after-candidate-acceptance-preserve-payload-bytes-and-payload-id;new-or-replaced-slots-use-fresh-slot-ids-contexts-and-encapsulation-where-applicable;retained-byte-identical-slots-may-retain-exact-bytes;always-create-new-tag-envelope-and-state;never-inherit-approvals',
    'AES-KW unwrap rewrap path must distinguish fresh new/replaced slots from retained byte-identical slots while replacing tag, envelope, and state without approval inheritance',
  );
  assert(aesKwUnwrap?.integrityFailure === 'normalized-key-wrap-integrity-failed-no-key-output', 'AES-KW unwrap integrity failure must release no key bytes');

  const mlDsa = new Map(operationsRegistry.operations
    .filter((operation) => operation.id.startsWith('ml-dsa-'))
    .map((operation) => [operation.id, operation.semanticContract]));
  for (const contract of mlDsa.values()) {
    assert(contract?.standardEdition === 'NIST-FIPS-204-final-2024-08-13'
      && contract?.algorithm === 'ML-DSA'
      && contract?.parameterSet === 'ML-DSA-87'
      && contract?.signatureSuiteId === 'ML-DSA-87-FIPS204-PURE-v1',
    'ML-DSA operations must bind the dated final FIPS 204 ML-DSA-87 suite');
    assert(contract?.keyObjectProfile === 'quantum-vault-v3-ml-dsa-87-key-profile/v1'
      && contract?.publicKeyBytes === 2592
      && contract?.signatureBytes === 4627,
    'ML-DSA operations must bind the exact key profile and FIPS 204 geometry');
    assert(contract?.message === 'exact-rfc8785-canonical-signature-input-octets'
      && contract?.messageMinimumBytes === 1
      && contract?.messageMaximumBytes === 16384,
    'ML-DSA operations must bind exact bounded canonical SignatureInput bytes');
    assert(contract?.mode === 'Pure-ML-DSA'
      && contract?.prehashAllowed === false
      && contract?.nativeContextHex === ''
      && contract?.alternateNativeContextAllowed === false,
    'ML-DSA operations must bind Pure ML-DSA with the deliberately empty native context');
    assert(contract?.requestMatchingDigestSignedInstead === false,
      'ML-DSA must not substitute the transport request-matching digest for the signed message');
    assert(contract?.providerSerializationAuthority === false,
      'ML-DSA provider serialization must not become format authority');
  }
  const mlDsaSign = mlDsa.get('ml-dsa-sign');
  const mlDsaVerify = mlDsa.get('ml-dsa-verify');
  assert(mlDsaSign?.productionRandomness === 'provider-owned-fips-204-randomized-signing-required-fail-closed'
    && mlDsaSign?.callerOrArtifactControlledRandomness === 'prohibited'
    && mlDsaSign?.deterministicSigning === 'test-vector-producer-only-never-production-api',
  'ML-DSA signing must require provider-owned randomized production signing and isolate deterministic vectors');
  assert(mlDsaSign?.privateKeyBoundary === 'provider-owned-nonexported-or-explicit-external-signer-never-persisted-by-quantum-vault',
    'ML-DSA signing must keep private keys outside Quantum Vault persistence');
  assert(mlDsaVerify?.publicKeyEncoding === 'ML-DSA-87-RAW-PK-v1'
    && mlDsaVerify?.result === 'mathematical-valid-or-invalid-only'
    && mlDsaVerify?.validResultMeaning === 'does-not-establish-signer-identity-authority-approval-time-or-trust',
  'ML-DSA verification must preserve raw-key identity and mathematical-result separation');

  const mlKem = new Map(operationsRegistry.operations
    .filter((operation) => operation.id.startsWith('ml-kem-1024-'))
    .map((operation) => [operation.id, operation.semanticContract]));
  for (const contract of mlKem.values()) {
    assert(
      contract?.standardEdition === 'NIST-FIPS-203-final-2024-08-13'
        && contract?.parameterSet === 'ML-KEM-1024',
      'ML-KEM operation must bind the dated final FIPS 203 ML-KEM-1024 edition',
    );
    assert(
      contract?.potentialUpdateDisposition === '2025-11-17-planning-note-reviewed-two-editorial-no-algorithm-key-geometry-or-output-change-final-2024-remains-authority',
      'ML-KEM operation must bind the reviewed FIPS 203 editorial-update disposition',
    );
    assert(contract?.keyObjectProfile === 'quantum-vault-v3-ml-kem-1024-key-profile/v1', 'ML-KEM operation must bind the exact ADR 005 key-object profile');
    assert(contract?.providerSerializationAuthority === false, 'ML-KEM provider serialization must not become format authority');
  }
  const mlKemKeygen = mlKem.get('ml-kem-1024-keygen');
  const mlKemSeedExpand = mlKem.get('ml-kem-1024-seed-expand');
  const mlKemEncapsulate = mlKem.get('ml-kem-1024-encapsulate');
  const mlKemDecapsulate = mlKem.get('ml-kem-1024-decapsulate');
  assert(mlKemKeygen?.encapsulationKeyBytes === 1568 && mlKemKeygen?.decapsulationKeyBytes === 3168, 'ML-KEM-1024 key generation output geometry mismatch');
  assert(mlKemSeedExpand?.seedBytes === 64
    && mlKemSeedExpand?.dBytes === 32
    && mlKemSeedExpand?.zBytes === 32
    && mlKemSeedExpand?.encapsulationKeyBytes === 1568
    && mlKemSeedExpand?.decapsulationKey === 'provider-internal-never-returned'
    && mlKemSeedExpand?.privateKeyBoundary === 'seed-only-the-64-byte-seed-is-the-only-private-key-input-and-no-private-key-is-output',
  'ML-KEM-1024 seed expansion input/output geometry mismatch: the seed is the only private key across the provider boundary');
  assert(mlKemSeedExpand?.operation === 'keygen-internal-seed-expansion'
    && mlKemSeedExpand?.primitive === 'FIPS-203-ML-KEM.KeyGen_internal(d,z)'
    && mlKemSeedExpand?.randomnessInput === 'none'
    && mlKemSeedExpand?.randomnessOutput === 'none',
  'ML-KEM seed expansion must be the deterministic FIPS 203 internal primitive without randomness');
  assert(mlKemSeedExpand?.inputRepresentation.includes('ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1')
    && mlKemSeedExpand?.useRestriction === 'candidate-normalization-and-seed-only-private-key-import-only-never-fresh-key-generation'
    && mlKemSeedExpand?.expandedOutputLifetime.includes('never-portable-interchange-artifact-or-persistence')
    && mlKemSeedExpand?.formatAuthority.includes('provider-and-api-encodings-are-nonnormative-adapters'),
  'ML-KEM seed expansion must remain seed-only, import-scoped, transient, and non-authoritative');
  assert(mlKemEncapsulate?.encapsulationKeyBytes === 1568 && mlKemEncapsulate?.ciphertextBytes === 1568 && mlKemEncapsulate?.sharedSecretBytes === 32, 'ML-KEM-1024 encapsulation geometry mismatch');
  assert(mlKemDecapsulate?.seedBytes === 64 && mlKemDecapsulate?.privateKeyInput === 'exact-64-byte-seed-d-concatenated-with-z'
    && mlKemDecapsulate?.ciphertextBytes === 1568 && mlKemDecapsulate?.sharedSecretBytes === 32, 'ML-KEM-1024 decapsulation geometry mismatch');
  assert(mlKemDecapsulate?.sameLengthCiphertextMismatch === 'fips-203-implicit-rejection-returns-32-byte-shared-secret', 'ML-KEM decapsulation must preserve FIPS 203 implicit rejection');
  assert(mlKemDecapsulate?.implicitRejectionMeaning === 'not-success-and-not-authentication-evidence', 'ML-KEM implicit rejection output must not be treated as success');
  assert(mlKemKeygen?.primitiveOutputBoundary === 'provider-local-key-pair-normalized-to-validated-raw-ek-and-process-local-expanded-dk', 'ML-KEM keygen must normalize provider-local output');
  assert(mlKemKeygen?.portablePrivateInterchange === 'exact-86-byte-rfc5958-rfc9935-seed-only-der-wrapper-unprotected-sensitive-interchange'
    && mlKemKeygen?.portablePrivateEncodingId === 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1'
    && mlKemKeygen?.canonicalPublicEncodingId === 'ML-KEM-1024-RAW-EK-v1'
    && mlKemKeygen?.publicImportWrapperEncodingId === 'ML-KEM-1024-RFC9935-SPKI-DER-v1', 'ML-KEM keygen must bind the exact portable and canonical encodings');
  assert(mlKemKeygen?.alternatePrivateRepresentations === 'reject-expanded-both-bare-seed-bare-private-oqskeypair-jwk-attributes-public-field-unknown-extensions', 'ML-KEM keygen must reject alternate private representations');
  assert(mlKemKeygen?.seedRecoveryFromExpandedKey === 'impossible-and-prohibited'
    && mlKemKeygen?.portableOutputAtomicity === 'release-exact-seed-wrapper-only-after-validation-returned-embedded-ek-check-and-pairwise-consistency-success'
    && mlKemKeygen?.nativeProviderRandomness === 'provider-internal-fresh-32-byte-d-and-32-byte-z-with-exact-original-64-byte-seed-retained-and-returned-or-portable-keygen-unsupported', 'ML-KEM portable keygen must retain the original seed and release atomically or remain unsupported');
  for (const contract of [mlKemKeygen, mlKemEncapsulate]) {
    assert(
      contract?.productionRandomness === 'native-provider-internal-or-bundled-adapter-qualified-random-bytes-operation',
      'ML-KEM production randomness must preserve the native-provider and bundled-adapter boundary',
    );
    assert(contract?.artifactOrCallerControlledRandomness === 'prohibited', 'ML-KEM randomness must not be artifact or caller controlled');
  }
  assert(mlKemKeygen?.returnedEmbeddedEncapsulationKeyConsistency === 'returned-1568-byte-ek-equals-dk-bytes-1536-through-3103', 'ML-KEM keygen must check returned/embedded encapsulation-key consistency');
  assert(mlKemKeygen?.pairwiseConsistencyTest === 'fresh-encapsulate-decapsulate-32-byte-shared-secrets-qualified-constant-time-equality', 'ML-KEM keygen must require the fresh pairwise consistency test');

  const randomBytes = operationsRegistry.operations.find((operation) => operation.id === 'random-bytes')?.semanticContract;
  assert(randomBytes?.requestUnit === 'octets', 'random-bytes request unit must be octets');
  assert(randomBytes?.minimumRequestBytes === 1, 'random-bytes must reject an empty request');
  assert(randomBytes?.maximumRequestBytes === 65536, 'random-bytes must retain the W3C 65,536-byte per-call ceiling');
  assert(randomBytes?.providerInvocation === 'single-logical-call-no-qv-chunking', 'random-bytes must not hide QV-side chunking behind one request');
  assert(randomBytes?.oversizePolicy === 'reject-before-provider-call', 'random-bytes must reject an oversized request before provider invocation');
  assert(randomBytes?.outputPolicy === 'fresh-octet-string-exact-request-length-or-no-output', 'random-bytes must return an exact fresh result or no output');
  assert(randomBytes?.errorBufferPolicy === 'discard-and-best-effort-wipe-before-error', 'random-bytes must not release a partial error buffer');
  assert(randomBytes?.requestAuthority === 'trusted-suite-call-site-only-no-artifact-controlled-length', 'random-bytes length must not be controlled by artifact input');
  assert(randomBytes?.deterministicHookPolicy === 'absent-from-production-build-and-public-api', 'random-bytes must exclude deterministic hooks from production');
  assert(randomBytes?.fallbackPolicy === 'prohibited', 'random-bytes must fail closed without a fallback');
  assert(randomBytes?.productionOutputFilter === 'no-application-statistical-or-value-health-test', 'random-bytes must not claim an application output test validates the platform RBG');

  assert(candidatesRegistry.format === 'quantum-vault-v3-provider-candidate-registry/v1', 'provider candidate registry format mismatch');
  assert(allowedStatuses.candidates.includes(candidatesRegistry.status), `provider candidate registry status is invalid for ${validationMode}`);
  assertSortedUniqueRecords(candidatesRegistry.providers, 'provider candidates');
  const providerIds = new Set(candidatesRegistry.providers.map((provider) => provider.id));
  for (const provider of candidatesRegistry.providers) {
    assertSortedUnique(provider.operationIds, `${provider.id}.operationIds`);
    for (const operationId of provider.operationIds) assert(operationIds.has(operationId), `${provider.id} references unknown operation ${operationId}`);
    assert(provider.qualification !== 'qualified', `${provider.id} must not claim qualification in groundwork`);
    assert(provider.releaseDisposition === 'unsupported-for-release', `${provider.id} must remain unsupported for release`);
    if (provider.exactRuntime) assert(provider.exactRuntime === 'v26.13.0', `${provider.id} uses an unexpected Node qualification runtime`);
    if (provider.importedSubpaths) assertSortedUnique(provider.importedSubpaths, `${provider.id}.importedSubpaths`);
  }
  for (const runtimeKind of ['browser', 'node']) {
    for (const operationId of operationIds) {
      const candidates = candidatesRegistry.providers.filter((provider) => provider.runtimeKind === runtimeKind
        && provider.role === 'production-primary-candidate'
        && provider.operationIds.includes(operationId));
      assert(candidates.length === 1, `${runtimeKind}/${operationId} must have exactly one primary candidate; found ${candidates.length}`);
    }
  }

  assert(auditRegistry.format === 'quantum-vault-v3-provider-audit-scope-registry/v1', 'provider audit registry format mismatch');
  assert(allowedStatuses.audit.includes(auditRegistry.status), `provider audit registry status is invalid for ${validationMode}`);
  assertAuthoritativeProviderRegistryTransitionContracts({
    audit: auditRegistry,
    candidates: candidatesRegistry,
    operations: operationsRegistry,
    probes: probesRegistry,
  });
  assertSortedUniqueRecords(auditRegistry.records, 'provider audit records');
  const auditProviderIds = auditRegistry.records.map((record) => record.providerId).sort(compareText);
  assert(sameJson(auditProviderIds, [...providerIds].sort(compareText)), 'every provider candidate must have exactly one audit-scope record');
  const auditById = new Map(auditRegistry.records.map((record) => [record.id, record]));
  for (const provider of candidatesRegistry.providers) {
    const audit = auditById.get(provider.auditScopeId);
    assert(audit?.providerId === provider.id, `${provider.id} auditScopeId mismatch`);
    assertSortedUnique(audit.coveredSubpaths, `${audit.id}.coveredSubpaths`);
    assertSortedUnique(audit.excludedSubpaths, `${audit.id}.excludedSubpaths`);
    if (provider.providerKind === 'bundled-library' && provider.runtimeKind === 'browser') {
      assert(audit.hardPredicateApplies === true, `${provider.id} must be subject to the hard audit predicate`);
      assert(auditPredicatePasses(audit) === false, `${provider.id} must remain blocked by current audit evidence`);
      assert(provider.qualification === 'fail', `${provider.id} must fail qualification while its audit predicate is open`);
      assert(provider.releaseDisposition === 'unsupported-for-release', `${provider.id} must remain unsupported while its audit predicate is open`);
      const allAuditPaths = new Set([...audit.coveredSubpaths, ...audit.excludedSubpaths]);
      for (const subpath of provider.importedSubpaths) assert(allAuditPaths.has(subpath), `${provider.id} imported path ${subpath} is absent from its audit ledger`);
    } else {
      assert(audit.hardPredicateApplies === false, `${provider.id} has an unexpected bundled-browser audit predicate`);
    }
  }

  const blockedBrowserOperations = [...new Set(candidatesRegistry.providers
    .filter((provider) => provider.runtimeKind === 'browser' && provider.providerKind === 'bundled-library')
    .flatMap((provider) => provider.operationIds))].sort(compareText);
  if (validationMode === 'accepted-disabled') {
    assert(
      semanticBlockers.length === 0,
      `provider operation semantics are incomplete and cannot be accepted-disabled: ${semanticBlockers.join(', ')}`,
    );
  }
  return {
    operations: operationIds.size,
    providers: providerIds.size,
    probes: probeIds.size,
    auditRecords: auditRegistry.records.length,
    semanticBlockers,
    blockedBrowserOperations,
  };
}

export async function runV3ProviderMatrixCheck({ registryDir, rootDir, phase } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRootDir = rootDir || resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(resolvedRootDir, 'docs/schema/v3/registry');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRootDir, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const [operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry, lockfile] = await Promise.all([
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-operations.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-candidates.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-probes.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-audit-scopes.json')),
    readJsonStrict(resolve(resolvedRootDir, 'package-lock.json')),
  ]);
  const report = verifyV3ProviderMatrix(
    { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry },
    { validationMode },
  );

  const expectedPackages = new Map([
    ['@noble/hashes', '2.3.0'],
    ['@noble/post-quantum', '0.7.0'],
  ]);
  for (const [packageName, version] of expectedPackages) {
    const lockEntry = lockfile.packages?.[`node_modules/${packageName}`];
    assert(lockEntry?.version === version, `${packageName} lockfile version differs from the provider ledger`);
  }
  const bundledProviders = candidatesRegistry.providers.filter((provider) => provider.providerKind === 'bundled-library');
  for (const provider of bundledProviders) {
    for (const subpath of provider.importedSubpaths) {
      await access(resolve(resolvedRootDir, 'node_modules', subpath));
    }
  }
  return report;
}

async function main() {
  const report = await runV3ProviderMatrixCheck();
  console.log(`V3 provider matrix: VALID BLOCKED SNAPSHOT (${report.operations} disabled operations, ${report.providers} unqualified candidates, ${report.probes} probes, ${report.auditRecords} audit records; ${report.semanticBlockers.length} semantic blockers; ${report.blockedBrowserOperations.length} bundled-browser operations blocked)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 provider matrix: FAIL: ${error.message}`);
    process.exit(1);
  });
}
