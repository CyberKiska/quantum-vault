import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  evaluateDisabledCandidateProviderPlan,
  runV3ProviderMatrixCheck,
  verifyV3ProviderMatrix,
} from '../../scripts/verify-v3-provider-matrix.mjs';

async function loadRegistries() {
  const directory = 'docs/schema/v3/registry';
  const [operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry] = await Promise.all([
    readFile(`${directory}/provider-operations.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-candidates.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-probes.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-audit-scopes.json`, 'utf8').then(JSON.parse),
  ]);
  return { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry };
}

function promoteAcceptedDisabled(registries) {
  registries.operationsRegistry.status = 'accepted-disabled';
  for (const operation of registries.operationsRegistry.operations) {
    if (operation.status === 'proposed-disabled') operation.status = 'accepted-disabled';
  }
  registries.candidatesRegistry.status = 'accepted-candidate-set-no-qualified-providers';
  registries.probesRegistry.status = 'accepted-qualification-plan-no-production-qualification';
  registries.auditRegistry.status = 'accepted-blocker-ledger';
  return registries;
}

test('v3 provider matrix is closed and leaves every production operation disabled', async () => {
  const report = await runV3ProviderMatrixCheck();
  assert.equal(report.operations, 17);
  assert.equal(report.providers, 8);
  assert.equal(report.probes, 19);
  assert.equal(report.auditRecords, 8);
  assert.equal(report.semanticBlockers.length, 0);
  assert.deepEqual(report.blockedBrowserOperations, [
    'kmac256-l256',
    'kmac256-l64',
    'ml-dsa-sign',
    'ml-dsa-verify',
    'ml-kem-1024-decapsulate',
    'ml-kem-1024-encapsulate',
    'ml-kem-1024-keygen',
    'ml-kem-1024-seed-expand',
    'sha3-512-one-shot',
    'sha3-512-stream',
    'slh-dsa-sign',
    'slh-dsa-verify',
  ]);
});

test('accepted-disabled provider semantics do not qualify or enable any provider', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  const report = verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' });
  assert.equal(report.semanticBlockers.length, 0);
  assert.equal(registries.candidatesRegistry.providers.every((entry) => entry.releaseDisposition === 'unsupported-for-release'), true);
  assert.equal(registries.candidatesRegistry.providers.every((entry) => entry.qualification !== 'qualified'), true);
});

test('progress provider mode permits only partial phase-state promotion over exact registry semantics', async () => {
  const registries = await loadRegistries();
  registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-wrap-32').status = 'accepted-disabled';
  registries.probesRegistry.status = 'accepted-qualification-plan-no-production-qualification';
  const report = verifyV3ProviderMatrix(registries, { validationMode: 'progress' });
  assert.equal(report.providers, 8);
});

test('progress provider mode permits disabled acceptance of complete AES-GCM semantics', async () => {
  const registries = await loadRegistries();
  registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-gcm-encrypt').status = 'accepted-disabled';
  const report = verifyV3ProviderMatrix(registries, { validationMode: 'progress' });
  assert.equal(report.semanticBlockers.length, 0);
});

test('progress provider mode rejects top-level accepted-disabled status with proposed or blocked rows', async () => {
  const registries = await loadRegistries();
  registries.operationsRegistry.status = 'accepted-disabled';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'progress' }),
    /accepted-disabled provider operation registry requires every candidate operation to be accepted-disabled with complete unblocked semantics; nonaccepted=aes-256-gcm-decrypt.*; blockers=/,
  );
});

test('accepted-disabled provider mode cannot retain a proposed operation behind the normalized pin', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  registries.operationsRegistry.operations.find(
    (entry) => entry.id === 'aes-256-gcm-decrypt',
  ).status = 'proposed-disabled';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /is not disabled with a phase-consistent decision status/,
  );
});

test('provider groundwork rejects replacement of a closed KMAC domain string', async () => {
  for (const [operationId, customization] of [
    ['kmac256-l256', 'QV-v3 sealed carrier record keys'],
    ['kmac256-l64', 'QV-v3 sealed carrier nonce prefixes'],
  ]) {
    const registries = await loadRegistries();
    const operation = registries.operationsRegistry.operations.find((entry) => entry.id === operationId);
    operation.semanticContract.registeredCustomizations[operation.semanticContract.registeredCustomizations.length - 1] = customization;
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      new RegExp(`${operationId} semantic contract differs from the reviewed standards-grounded contract`),
    );
  }
});

test('provider groundwork rejects reversed or widened AES-KW geometry', async () => {
  for (const mutate of [
    (operation) => { operation.semanticContract.inputBytes = 40; operation.semanticContract.outputBytes = 32; },
    (operation) => { operation.semanticContract.outputBytes = 48; },
  ]) {
    const registries = await loadRegistries();
    const operation = registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-wrap-32');
    mutate(operation);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      /aes-256-kw-wrap-32 semantic contract differs from the reviewed standards-grounded contract/,
    );
  }
});

test('provider groundwork rejects weakened random-byte boundaries or authority', async () => {
  const mutations = [
    [(operation) => { operation.requestUnit = 'bits'; }, /request unit must be octets/],
    [(operation) => { operation.minimumRequestBytes = 0; }, /must reject an empty request/],
    [(operation) => { operation.maximumRequestBytes = 65537; }, /65,536-byte per-call ceiling/],
    [(operation) => { operation.providerInvocation = 'chunk-until-complete'; }, /must not hide QV-side chunking/],
    [(operation) => { operation.oversizePolicy = 'truncate'; }, /reject an oversized request before provider invocation/],
    [(operation) => { operation.outputPolicy = 'partial-output-permitted'; }, /exact fresh result or no output/],
    [(operation) => { operation.errorBufferPolicy = 'return-partial'; }, /must not release a partial error buffer/],
    [(operation) => { operation.requestAuthority = 'artifact-field'; }, /length must not be controlled by artifact input/],
    [(operation) => { operation.deterministicHookPolicy = 'runtime-option'; }, /exclude deterministic hooks from production/],
    [(operation) => { operation.fallbackPolicy = 'library-prng'; }, /fail closed without a fallback/],
    [(operation) => { operation.productionOutputFilter = 'consecutive-output-health-test'; }, /must not claim an application output test validates the platform RBG/],
    [(operation) => { operation.standardsContract = 'latest-webcrypto'; }, /bind the dated W3C Recommendation contract/],
  ];
  for (const [mutate, expected] of mutations) {
    const registries = await loadRegistries();
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === 'random-bytes').semanticContract);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      /random-bytes semantic contract differs from the reviewed standards-grounded contract/,
    );
  }
});

test('provider semantic contracts reject removed, extended, or cosmetically cleared blockers', async () => {
  const mutations = [
    (registries) => {
      delete registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-wrap-32').semanticContract;
    },
    (registries) => {
      registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-wrap-32').semanticContract.unreviewedAlias = true;
    },
    (registries) => {
      const contract = registries.operationsRegistry.operations.find((entry) => entry.id === 'kmac256-l64').semanticContract;
      contract.qvInputMaximumBytes += 1;
    },
    (registries) => {
      const contract = registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-gcm-encrypt').semanticContract;
      contract.recordBody = 'provider-defined';
    },
  ];
  for (const mutate of mutations) {
    const registries = await loadRegistries();
    mutate(registries);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      /lacks an exact semantic contract|semantic contract differs from the reviewed standards-grounded contract/,
    );
  }
});

test('provider semantic contracts reject AES-KW variant and no-output downgrades', async () => {
  const mutations = [
    (contract) => { contract.kekBytes = 16; },
    (contract) => { contract.defaultInitialValueHex = '0000000000000000'; },
    (contract) => { contract.alternativeInitialValueAllowed = true; },
    (contract) => { contract.paddingVariantAllowed = true; },
    (contract) => { contract.integrityFailure = 'return-candidate-key-with-warning'; },
    (contract) => { contract.partialKeyDataPolicy = 'return-before-integrity-check'; },
    (contract) => { contract.assuranceBoundary = 'final-qv-authentication'; },
    (contract) => { contract.unwrapOutput = 'external-dek-output'; },
    (contract) => { contract.candidateDekAcceptance = 'accepted-after-unwrap'; },
    (contract) => { contract.candidateDekExposure = 'export-for-rewrap'; },
    (contract) => { contract.openPathPlaintextRelease = 'release-before-gcm'; },
    (contract) => { contract.rewrapPath = 'rewrite-payload-and-inherit-approvals'; },
    (contract) => { contract.rewrapPath = contract.rewrapPath.replace('retained-byte-identical-slots-may-retain-exact-bytes', 'regenerate-every-slot'); },
    (contract) => { contract.nistRevisionDisposition = 'SP-800-38F-Rev.1-draft'; },
    (contract) => { contract.rfcErrataDisposition = 'latest'; },
  ];
  for (const mutate of mutations) {
    const registries = await loadRegistries();
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-unwrap-32').semanticContract);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      /aes-256-kw-unwrap-32 semantic contract differs from the reviewed standards-grounded contract/,
    );
  }
});

test('provider semantic contracts reject ML-KEM geometry, validation, randomness, and implicit-rejection drift', async () => {
  const mutations = [
    ['ml-kem-1024-keygen', (contract) => { contract.decapsulationKeyBytes = 3167; }],
    ['ml-kem-1024-keygen', (contract) => { contract.productionRandomness = 'caller-supplied-seed'; }],
    ['ml-kem-1024-keygen', (contract) => { contract.primitiveOutputBoundary = 'portable-expanded-key'; }],
    ['ml-kem-1024-keygen', (contract) => { contract.pairwiseConsistencyTest = 'none'; }],
    ['ml-kem-1024-keygen', (contract) => { contract.returnedEmbeddedEncapsulationKeyConsistency = 'unchecked'; }],
    ['ml-kem-1024-keygen', (contract) => { contract.potentialUpdateDisposition = 'silently-inherit-future-update'; }],
    ['ml-kem-1024-seed-expand', (contract) => { contract.seedBytes = 63; }],
    ['ml-kem-1024-seed-expand', (contract) => { contract.randomnessInput = 'caller-supplied'; }],
    ['ml-kem-1024-seed-expand', (contract) => { contract.useRestriction = 'fresh-key-generation'; }],
    ['ml-kem-1024-encapsulate', (contract) => { contract.encapsulationKeyModulusCheck = 'length-only'; }],
    ['ml-kem-1024-encapsulate', (contract) => { contract.artifactOrCallerControlledRandomness = 'allowed'; }],
    ['ml-kem-1024-encapsulate', (contract) => { contract.sharedSecretBytes = 64; }],
    ['ml-kem-1024-decapsulate', (contract) => { contract.ciphertextTypeCheck = 'once-at-import'; }],
    ['ml-kem-1024-decapsulate', (contract) => { contract.sameLengthCiphertextMismatch = 'throw-authentication-error'; }],
    ['ml-kem-1024-decapsulate', (contract) => { contract.implicitRejectionMeaning = 'successful-key-match'; }],
  ];
  for (const [operationId, mutate] of mutations) {
    const registries = await loadRegistries();
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === operationId).semanticContract);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      new RegExp(`${operationId} semantic contract differs from the reviewed standards-grounded contract`),
    );
  }
});

test('provider semantic contracts reject ML-DSA mode, context, key, randomness, and authority drift', async () => {
  const mutations = [
    ['ml-dsa-sign', (contract) => { contract.parameterSet = 'ML-DSA-65'; }],
    ['ml-dsa-sign', (contract) => { contract.productionRandomness = 'caller-supplied-coins'; }],
    ['ml-dsa-sign', (contract) => { contract.deterministicSigning = 'production-option'; }],
    ['ml-dsa-sign', (contract) => { contract.privateKeyBoundary = 'persisted-exported-key'; }],
    ['ml-dsa-verify', (contract) => { contract.prehashAllowed = true; }],
    ['ml-dsa-verify', (contract) => { contract.nativeContextHex = '5156'; }],
    ['ml-dsa-verify', (contract) => { contract.publicKeyEncoding = 'provider-spki-export'; }],
    ['ml-dsa-verify', (contract) => { contract.validResultMeaning = 'authorizes-request'; }],
  ];
  for (const [operationId, mutate] of mutations) {
    const registries = await loadRegistries();
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === operationId).semanticContract);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      new RegExp(`${operationId} semantic contract differs from the reviewed standards-grounded contract`),
    );
  }
});

test('provider semantic contracts reject GCM authentication release and SHA3 stream-partition drift', async () => {
  const mutations = [
    ['aes-256-gcm-decrypt', (contract) => { contract.authenticationFailure = 'return-unauthenticated-plaintext'; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.nonceBytes = 16; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.outputRepresentation = 'provider-defined'; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.standardEdition = 'latest'; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.laterRevisionDisposition = 'latest-draft'; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.compositionBindings[1].encryptionInvocationMaximumCountPerDerivedRecordKey = 2; }],
    ['aes-256-gcm-encrypt', (contract) => { contract.compositionBindings[1].aadPurpose = 'payload-chunk-aad/v1'; }],
    ['aes-256-gcm-decrypt', (contract) => { contract.compositionBindings[1].repeatDecryption = 'unbounded-inputs'; }],
    ['aes-256-gcm-decrypt', (contract) => { contract.compositionBindings[1].failureSchedule = 'continue-after-failure'; }],
    ['sha3-512-one-shot', (contract) => { contract.outputBytes = 32; }],
    ['sha3-512-one-shot', (contract) => { contract.byteAlignedDelimitedSuffixHex = '03'; }],
    ['sha3-512-one-shot', (contract) => { contract.bitPacking = 'msb-first'; }],
    ['sha3-512-stream', (contract) => { contract.partitionParity = 'implementation-defined'; }],
    ['sha3-512-stream', (contract) => { contract.postFinalization = 'updates-allowed'; }],
    ['sha3-512-stream', (contract) => { contract.padding = 'none'; }],
  ];
  for (const [operationId, mutate] of mutations) {
    const registries = await loadRegistries();
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === operationId).semanticContract);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
      new RegExp(`${operationId} semantic contract differs from the reviewed standards-grounded contract`),
    );
  }
});

test('provider groundwork rejects a changed audit outcome that remains superficially blocked', async () => {
  const registries = await loadRegistries();
  registries.auditRegistry.records[0].independentAuditStatus = 'fail-no-independent-audit';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
    /audit transition-invariant provider registry contract digest mismatch/,
  );
});

test('provider groundwork cannot claim qualification while the hard audit predicate is open', async () => {
  const registries = await loadRegistries();
  const provider = registries.candidatesRegistry.providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.4.0');
  provider.qualification = 'qualified';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
    /must not claim qualification in groundwork|must fail qualification while its audit predicate is open/,
  );
});

test('disabled provider status cannot be relabeled as operational acceptance', async () => {
  const registries = await loadRegistries();
  registries.operationsRegistry.operations.find(
    (entry) => entry.id === 'sha3-512-one-shot',
  ).status = 'accepted';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'groundwork' }),
    /is not disabled with a phase-consistent decision status/,
  );
});

test('disabled-candidate evaluation cannot risk-accept a failed bundled-browser audit', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.4.0');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['kmac256-l256'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /fails its audit\/release-disposition predicate/);
});

test('disabled-candidate evaluation rejects a forged bundled-browser audit bypass', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-noble-pq-0.7.1');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.hardPredicateApplies = false;
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';

  const reserved = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['slh-dsa-sign'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(reserved.candidateViable, false);
  assert.deepEqual(reserved.candidateAssignments, []);
  assert.match(reserved.issues.join('\n'), /not an eligible proposed\/accepted-disabled candidate operation/);

  const forgedAuditApplicability = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['ml-kem-1024-keygen'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(forgedAuditApplicability.candidateViable, false);
  assert.deepEqual(forgedAuditApplicability.candidateAssignments, []);
  assert.match(forgedAuditApplicability.issues.join('\n'), /hard-predicate applicability conflicts with provider kind\/runtime/);
});

test('disabled-candidate evaluation cannot ignore an unsupported platform-provider disposition', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /fails its audit\/release-disposition predicate/);
});

test('disabled-candidate evaluation rejects an empty operation set and duplicate audit records', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const empty = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: [],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(empty.candidateViable, false);
  assert.match(empty.issues.join('\n'), /at least one operation/);

  const duplicateAudit = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt'],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: [...auditRegistry.records, structuredClone(auditRegistry.records[3])],
  });
  assert.equal(duplicateAudit.candidateViable, false);
  assert.match(duplicateAudit.issues.join('\n'), /more than one audit\/disposition record/);
});

test('disabled-candidate evaluation returns no partial assignments when one operation is unqualified', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'kmac256-l256'],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /not qualified/);
});

test('disabled-candidate evaluation can identify one immutable prequalified platform candidate set', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'random-bytes'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(evaluation.candidateViable, true);
  assert.deepEqual(evaluation.candidateAssignments, [
    { operationId: 'aes-256-gcm-encrypt', providerId: 'browser-webcrypto' },
    { operationId: 'random-bytes', providerId: 'browser-webcrypto' },
  ]);
  assert.equal(Object.isFrozen(evaluation.candidateAssignments), true);
  assert.equal(Object.isFrozen(evaluation), true);
  assert.equal(Object.isFrozen(evaluation.issues), true);
});

test('disabled-candidate evaluation rejects an operation absent from the closed operation registry', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.operationIds.push('invented-operation');
  provider.operationIds.sort();
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['invented-operation'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /not registered as a provider operation/);
});
