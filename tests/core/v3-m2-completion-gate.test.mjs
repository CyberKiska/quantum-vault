import assert from 'node:assert/strict';
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { V3_M2_IMPLEMENTATION_PROFILE } from '../../src/core/crypto/v3/m2/implementation-profile.js';
import {
  buildV3M2CompletionPlan,
  assertV3M2SourceUnchanged,
  executeV3M2CompletionPlan,
  verifyV3M2CompletionState,
} from '../../scripts/verify-v3-m2-complete.mjs';
import {
  V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX,
  parseCargoTestExecutable,
  parseV3M2RustMaximumReceipt,
  readV3M2ProcessResidentBytes,
  resolveV3M2RustCompanionRoot,
  runBoundedProcess,
} from '../../scripts/verify-v3-m2-rust-maximum.mjs';
import {
  assertV3M2QualifiedFixtureRuntime,
  isV3M2QualifiedFixtureRuntime,
} from '../../scripts/lib/v3-m2-qualified-runtime.mjs';
import {
  buildV3M2MaximumSealedRecoveryCorpusFixture,
  V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
} from '../helpers/v3-m2-recovery-fixture.mjs';

const load = async (path) => JSON.parse(await readFile(path, 'utf8'));
const base = Object.freeze({
  implementationProfile: V3_M2_IMPLEMENTATION_PROFILE,
  runtime: Object.freeze({ node: 'v24.20.0', openssl: '3.5.7' }),
  sealed: await load('docs/schema/v3/m2/sealed-carrier-registry.json'),
  wire: await load('docs/schema/v3/m2/wire-profiles.json'),
});

function request(mutator = () => {}) {
  const value = structuredClone(base);
  mutator(value);
  return value;
}

test('M2 technical completion state stays exploratory-disabled and offline', () => {
  assert.deepEqual(verifyV3M2CompletionState(request()), {
    advertisedMaximumRepresentationBytes: 8 * 1_048_576,
    evidenceStatus: 'required-before-m2-completion',
    facadeId: 'QV-M2-PERSONAL-BACKUP-FACADE-v1',
    status: 'exploratory-disabled',
    technicalGateId: 'v3:m2-complete/v1',
  });
});

test('M2 completion fails closed on evidence, runtime, enablement, and limit drift', () => {
  for (const [mutator, pattern] of [
    [(value) => { value.runtime.node = 'v24.19.9'; }, /Node\.js is below/],
    [(value) => { value.runtime.openssl = '3.4.9'; }, /OpenSSL is below/],
    [(value) => { value.runtime.node = 'v24.20.1'; }, /exact qualified/],
    [(value) => { value.runtime.openssl = '3.5.8'; }, /exact qualified/],
    [(value) => { value.wire.crossLanguageEvidence.status = 'complete'; }, /requirement is invalid/],
    [(value) => { value.sealed.crossLanguageEvidence.status = 'machine-verified-exploratory-disabled'; }, /sealed-carrier evidence/],
    [(value) => { value.wire.conformingBytesEnabled = true; }, /enabled a production/],
    [(value) => { value.sealed.providerOperationsEnabled = true; }, /enabled a production/],
    [(value) => { value.implementationProfile.networkRequired = true; }, /disabled, offline/],
    [(value) => { value.implementationProfile.participantModeGateRequired = true; }, /optional-participant/],
    [(value) => { value.implementationProfile.implementation.advertisedMaximumRepresentationBytes += 1; }, /resource profile mismatch/],
    [(value) => { value.implementationProfile.implementation.inMemoryRecoveryBatchMaximumBytes += 1; }, /resource profile mismatch/],
    [(value) => { value.implementationProfile.wire.qvrpMaximumBytes = '1'; }, /maxima are not distinct/],
  ]) assert.throws(() => verifyV3M2CompletionState(request(mutator)), pattern);
});

test('registry labels alone never produce completion evidence', () => {
  const state = request((value) => {
    value.wire.crossLanguageEvidence.status = 'machine-verified-exploratory-disabled';
    value.sealed.crossLanguageEvidence.status = 'machine-verified-exploratory-disabled';
  });
  assert.equal(verifyV3M2CompletionState(state).evidenceStatus, 'required-before-m2-completion');
  assertV3M2SourceUnchanged([{ revision: 'a', manifestSha3_512: 'b' }],
    [{ revision: 'a', manifestSha3_512: 'b' }]);
  assert.throws(() => assertV3M2SourceUnchanged([{ revision: 'a' }], [{ revision: 'b' }]),
    /sources changed/);
});

test('completion execution records actual commands and aborts on failure or cancellation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-m2-command-test-'));
  const marker = join(directory, 'must-not-run');
  const command = (id, source) => ({ id, command: process.execPath,
    args: ['--input-type=module', '-e', source], cwd: directory });
  const success = command('success', 'process.stdout.write("executed")');
  const failure = command('failure', 'process.exit(7)');
  const later = command('later', `import { writeFileSync } from 'node:fs'; writeFileSync(${JSON.stringify(marker)}, 'bad');`);
  try {
    const completed = await executeV3M2CompletionPlan([success], {});
    assert.equal(completed[0].exitCode, 0);
    assert.match(completed[0].stdoutSha3_512, /^[0-9a-f]{128}$/);
    await assert.rejects(executeV3M2CompletionPlan([failure, later], {}), /failed \(7\)/);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
    await assert.rejects(executeV3M2CompletionPlan([later], { signal: AbortSignal.abort() }), /cancelled/);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
    await assert.rejects(executeV3M2CompletionPlan([], {}), /empty or duplicated/);
    await assert.rejects(executeV3M2CompletionPlan([success, success], {}), /empty or duplicated/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('M2 completion command plan is closed, offline for Cargo, and physically measures the advertised maximum', async () => {
  const plan = await buildV3M2CompletionPlan();
  assert.ok(plan.length >= 15);
  assert.equal(new Set(plan.map(({ id }) => id)).size, plan.length);
  assert.equal(plan.some(({ id }) => id === 'js:m2-qenc-tests'), true);
  assert.equal(plan.some(({ id }) => id === 'rust:workspace-tests'), true);
  assert.equal(plan.some(({ id }) => id === 'rust:byte-for-byte-corpus-parity'), true);
  const measurement = plan.find(({ id }) => id === 'js:advertised-maximum-measurement');
  assert.ok(measurement.args.includes('--bytes=8388608'));
  assert.ok(measurement.args.includes('--qualify-advertised-maximum'));
  const rustMeasurement = plan.find(({ id }) => id === 'rust:advertised-maximum-measurement');
  assert.deepEqual(rustMeasurement.args, ['scripts/verify-v3-m2-rust-maximum.mjs']);
  for (const step of plan.filter(({ command }) => command === 'cargo')) {
    if (step.args[0] !== 'fmt') assert.ok(step.args.includes('--offline'));
    assert.equal(step.args.includes('--no-run'), false);
  }
});

test('M2 maximum fixture runtime predicate is exact and shared', () => {
  assert.deepEqual(assertV3M2QualifiedFixtureRuntime({
    node: 'v24.20.0',
    openssl: '3.5.7',
  }), { node: 'v24.20.0', openssl: '3.5.7' });
  assert.throws(() => assertV3M2QualifiedFixtureRuntime({
    node: 'v26.7.0',
    openssl: '3.6.3',
  }), /exact qualified/);
});

const currentRuntimeQualified = isV3M2QualifiedFixtureRuntime({
  node: process.version,
  openssl: process.versions.openssl,
});

test('unqualified runtimes reject maximum fixture generation before cryptographic work', {
  skip: currentRuntimeQualified,
}, async () => {
  await assert.rejects(buildV3M2MaximumSealedRecoveryCorpusFixture({
    qvrpByteLength: 1024,
  }), /exact qualified/);
});

test('qualified maximum corpus uses exact encoded-representation sizing and public vector material', {
  skip: !currentRuntimeQualified,
}, async () => {
  await assert.rejects(buildV3M2MaximumSealedRecoveryCorpusFixture({
    qvrpByteLength: (8 * 1024 * 1024) + 1,
  }), /bounded fixture range/);
  const fixture = await buildV3M2MaximumSealedRecoveryCorpusFixture({
    qvrpByteLength: 1024 * 1024,
  });
  const retained = [
    fixture.candidate.privateKeyDer,
    fixture.expectedEntry,
    ...fixture.capsules,
  ];
  assert.equal(fixture.qvrpByteLength, 1024 * 1024);
  assert.ok(fixture.qvrpByteLength > fixture.expectedEntry.byteLength);
  assert.equal(fixture.testMaterialClassification,
    V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION);
  assert.equal(fixture.candidate.privateKeyDer.byteLength, 86);
  assert.equal(fixture.capsules.length, 3);
  assert.equal(fixture.expectedCohortRef.objectType, 'custody-cohort');
  assert.equal(Object.hasOwn(fixture, 'expectedStateRef'), false);
  assert.ok(fixture.capsules.every((bytes) => (
    bytes.byteLength > 1024 * 1024 && Buffer.from(bytes.subarray(0, 4)).toString() === 'QVCS'
  )));
  assert.ok(retained.every((bytes) => bytes.some((byte) => byte !== 0)));
  fixture.dispose();
  assert.ok(retained.every((bytes) => bytes.every((byte) => byte === 0)));
  fixture.dispose();
});

function maximumReceipt(overrides = {}) {
  const digestA = 'a'.repeat(128);
  const digestB = 'b'.repeat(128);
  const digestC = 'c'.repeat(128);
  const entryDigest = 'd'.repeat(128);
  const cohortDigest = 'e'.repeat(128);
  return {
    aggregateEntryBytes: (8 * 1024 * 1024) - 546,
    allSpoolsRemovedBeforeCommit: true,
    capsuleSourceSha3_512: [digestA, digestB, digestC],
    capsuleSourceLengths: [16_779_268, 16_779_268, 16_779_268],
    cleanupCompletedBeforeCommit: true,
    commitCalls: 1,
    committed: true,
    corpusIndexSha3_512: 'f'.repeat(128),
    elapsedMilliseconds: 1,
    expectedEntrySha3_512: entryDigest,
    expectedCohortRef: {
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: cohortDigest,
      objectType: 'custody-cohort',
    },
    format: 'quantum-vault-v3-m2-rust-maximum-receipt/v1',
    materialClassification: V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
    maximumReadBytes: 1_048_576,
    maximumWriteBytes: 1_048_576,
    plaintextCallbackCount: 0,
    publishedEntrySha3_512: entryDigest,
    providerPreflight: {
      aes256GcmDecrypt: 3,
      aes256GcmEncrypt: 1,
      aes256KwUnwrap32: 1,
      kmac256L256: 9,
      kmac256L64: 2,
      mlKemDecapsulate: 1,
      mlKemEncapsulate: 1,
      mlKemSeedExpand: 1,
      randomBytes: 1,
    },
    qvcsOpen: {
      carrierDecapsulationCalls: 3,
      gcmDecryptCalls: 6,
      kmac256Calls: 15,
      pairwiseDecapsulationCalls: 3,
      pairwiseEncapsulationCalls: 3,
      preflightCalls: 1,
      seedExpandCalls: 3,
      sha3256Calls: 3,
    },
    qvfrSpool: {
      decryptCalls: 15,
      encryptCalls: 15,
      maximumPlaintextRecordBytes: 1_048_576,
    },
    qvplSpool: {
      decryptCalls: 18,
      encryptCalls: 9,
      maximumPlaintextRecordBytes: 1_048_576,
    },
    qvrpByteLength: 8 * 1024 * 1024,
    runRootRemovedBeforeReceipt: true,
    stage10: {
      anchorEvaluationCount: 3,
      anchoredCapsuleCount: 3,
      disclosureEvaluationCount: 3,
      disclosureRejectedCount: 0,
      eligibleCapsuleCount: 3,
    },
    stage11: {
      plaintextCallbackCount: 0,
      providerWorkCount: 42,
      rsChargedWorkUnits: 24 * 1024 * 1024,
    },
    stage12Spool: {
      decryptCalls: 0,
      encryptCalls: 0,
      maximumPlaintextRecordBytes: 0,
    },
    status: 'passed-exploratory-disabled',
    ...overrides,
  };
}

test('Rust maximum receipt is unique, exact, and rejects a zero-test success', () => {
  const receipt = maximumReceipt();
  const expected = {
    aggregateEntryBytes: (8 * 1024 * 1024) - 546,
    capsuleSourceLengths: receipt.capsuleSourceLengths,
    capsuleSourceSha3_512: receipt.capsuleSourceSha3_512,
    corpusIndexSha3_512: receipt.corpusIndexSha3_512,
    expectedEntrySha3_512: receipt.expectedEntrySha3_512,
    expectedCohortRef: receipt.expectedCohortRef,
    qvrpByteLength: 8 * 1024 * 1024,
  };
  const line = V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX + JSON.stringify(receipt);
  assert.deepEqual(parseV3M2RustMaximumReceipt(`${line}\n`, expected), receipt);
  assert.throws(() => parseV3M2RustMaximumReceipt('', expected), /0 receipts/);
  const { expectedCohortRef, ...withoutAnchor } = receipt;
  for (const invalid of [
    withoutAnchor,
    { ...receipt, qvrpByteLength: receipt.qvrpByteLength + 546 },
    { ...withoutAnchor, expectedStateRef: expectedCohortRef },
    { ...receipt, expectedCohortRef: { ...expectedCohortRef, digestValue: '0'.repeat(128) } },
    { ...receipt, expectedCohortRef: { ...expectedCohortRef, objectType: 'archive-state' } },
    { ...receipt, qvplSpool: { ...receipt.qvplSpool, decryptCalls: 27 } },
    { ...receipt, stage12Spool: { decryptCalls: 16, encryptCalls: 8, maximumPlaintextRecordBytes: 1_048_576 } },
  ]) {
    assert.throws(() => parseV3M2RustMaximumReceipt(
      V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX + JSON.stringify(invalid), expected,
    ));
  }
  assert.throws(() => parseV3M2RustMaximumReceipt(`${line}\n${line}\n`, expected), /2 receipts/);
  assert.throws(() => parseV3M2RustMaximumReceipt(
    V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX
      + JSON.stringify(maximumReceipt({ aggregateEntryBytes: 1 })),
    expected,
  ), /does not prove/);
});

test('bounded receipt subprocess captures one receipt and terminates a timeout', async () => {
  const receipt = maximumReceipt();
  const expected = {
    aggregateEntryBytes: (8 * 1024 * 1024) - 546,
    capsuleSourceLengths: receipt.capsuleSourceLengths,
    capsuleSourceSha3_512: receipt.capsuleSourceSha3_512,
    corpusIndexSha3_512: receipt.corpusIndexSha3_512,
    expectedEntrySha3_512: receipt.expectedEntrySha3_512,
    expectedCohortRef: receipt.expectedCohortRef,
    qvrpByteLength: 8 * 1024 * 1024,
  };
  const line = V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX + JSON.stringify(receipt);
  const completed = await runBoundedProcess({
    args: ['-e', `process.stdout.write(${JSON.stringify(`${line}\n`)})`],
    command: process.execPath,
    cwd: process.cwd(),
    env: process.env,
    timeoutMs: 2_000,
  });
  assert.deepEqual(parseV3M2RustMaximumReceipt(completed.stdout, expected), receipt);
  await assert.rejects(runBoundedProcess({
    args: ['-e', 'setTimeout(() => {}, 10_000)'],
    command: process.execPath,
    cwd: process.cwd(),
    env: process.env,
    timeoutMs: 25,
  }), /exceeded 25 ms/);
});

let rssSamplingAvailable = true;
try { await readV3M2ProcessResidentBytes(process.pid); } catch { rssSamplingAvailable = false; }

test('bounded subprocess records direct child RSS when the host permits process inspection', {
  skip: !rssSamplingAvailable,
}, async () => {
  const completed = await runBoundedProcess({
    args: ['-e', 'setTimeout(() => {}, 150)'],
    command: process.execPath,
    cwd: process.cwd(),
    env: process.env,
    measureRss: true,
    timeoutMs: 2_000,
  });
  assert.ok(completed.rss.sampleCount > 0);
  assert.ok(completed.rss.peakResidentBytes > 0);
});

test('Cargo artifact parser requires one dedicated executable', () => {
  const artifact = JSON.stringify({
    executable: '/tmp/v3_m2_maximum_recovery-test',
    profile: { test: true },
    reason: 'compiler-artifact',
    target: { kind: ['test'], name: 'v3_m2_maximum_recovery' },
  });
  assert.equal(parseCargoTestExecutable(`${artifact}\n`),
    '/tmp/v3_m2_maximum_recovery-test');
  assert.throws(() => parseCargoTestExecutable(''), /0 dedicated/);
  assert.throws(() => parseCargoTestExecutable(`${artifact}\n${artifact.replace(
    'recovery-test', 'recovery-test-2',
  )}\n`), /2 dedicated/);
});

test('Rust maximum preflight rejects symlinked companion and target paths', {
  skip: process.platform === 'win32',
}, async () => {
  await assert.rejects(resolveV3M2RustCompanionRoot('relative'), /must be absolute/);
  const temporaryBase = await realpath(tmpdir());
  const root = await mkdtemp(join(temporaryBase, 'qv-m2-rust-root-preflight-'));
  const alias = `${root}-link`;
  const target = join(root, 'crates/qvault-core/tests/v3_m2_maximum_recovery.rs');
  try {
    await mkdir(join(root, 'crates/qvault-core/tests'), { recursive: true });
    await Promise.all([
      writeFile(join(root, 'Cargo.toml'), '[workspace]\n'),
      writeFile(join(root, 'Cargo.lock'), ''),
      writeFile(target, '// public test target\n'),
    ]);
    assert.equal(await resolveV3M2RustCompanionRoot(root), root);
    await symlink(root, alias, 'dir');
    await assert.rejects(resolveV3M2RustCompanionRoot(alias), /non-symbolic directory/);
    await rm(target);
    await symlink(join(root, 'Cargo.toml'), target, 'file');
    await assert.rejects(resolveV3M2RustCompanionRoot(root), /regular non-symbolic file/);
  } finally {
    await rm(alias, { force: true });
    await rm(root, { force: true, recursive: true });
  }
});
