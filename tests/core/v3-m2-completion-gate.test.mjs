import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { V3_M2_IMPLEMENTATION_PROFILE } from '../../src/core/crypto/v3/m2/implementation-profile.js';
import {
  assertV3M2CompanionClean,
  buildV3M2CompletionPlan,
  assertV3M2SourceUnchanged,
  discoverJavaScriptTests,
  executeV3M2CompletionPlan,
  snapshotV3M2Source,
  verifyV3M2CompletionState,
} from '../../scripts/verify-v3-m2-complete.mjs';
import {
  V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX,
  parseCargoTestExecutable,
  parseV3M2RustMaximumReceipt,
  parseV3M2RustToolchainFile,
  readV3M2ProcessResidentBytes,
  readV3M2RustToolchainPin,
  resolveV3M2RustCompanionRoot,
  runBoundedProcess,
  v3M2RustToolchainInvocation,
  verifyV3M2RustToolchain,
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
  runtime: Object.freeze({ node: 'v26.14.0', openssl: '3.5.9' }),
  sealed: await load('docs/schema/v3/m2/sealed-carrier-registry.json'),
  wire: await load('docs/schema/v3/m2/wire-profiles.json'),
});

function request(mutator = () => {}) {
  const value = structuredClone(base);
  mutator(value);
  return value;
}

const execFileAsync = promisify(execFile);
const GIT_ENVIRONMENT = Object.freeze({
  ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
});

// A minimal companion that satisfies the resolver, the offline-source scan and
// the toolchain pin; `git` makes it a clean committed checkout.
async function createSyntheticCompanion(sandbox, { git = false, channel = '1.98.0' } = {}) {
  const companion = join(sandbox, 'companion');
  await Promise.all(['tests', 'src/v3/m2', 'src/v3/qenc'].map((path) => mkdir(
    join(companion, 'crates/qvault-core', path), { recursive: true },
  )));
  await Promise.all([
    writeFile(join(companion, 'Cargo.toml'), '[workspace]\n'),
    writeFile(join(companion, 'Cargo.lock'), ''),
    writeFile(join(companion, 'rust-toolchain.toml'), `[toolchain]\nchannel = "${channel}"\n`),
    writeFile(join(companion, 'crates/qvault-core/tests/v3_m2_maximum_recovery.rs'), '// synthetic\n'),
    writeFile(join(companion, 'crates/qvault-core/src/v3/m2/.keep'), ''),
    writeFile(join(companion, 'crates/qvault-core/src/v3/qenc/.keep'), ''),
  ]);
  if (git) {
    for (const args of [['init', '-q'], ['add', '-A'],
      ['-c', 'user.name=qv', '-c', 'user.email=qv@example.invalid', 'commit', '-q', '-m', 'synthetic']]) {
      await execFileAsync('git', args, { cwd: companion, env: GIT_ENVIRONMENT });
    }
  }
  return companion;
}

async function runScript(script, environment, extra = []) {
  return execFileAsync(process.execPath, [script, ...extra], { env: environment })
    .then(() => assert.fail(`${script} was accepted`), (error) => error);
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
  const sandbox = await mkdtemp(join(await realpath(tmpdir()), 'qv-m2-plan-'));
  let plan;
  let companion;
  try {
    companion = await createSyntheticCompanion(sandbox, { git: true });
    plan = await buildV3M2CompletionPlan(companion);
  } finally { await rm(sandbox, { force: true, recursive: true }); }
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
  const cargoSteps = plan.filter(({ command }) => command === 'rustup');
  assert.equal(cargoSteps.length, 4);
  assert.equal(plan.some(({ command }) => command === 'cargo'), false);
  for (const step of cargoSteps) {
    assert.equal(step.cwd, companion);
    assert.deepEqual([step.args[0], step.args[2]], ['run', 'cargo']);
    assert.match(step.args[1], /^\d+\.\d+\.\d+$/);
    if (step.args[3] !== 'fmt') assert.ok(step.args.includes('--offline'));
    assert.equal(step.args.includes('--no-run'), false);
  }
});

test('M2 maximum fixture runtime predicate is exact and shared', () => {
  assert.deepEqual(assertV3M2QualifiedFixtureRuntime({
    node: 'v26.14.0',
    openssl: '3.5.9',
  }), { node: 'v26.14.0', openssl: '3.5.9' });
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
  await assert.rejects(resolveV3M2RustCompanionRoot(''), /QV_M2_RUST_ROOT must name the Rust companion/);
  const configured = process.env.QV_M2_RUST_ROOT;
  delete process.env.QV_M2_RUST_ROOT;
  try {
    await assert.rejects(resolveV3M2RustCompanionRoot(), /QV_M2_RUST_ROOT must name the Rust companion/);
  } finally {
    if (configured !== undefined) process.env.QV_M2_RUST_ROOT = configured;
  }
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

const rustVersionOutput = (tool, release) => (tool === 'rustc'
  ? `rustc ${release} (88d9e12ae 2026-08-18)\nbinary: rustc\nhost: aarch64-apple-darwin\nrelease: ${release}\n`
  : `cargo ${release} (797e8a9bc 2026-08-05)\nrelease: ${release}\ncommit-hash: 797e8a9\n`);

test('Rust toolchain file is a closed format with one exact release', () => {
  const pin = parseV3M2RustToolchainFile(
    '# pinned\n[toolchain]\nchannel = "1.98.0"  # exact\nprofile = "minimal"\ncomponents = ["clippy", "rustfmt",]\n',
  );
  assert.deepEqual({ ...pin, components: [...pin.components] },
    { channel: '1.98.0', components: ['clippy', 'rustfmt'], profile: 'minimal' });
  assert.equal(parseV3M2RustToolchainFile('[toolchain]\r\nchannel = "1.98.0"\r\n').profile, undefined);
  for (const [text, pattern] of [
    ['', /exact release/],
    ['[toolchain]\nprofile = "minimal"\n', /exact release/],
    ['[toolchain]\nchannel = "stable"\n', /exact release/],
    ['[toolchain]\nchannel = "1.98"\n', /exact release/],
    ['[toolchain]\nchannel = "1.98.0-beta.1"\n', /exact release/],
    ['[toolchain]\nchannel = "1.98.0"\nchannel = "1.98.1"\n', /repeated/],
    ['channel = "1.98.0"\n', /misplaced/],
    ['[toolchain]\nchannel = "1.98.0"\n[other]\n', /misplaced/],
    ['[toolchain]\n[toolchain]\nchannel = "1.98.0"\n', /repeats/],
    ['[toolchain]\nchannel = "1.98.0"\ntargets = ["i686-unknown-linux-gnu"]\n', /unsupported/],
    ['[toolchain]\nchannel = "1.98.0"\npath = "/opt/rust"\n', /unsupported/],
    ['[toolchain]\nchannel = "1.98.0"\nprofile = "nightly"\n', /profile/],
    ['[toolchain]\nchannel = "1.98.0"\ncomponents = ["clippy",\n"rustfmt"]\n', /unsupported|one-line/],
    ['[toolchain]\nchannel = "1.98.0"\ncomponents = ["clippy", "clippy"]\n', /components/],
    ['[toolchain]\nchannel = "1.98.0"\ncomponents = ["Clippy"]\n', /components/],
    ['[toolchain]\nchannel = "1.98.0"\ncomponents = ["a",,"b"]\n', /components/],
    ['[toolchain]\nchannel = "1.98.0\0"\n', /text/],
  ]) assert.throws(() => parseV3M2RustToolchainFile(text), pattern, JSON.stringify(text));
});

test('Rust toolchain pin is read only from a regular bounded file', {
  skip: process.platform === 'win32',
}, async () => {
  const root = await mkdtemp(join(await realpath(tmpdir()), 'qv-m2-toolchain-pin-'));
  const file = join(root, 'rust-toolchain.toml');
  try {
    await assert.rejects(readV3M2RustToolchainPin(root), { code: 'ENOENT' });
    await writeFile(file, '[toolchain]\nchannel = "1.98.0"\n');
    assert.equal((await readV3M2RustToolchainPin(root)).channel, '1.98.0');
    await writeFile(file, `[toolchain]\nchannel = "1.98.0"\n# ${'x'.repeat(4_096)}\n`);
    await assert.rejects(readV3M2RustToolchainPin(root), /size is invalid/);
    await writeFile(file, '');
    await assert.rejects(readV3M2RustToolchainPin(root), /size is invalid/);
    await writeFile(file, Buffer.from([0xff, 0xfe]));
    await assert.rejects(readV3M2RustToolchainPin(root));
    await rm(file);
    await writeFile(join(root, 'real.toml'), '[toolchain]\nchannel = "1.98.0"\n');
    await symlink(join(root, 'real.toml'), file, 'file');
    await assert.rejects(readV3M2RustToolchainPin(root), /regular non-symbolic file/);
  } finally { await rm(root, { force: true, recursive: true }); }
});

test('Rust toolchain verification runs the pinned release through rustup and names a mismatch', async () => {
  const pin = parseV3M2RustToolchainFile('[toolchain]\nchannel = "1.98.0"\n');
  assert.deepEqual({ ...v3M2RustToolchainInvocation(pin, 'cargo', ['fmt']) },
    { args: ['run', '1.98.0', 'cargo', 'fmt'], command: 'rustup' });
  const calls = [];
  const runner = (versions) => async (request) => {
    calls.push(request);
    const tool = request.args[2];
    return { stdout: rustVersionOutput(tool, versions[tool]) };
  };
  const verified = await verifyV3M2RustToolchain({
    companionRoot: '/synthetic', env: { RUSTUP_AUTO_INSTALL: '0' }, pin,
    run: runner({ cargo: '1.98.0', rustc: '1.98.0' }),
  });
  assert.equal(verified.channel, '1.98.0');
  assert.match(verified.rustc, /^rustc 1\.98\.0 /);
  assert.match(verified.cargo, /^cargo 1\.98\.0 /);
  assert.deepEqual(calls.map(({ command, args }) => [command, ...args]), [
    ['rustup', 'run', '1.98.0', 'rustc', '-vV'],
    ['rustup', 'run', '1.98.0', 'cargo', '--version', '--verbose'],
  ]);
  assert.ok(calls.every(({ env }) => env.RUSTUP_AUTO_INSTALL === '0'));
  for (const [versions, pattern] of [
    [{ cargo: '1.98.0', rustc: '1.98.1' }, /rustc reports 1\.98\.1 but rust-toolchain\.toml pins 1\.98\.0/],
    [{ cargo: '1.97.1', rustc: '1.98.0' }, /cargo reports 1\.97\.1 but rust-toolchain\.toml pins 1\.98\.0/],
    [{ cargo: '1.98.0', rustc: '1.99.0-nightly' }, /rustc reports 1\.99\.0-nightly but/],
  ]) {
    await assert.rejects(verifyV3M2RustToolchain({
      companionRoot: '/synthetic', env: {}, pin, run: runner(versions),
    }), pattern);
  }
  await assert.rejects(verifyV3M2RustToolchain({
    companionRoot: '/synthetic', env: {}, pin, run: async () => ({ stdout: 'rustc 1.98.0\n' }),
  }), /reports no release but/);
  await assert.rejects(verifyV3M2RustToolchain({
    companionRoot: '/synthetic', env: {}, pin, run: async () => ({ stdout: `release: 1.98.0\n${'x'.repeat(20_000)}` }),
  }), /version output is invalid/);
  await assert.rejects(verifyV3M2RustToolchain({
    companionRoot: '/synthetic', env: {}, pin,
    run: async () => { throw new Error("rustup failed (1): error: toolchain '1.98.0' is not installed"); },
  }), /Rust 1\.98\.0 cannot run through rustup: .*not installed/);
});

test('M2 gate and Rust maximum wrapper refuse a mismatched toolchain before any Rust build', {
  skip: process.platform === 'win32' || !currentRuntimeQualified,
}, async () => {
  const sandbox = await mkdtemp(join(await realpath(tmpdir()), 'qv-m2-toolchain-refusal-'));
  const bin = join(sandbox, 'bin');
  const log = join(sandbox, 'rustup.log');
  try {
    const companion = await createSyntheticCompanion(sandbox, { git: true });
    await mkdir(bin);
    await writeFile(join(bin, 'rustup'), `#!/bin/sh
printf '%s\\n' "$*" >> '${log}'
case "$3" in
  rustc) printf 'rustc 1.98.1 (aaaaaaaaa 2026-08-20)\\nrelease: 1.98.1\\n' ;;
  cargo) printf 'cargo 1.98.1 (bbbbbbbbb 2026-08-05)\\nrelease: 1.98.1\\n' ;;
esac
`);
    await chmod(join(bin, 'rustup'), 0o700);
    const environment = {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      QV_M2_RUST_ROOT: companion,
    };
    for (const script of ['scripts/verify-v3-m2-complete.mjs', 'scripts/verify-v3-m2-rust-maximum.mjs']) {
      const failure = await runScript(script, environment);
      assert.equal(failure.code, 1);
      assert.match(failure.stderr, /rustc reports 1\.98\.1 but rust-toolchain\.toml pins 1\.98\.0/);
      assert.doesNotMatch(failure.stdout, /M2 gate:/);
    }
    const invocations = (await readFile(log, 'utf8')).trim().split('\n');
    assert.ok(invocations.length > 0 && invocations.every((line) => line === 'run 1.98.0 rustc -vV'),
      'only the version probe may run before the refusal');
  } finally { await rm(sandbox, { force: true, recursive: true }); }
});

test('M2 gate and Rust maximum wrapper require an explicit canonical companion root', {
  skip: process.platform === 'win32' || !currentRuntimeQualified,
}, async () => {
  const sandbox = await mkdtemp(join(await realpath(tmpdir()), 'qv-m2-root-refusal-'));
  try {
    const companion = await createSyntheticCompanion(sandbox, { git: true });
    const alias = join(sandbox, 'alias');
    await symlink(companion, alias, 'dir');
    const withoutRoot = { ...process.env };
    delete withoutRoot.QV_M2_RUST_ROOT;
    for (const [root, pattern] of [
      [undefined, /QV_M2_RUST_ROOT must name the Rust companion/],
      ['relative/qv-cli', /must be absolute/],
      [alias, /non-symbolic directory/],
    ]) {
      const environment = root === undefined ? withoutRoot : { ...withoutRoot, QV_M2_RUST_ROOT: root };
      for (const [script, extra] of [
        ['scripts/verify-v3-m2-complete.mjs', []],
        ['scripts/verify-v3-m2-complete.mjs', ['--plan']],
        ['scripts/verify-v3-m2-rust-maximum.mjs', []],
      ]) {
        const failure = await runScript(script, environment, extra);
        assert.equal(failure.code, 1);
        assert.match(failure.stderr, pattern);
        assert.equal(failure.stderr.includes(dirname(process.cwd())), false);
        assert.doesNotMatch(failure.stdout, /M2 gate:/);
      }
    }
  } finally { await rm(sandbox, { force: true, recursive: true }); }
});

test('M2 completion refuses a companion with uncommitted changes before any step', {
  skip: process.platform === 'win32' || !currentRuntimeQualified,
}, async () => {
  const sandbox = await mkdtemp(join(await realpath(tmpdir()), 'qv-m2-dirty-refusal-'));
  const bin = join(sandbox, 'bin');
  const log = join(sandbox, 'rustup.log');
  try {
    const companion = await createSyntheticCompanion(sandbox, { git: true });
    const cleanliness = async () => assertV3M2CompanionClean(await snapshotV3M2Source(companion));
    await cleanliness();
    await mkdir(bin);
    await writeFile(join(bin, 'rustup'), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\n`);
    await chmod(join(bin, 'rustup'), 0o700);
    const environment = {
      ...process.env, PATH: `${bin}:${process.env.PATH}`, QV_M2_RUST_ROOT: companion,
    };
    for (const [change, restore] of [
      [() => writeFile(join(companion, 'extra.rs'), '// new\n'), () => rm(join(companion, 'extra.rs'))],
      [() => writeFile(join(companion, 'Cargo.lock'), '# changed\n'), () => writeFile(join(companion, 'Cargo.lock'), '')],
    ]) {
      await change();
      await assert.rejects(cleanliness(), /1 uncommitted change\(s\); completion evidence must name a clean revision/);
      const failure = await runScript('scripts/verify-v3-m2-complete.mjs', environment);
      assert.equal(failure.code, 1);
      assert.match(failure.stderr, /uncommitted change/);
      assert.doesNotMatch(failure.stdout, /M2 gate:/);
      await restore();
      await cleanliness();
    }
    await assert.rejects(readFile(log), { code: 'ENOENT' }, 'no toolchain probe may precede the refusal');
  } finally { await rm(sandbox, { force: true, recursive: true }); }
});

test('the gate selects every M2 test and fails when a test file it names is missing', async () => {
  const selected = await discoverJavaScriptTests();
  assert.equal(selected.length, 32);
  assert.ok(selected.every((path) => !path.includes('shamir')));
  const directory = await mkdtemp(join(tmpdir(), 'qv-m2-gate-'));
  try {
    await mkdir(join(directory, 'tests/core'), { recursive: true });
    await mkdir(join(directory, 'tests/cli'), { recursive: true });
    await writeFile(join(directory, 'tests/core/v3-m2-example.test.mjs'), '');
    await assert.rejects(discoverJavaScriptTests(directory), { code: 'ENOENT' });
    await writeFile(join(directory, 'tests/cli/v3-m2-node-posix-transactional-spool.test.mjs'), '');
    assert.equal((await discoverJavaScriptTests(directory)).length, 2);
    await rm(join(directory, 'tests/core/v3-m2-example.test.mjs'));
    await assert.rejects(discoverJavaScriptTests(directory), /selection is empty/u);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
