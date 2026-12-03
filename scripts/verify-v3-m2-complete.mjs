import { createHash } from 'node:crypto';
import { lstat, mkdtemp, readdir, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { V3_M2_IMPLEMENTATION_PROFILE } from '../src/core/crypto/v3/m2/implementation-profile.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import {
  readV3M2RustToolchainPin,
  resolveV3M2RustCompanionRoot,
  runBoundedProcess,
  v3M2RustToolchainInvocation,
  verifyV3M2RustToolchain,
} from './verify-v3-m2-rust-maximum.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPLETED_EVIDENCE_STATUS = 'machine-verified-exploratory-disabled';
const REQUIRED_EVIDENCE_STATUS = 'required-before-m2-completion';
const REQUIRED_NODE = Object.freeze({ major: 24, minor: 20, patch: 0 });
const REQUIRED_OPENSSL = Object.freeze({ major: 3, minor: 5, patch: 0 });
const M2_GATE_STEP_TIMEOUT_MS = 30 * 60 * 1_000;

const STATIC_VERIFIER_COMMANDS = Object.freeze([
  ['scripts/verify-v3-corpus-manifest.mjs'],
  ['scripts/verify-v3-m2-wire-profiles.mjs'],
  ['scripts/generate-v3-m2-math-kats.mjs', '--verify'],
  ['scripts/generate-v3-m2-local-spool-kats.mjs', '--verify'],
  ['scripts/verify-v3-m2-sealed-carrier-registry.mjs'],
  ['scripts/generate-v3-m2-sealed-context-kats.mjs', '--verify'],
  ['scripts/verify-v3-crypto-suite-composition.mjs'],
  ['scripts/verify-v3-crypto-suite-composition-kat.mjs'],
  ['scripts/verify-v3-ml-kem-key-profile.mjs'],
  ['scripts/verify-v3-ml-kem-key-kat.mjs'],
  ['scripts/verify-v3-resource-plan.mjs'],
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function parseVersion(value, label) {
  const match = /^(?:v|OpenSSL\s+)?(\d+)\.(\d+)\.(\d+)/.exec(value ?? '');
  assert(match, `${label} version is unavailable or malformed`);
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

function atLeast(actual, required) {
  return actual.major > required.major
    || (actual.major === required.major && actual.minor > required.minor)
    || (actual.major === required.major
      && actual.minor === required.minor
      && actual.patch >= required.patch);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  assert(JSON.stringify(actual) === JSON.stringify(wanted), `${label} keys mismatch`);
}

export function verifyV3M2CompletionState({ implementationProfile, runtime, sealed, wire }) {
  exactKeys(runtime, ['node', 'openssl'], 'runtime');
  assert(atLeast(parseVersion(runtime.node, 'Node.js'), REQUIRED_NODE),
    'Node.js is below the frozen M2 implementation minimum 26.14.0');
  assert(atLeast(parseVersion(runtime.openssl, 'OpenSSL'), REQUIRED_OPENSSL),
    'OpenSSL is below the frozen M2 implementation minimum 3.5.0');
  assertV3M2QualifiedFixtureRuntime(runtime);

  assert(wire?.format === 'quantum-vault-v3-m2-wire-profile-registry/v1'
    && wire.status === 'proposed-disabled'
    && wire.formatGeneration === 3,
  'M2 wire registry identity, generation, or disabled state mismatch');
  assert(wire.conformingBytesEnabled === false
    && wire.providerOperationsEnabled === false
    && wire.plaintextReleaseEnabled === false,
  'M2 wire registry enabled a production, provider, or plaintext-release switch');
  // Registry requirements are inputs, never execution receipts. Even a carried
  // machine-verified label cannot skip this invocation's complete live run.
  assert([REQUIRED_EVIDENCE_STATUS, COMPLETED_EVIDENCE_STATUS]
    .includes(wire.crossLanguageEvidence?.status),
  'M2 cross-language evidence requirement is invalid');

  assert(sealed?.format === 'quantum-vault-v3-m2-sealed-carrier-registry/v1'
    && sealed.status === 'proposed-disabled',
  'M2 sealed-carrier registry identity or disabled state mismatch');
  assert(sealed.conformingBytesEnabled === false
    && sealed.providerOperationsEnabled === false
    && sealed.providerPlanEnabled === false
    && sealed.plaintextReleaseEnabled === false,
  'M2 sealed-carrier registry enabled a production, provider, plan, or release switch');
  assert(sealed.crossLanguageEvidence?.status === wire.crossLanguageEvidence.status
    && sealed.crossLanguageEvidence.purposeSubstitutionMustFail === true,
  'M2 sealed-carrier evidence or purpose-substitution rule is incomplete');

  exactKeys(implementationProfile, [
    'conformingBytesEnabled',
    'facadeId',
    'formatGeneration',
    'implementation',
    'networkRequired',
    'participantModeGateRequired',
    'plaintextReleaseEnabledByDefault',
    'productionEligible',
    'providerOperationsEnabledByDefault',
    'status',
    'technicalGateId',
    'wire',
  ], 'M2 implementation profile');
  assert(implementationProfile.technicalGateId === 'v3:m2-complete/v1'
    && implementationProfile.facadeId === 'QV-M2-PERSONAL-BACKUP-FACADE-v1'
    && implementationProfile.status === 'exploratory-disabled'
    && implementationProfile.formatGeneration === 3,
  'M2 implementation profile identity mismatch');
  assert(implementationProfile.conformingBytesEnabled === false
    && implementationProfile.productionEligible === false
    && implementationProfile.providerOperationsEnabledByDefault === false
    && implementationProfile.plaintextReleaseEnabledByDefault === false
    && implementationProfile.networkRequired === false
    && implementationProfile.participantModeGateRequired === false,
  'M2 implementation profile violates disabled, offline, or optional-participant boundaries');
  assert(implementationProfile.implementation.advertisedMaximumRepresentationBytes
      === 8 * 1_048_576
    && implementationProfile.implementation.byteSourceReadMaximumBytes === 1_048_576
    && implementationProfile.implementation.inMemoryRecoveryBatchMaximumBytes
      === 64 * 1_048_576
    && implementationProfile.implementation.singleSecretAllocationMaximumBytes === 1_048_576
    && implementationProfile.implementation.trackedLiveSecretMaximumBytes === 9 * 1_048_576,
  'M2 advertised implementation resource profile mismatch');
  assert(BigInt(implementationProfile.wire.qvrpMaximumBytes)
      > BigInt(implementationProfile.implementation.advertisedMaximumRepresentationBytes)
    && BigInt(implementationProfile.wire.qvcsMaximumBytes)
      > BigInt(implementationProfile.implementation.qvcsWholeBufferMaximumBytes),
  'M2 wire and advertised implementation maxima are not distinct');
  return Object.freeze({
    advertisedMaximumRepresentationBytes:
      implementationProfile.implementation.advertisedMaximumRepresentationBytes,
    evidenceStatus: REQUIRED_EVIDENCE_STATUS,
    facadeId: implementationProfile.facadeId,
    status: implementationProfile.status,
    technicalGateId: implementationProfile.technicalGateId,
  });
}

async function regularFile(path, label) {
  const info = await lstat(path);
  assert(info.isFile() && !info.isSymbolicLink(), `${label} must be a regular non-symbolic file`);
}

async function assertOfflineM2Source(rustRoot) {
  const sourceRoot = resolve(root, 'src/core/crypto/v3/m2');
  const files = (await readdir(sourceRoot, { withFileTypes: true }))
    .filter((entry) => entry.isFile() && entry.name.endsWith('.js'))
    .map((entry) => resolve(sourceRoot, entry.name));
  const forbidden = /\b(?:fetch|WebSocket|XMLHttpRequest)\s*\(|node:(?:http|https|net|tls|dns)/;
  for (const path of files) {
    const text = await readFile(path, 'utf8');
    assert(!forbidden.test(text), `M2 core contains a network surface: ${path}`);
  }
  const rustDirectories = [
    resolve(rustRoot, 'crates/qvault-core/src/v3/m2'),
    resolve(rustRoot, 'crates/qvault-core/src/v3/qenc'),
  ];
  const rustForbidden = /\b(?:std|tokio|async_std)::net\b|\b(?:hyper|reqwest|ureq)::/;
  for (const directory of rustDirectories) {
    const rustFiles = (await readdir(directory, { withFileTypes: true }))
      .filter((entry) => entry.isFile() && entry.name.endsWith('.rs'))
      .map((entry) => resolve(directory, entry.name));
    for (const path of rustFiles) {
      const text = await readFile(path, 'utf8');
      assert(!rustForbidden.test(text), `Rust M2 core contains a network surface: ${path}`);
    }
  }
}

// Files the gate names explicitly must exist: a missing one fails the gate instead of shrinking it.
const M2_NAMED_TESTS = Object.freeze(['tests/cli/v3-m2-node-posix-transactional-spool.test.mjs']);

export async function discoverJavaScriptTests(repositoryRoot = root) {
  const coreRoot = resolve(repositoryRoot, 'tests/core');
  const core = (await readdir(coreRoot, { withFileTypes: true }))
    .filter((entry) => entry.isFile()
      && (entry.name.startsWith('v3-m2-') || entry.name.startsWith('v3-qenc-')))
    .map((entry) => resolve(coreRoot, entry.name));
  assert(core.length > 0, 'M2 JavaScript test selection is empty');
  const named = M2_NAMED_TESTS.map((path) => resolve(repositoryRoot, path));
  for (const path of [...core, ...named]) await regularFile(path, 'M2 JavaScript test');
  return [...core.sort(), ...named];
}

async function runCommand({ args, command, cwd, env = {}, signal }, cargoTarget) {
  const environment = { ...process.env, ...env };
  // Never share Cargo artifacts between companion checkouts. The maximum
  // wrapper independently creates its own fresh target and rejects overrides.
  delete environment.CARGO_TARGET_DIR;
  if (command === 'rustup') {
    assert(!environment.RUSTUP_TOOLCHAIN, 'RUSTUP_TOOLCHAIN is forbidden during the M2 technical gate');
    environment.CARGO_TARGET_DIR = cargoTarget;
    environment.CARGO_NET_OFFLINE = 'true';
    environment.RUSTUP_AUTO_INSTALL = '0';
  }
  return runBoundedProcess({
    args,
    command,
    cwd,
    env: environment,
    mirrorOutput: true,
    signal,
    timeoutMs: M2_GATE_STEP_TIMEOUT_MS,
  });
}

const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');

export async function snapshotV3M2Source(repositoryRoot, signal) {
  const repository = await realpath(repositoryRoot);
  assert(repository === resolve(repositoryRoot), 'M2 source root contains a symbolic link');
  const git = async (args) => (await runBoundedProcess({
    command: 'git', args, cwd: repository, env: process.env, signal,
    timeoutMs: 30_000,
  })).stdout;
  const paths = (await git(['ls-files', '-co', '--exclude-standard', '-z']))
    .split('\0').filter(Boolean);
  const files = [];
  for (const path of [...new Set(paths)].sort()) {
    assert(!path.split('/').includes('..') && !isAbsolute(path), 'M2 source path escapes root');
    const absolute = resolve(repository, path);
    let info;
    try { info = await lstat(absolute); } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      files.push({ path, missing: true });
      continue;
    }
    assert(info.isFile() && !info.isSymbolicLink() && await realpath(absolute) === absolute,
      `M2 source is not a regular non-symbolic file: ${path}`);
    files.push({ path, byteLength: info.size, sha3_512: digest(await readFile(absolute)) });
  }
  assert(files.length > 0, 'M2 source inventory is empty');
  return Object.freeze({
    root: repository,
    revision: (await git(['rev-parse', 'HEAD'])).trim(),
    dirtyFiles: await git(['status', '--short']),
    files,
    manifestSha3_512: digest(JSON.stringify(files)),
  });
}

// Evidence must name a revision; a dirty companion names none.
export function assertV3M2CompanionClean(snapshot) {
  const changed = snapshot.dirtyFiles.split('\n').filter(Boolean).length;
  assert(changed === 0,
    `Rust companion has ${changed} uncommitted change(s); completion evidence must name a clean revision`);
}

export function assertV3M2SourceUnchanged(before, after) {
  assert(JSON.stringify(before) === JSON.stringify(after),
    'M2 sources changed during execution; completion evidence is invalid');
}

export async function executeV3M2CompletionPlan(plan, { signal, cargoTarget }) {
  assert(plan.length > 0 && new Set(plan.map(({ id }) => id)).size === plan.length,
    'M2 completion command inventory is empty or duplicated');
  const completed = [];
  for (const step of plan) {
    assert(!signal?.aborted, 'M2 completion cancelled');
    process.stdout.write(`M2 gate: ${step.id}\n`);
    const result = await runCommand({ ...step, signal }, cargoTarget);
    completed.push({
      id: step.id, command: step.command, args: step.args, cwd: step.cwd,
      environment: step.env ?? {}, exitCode: 0,
      stdoutSha3_512: digest(result.stdout), stderrSha3_512: digest(result.stderr),
    });
  }
  assert(!signal?.aborted, 'M2 completion cancelled');
  return completed;
}

export async function buildV3M2CompletionPlan(configuredRoot = process.env.QV_M2_RUST_ROOT) {
  const rustRoot = await resolveV3M2RustCompanionRoot(configuredRoot);
  const pin = await readV3M2RustToolchainPin(rustRoot);
  const rustStep = (id, args, env) => Object.freeze({
    ...v3M2RustToolchainInvocation(pin, 'cargo', args),
    cwd: rustRoot,
    ...(env && { env }),
    id,
  });
  const javascriptTests = await discoverJavaScriptTests();
  return Object.freeze([
    ...STATIC_VERIFIER_COMMANDS.map((args) => Object.freeze({
      args: Object.freeze([...args]), command: process.execPath, cwd: root, id: `js:${args[0]}`,
    })),
    Object.freeze({
      args: Object.freeze(['--test', ...javascriptTests]),
      command: process.execPath,
      cwd: root,
      id: 'js:m2-qenc-tests',
    }),
    Object.freeze({
      args: Object.freeze([
        'scripts/benchmark-v3-m2-stage12-qvrp.mjs',
        '--bytes=8388608',
        '--qualify-advertised-maximum',
      ]),
      command: process.execPath,
      cwd: root,
      id: 'js:advertised-maximum-measurement',
    }),
    rustStep('rust:fmt', ['fmt', '--all', '--', '--check']),
    rustStep('rust:clippy', [
      'clippy', '--workspace', '--all-targets', '--all-features', '--locked', '--offline',
      '--', '-D', 'warnings',
    ]),
    rustStep('rust:workspace-tests', ['test', '--workspace', '--locked', '--offline']),
    rustStep('rust:byte-for-byte-corpus-parity', [
      'test', '-p', 'qvault-core', '--test', 'corpus_oracle_parity',
      'corpus_bytes_match_oracle_when_qv_oracle_root_set', '--locked', '--offline',
      '--', '--ignored', '--exact',
    ], Object.freeze({ QV_ORACLE_ROOT: root })),
    Object.freeze({
      args: Object.freeze(['scripts/verify-v3-m2-rust-maximum.mjs']),
      command: process.execPath,
      cwd: root,
      id: 'rust:advertised-maximum-measurement',
    }),
  ]);
}

async function loadState() {
  const [wire, sealed] = await Promise.all([
    readJsonStrict(resolve(root, 'docs/schema/v3/m2/wire-profiles.json')),
    readJsonStrict(resolve(root, 'docs/schema/v3/m2/sealed-carrier-registry.json')),
  ]);
  return { implementationProfile: V3_M2_IMPLEMENTATION_PROFILE, runtime: {
    node: process.version,
    openssl: process.versions.openssl,
  }, sealed, wire };
}

async function main() {
  const arguments_ = process.argv.slice(2);
  assert(arguments_.length <= 1 && arguments_.every((value) => value === '--plan'),
    'usage: node scripts/verify-v3-m2-complete.mjs [--plan]');
  const summary = verifyV3M2CompletionState(await loadState());
  const rustRoot = await resolveV3M2RustCompanionRoot();
  await assertOfflineM2Source(rustRoot);
  const plan = await buildV3M2CompletionPlan(rustRoot);
  if (arguments_[0] === '--plan') {
    process.stdout.write(`${JSON.stringify({
      ...summary,
      commands: plan.map(({ args, command, cwd, id }) => ({ args, command, cwd, id })),
      completionClaim: false,
      status: 'plan-only-exploratory-disabled',
    }, null, 2)}\n`);
    return;
  }
  const cancellation = new AbortController();
  const cancel = () => cancellation.abort();
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  let temporaryRoot;
  try {
    const roots = [root, rustRoot];
    const snapshot = () => Promise.all(roots.map((path) =>
      snapshotV3M2Source(path, cancellation.signal)));
    const sources = await snapshot();
    assertV3M2CompanionClean(sources[1]);
    // Refuse a toolchain other than the companion's pin before any step runs.
    const pin = await readV3M2RustToolchainPin(rustRoot);
    const rustToolchain = () => verifyV3M2RustToolchain({
      companionRoot: rustRoot, pin, signal: cancellation.signal,
    });
    const toolchain = await rustToolchain();
    temporaryRoot = await mkdtemp(resolve(tmpdir(), 'qv-m2-completion-'));
    const completed = await executeV3M2CompletionPlan(plan, {
      signal: cancellation.signal, cargoTarget: resolve(temporaryRoot, 'target'),
    });
    assertV3M2SourceUnchanged(sources, await snapshot());
    assert(JSON.stringify(toolchain) === JSON.stringify(await rustToolchain()),
      'Rust toolchain changed during execution; completion evidence is invalid');
    verifyV3M2CompletionState(await loadState());
    assert(!cancellation.signal.aborted, 'M2 completion cancelled');
    // Cleanup is part of this gate too: emit no completion if it fails.
    await rm(temporaryRoot, { recursive: true, force: true });
    temporaryRoot = undefined;
    process.stdout.write(`${JSON.stringify({
      ...summary,
      format: 'quantum-vault-v3-m2-completion-execution/v1',
      commandsPassed: completed.length,
      completed,
      sources,
      rustToolchain: toolchain,
      runtime: { node: process.version, openssl: process.versions.openssl },
      conformingBytesEnabled: false,
      productionEligible: false,
      providerOperationsEnabled: false,
      evidenceStatus: COMPLETED_EVIDENCE_STATUS,
      status: 'technical-m2-complete-exploratory-disabled',
    })}\n`);
  } finally {
    if (temporaryRoot) await rm(temporaryRoot, { recursive: true, force: true });
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().catch((error) => {
    console.error(`V3 M2 technical completion: FAIL: ${error.message}`);
    process.exitCode = 1;
  });
}
