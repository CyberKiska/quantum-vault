import { spawn } from 'node:child_process';
import { lstat, readdir, readFile } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { V3_M2_IMPLEMENTATION_PROFILE } from '../src/core/crypto/v3/m2/implementation-profile.js';
import { readJsonStrict } from './lib/strict-json.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPLETED_EVIDENCE_STATUS = 'machine-verified-exploratory-disabled';
const REQUIRED_NODE = Object.freeze({ major: 24, minor: 20, patch: 0 });
const REQUIRED_OPENSSL = Object.freeze({ major: 3, minor: 5, patch: 0 });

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
    'Node.js is below the frozen M2 implementation minimum 24.20.0');
  assert(atLeast(parseVersion(runtime.openssl, 'OpenSSL'), REQUIRED_OPENSSL),
    'OpenSSL is below the frozen M2 implementation minimum 3.5.0');

  assert(wire?.format === 'quantum-vault-v3-m2-wire-profile-registry/v1'
    && wire.status === 'proposed-disabled'
    && wire.formatGeneration === 3,
  'M2 wire registry identity, generation, or disabled state mismatch');
  assert(wire.conformingBytesEnabled === false
    && wire.providerOperationsEnabled === false
    && wire.plaintextReleaseEnabled === false,
  'M2 wire registry enabled a production, provider, or plaintext-release switch');
  assert(wire.crossLanguageEvidence?.status === COMPLETED_EVIDENCE_STATUS,
    'M2 cross-language evidence is not machine-verified');

  assert(sealed?.format === 'quantum-vault-v3-m2-sealed-carrier-registry/v1'
    && sealed.status === 'proposed-disabled',
  'M2 sealed-carrier registry identity or disabled state mismatch');
  assert(sealed.conformingBytesEnabled === false
    && sealed.providerOperationsEnabled === false
    && sealed.providerPlanEnabled === false
    && sealed.plaintextReleaseEnabled === false,
  'M2 sealed-carrier registry enabled a production, provider, plan, or release switch');
  assert(sealed.crossLanguageEvidence?.status === COMPLETED_EVIDENCE_STATUS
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
    evidenceStatus: COMPLETED_EVIDENCE_STATUS,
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

async function discoverJavaScriptTests() {
  const coreRoot = resolve(root, 'tests/core');
  const core = (await readdir(coreRoot, { withFileTypes: true }))
    .filter((entry) => entry.isFile()
      && (entry.name.startsWith('v3-m2-')
        || entry.name.startsWith('v3-qenc-')
        || entry.name === 'shamir-rs-known-answer.test.mjs'))
    .map((entry) => resolve(coreRoot, entry.name));
  const cli = [resolve(root, 'tests/cli/v3-m2-node-posix-transactional-spool.test.mjs')];
  for (const path of [...core, ...cli]) await regularFile(path, 'M2 JavaScript test');
  return [...core.sort(), ...cli];
}

function companionRoot() {
  const configured = process.env.QV_M2_RUST_ROOT;
  const candidate = configured ?? resolve(root, '..', '..', 'qv-cli');
  assert(isAbsolute(candidate), 'QV_M2_RUST_ROOT must be absolute');
  return resolve(candidate);
}

function runCommand({ args, command, cwd, env = {} }) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, {
      cwd,
      env: { ...process.env, ...env },
      shell: false,
      stdio: 'inherit',
    });
    child.once('error', reject);
    child.once('exit', (code, signal) => {
      if (code === 0 && signal === null) resolveRun();
      else reject(new Error(`${command} ${args.join(' ')} failed (${signal ?? code})`));
    });
  });
}

export async function buildV3M2CompletionPlan() {
  const rustRoot = companionRoot();
  await regularFile(resolve(rustRoot, 'Cargo.toml'), 'Rust companion Cargo.toml');
  await regularFile(resolve(rustRoot, 'Cargo.lock'), 'Rust companion Cargo.lock');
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
    Object.freeze({
      args: Object.freeze(['fmt', '--all', '--', '--check']),
      command: 'cargo', cwd: rustRoot, id: 'rust:fmt',
    }),
    Object.freeze({
      args: Object.freeze([
        'clippy', '--workspace', '--all-targets', '--all-features', '--locked', '--offline',
        '--', '-D', 'warnings',
      ]),
      command: 'cargo', cwd: rustRoot, id: 'rust:clippy',
    }),
    Object.freeze({
      args: Object.freeze(['test', '--workspace', '--locked', '--offline']),
      command: 'cargo', cwd: rustRoot, id: 'rust:workspace-tests',
    }),
    Object.freeze({
      args: Object.freeze([
        'test', '-p', 'qvault-core', '--test', 'corpus_oracle_parity',
        'corpus_bytes_match_oracle_when_qv_oracle_root_set', '--locked', '--offline',
        '--', '--ignored', '--exact',
      ]),
      command: 'cargo',
      cwd: rustRoot,
      env: Object.freeze({ QV_ORACLE_ROOT: root }),
      id: 'rust:byte-for-byte-corpus-parity',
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
  await assertOfflineM2Source(companionRoot());
  const plan = await buildV3M2CompletionPlan();
  if (arguments_[0] === '--plan') {
    process.stdout.write(`${JSON.stringify({
      commands: plan.map(({ args, command, cwd, id }) => ({ args, command, cwd, id })),
      completionClaim: false,
      status: 'plan-only-exploratory-disabled',
      ...summary,
    }, null, 2)}\n`);
    return;
  }
  for (const step of plan) {
    process.stdout.write(`M2 gate: ${step.id}\n`);
    await runCommand(step);
  }
  process.stdout.write(`${JSON.stringify({
    commandsPassed: plan.length,
    conformingBytesEnabled: false,
    productionEligible: false,
    providerOperationsEnabled: false,
    status: 'technical-m2-complete-exploratory-disabled',
    ...summary,
  })}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().catch((error) => {
    console.error(`V3 M2 technical completion: FAIL: ${error.message}`);
    process.exitCode = 1;
  });
}
