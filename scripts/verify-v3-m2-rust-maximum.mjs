import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
} from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

import { validateV3TypedReference } from '../src/core/crypto/v3/digest-profile.js';
import { V3_M2_IMPLEMENTATION_PROFILE } from '../src/core/crypto/v3/m2/implementation-profile.js';
import {
  buildV3M2MaximumSealedRecoveryCorpusFixture,
  V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
} from '../tests/helpers/v3-m2-recovery-fixture.mjs';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';

export const V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX = 'QV_M2_RUST_MAXIMUM_RECEIPT ';

const ADVERTISED_REPRESENTATION_BYTES =
  V3_M2_IMPLEMENTATION_PROFILE.implementation.advertisedMaximumRepresentationBytes;
const CARGO_BUILD_TIMEOUT_MS = 15 * 60 * 1_000;
const RUST_RECOVERY_TIMEOUT_MS = 15 * 60 * 1_000;
const TERMINATION_GRACE_MS = 5_000;
const MAXIMUM_CAPTURED_OUTPUT_BYTES = 64 * 1024 * 1024;
const RUST_TEST_TARGET = 'v3_m2_maximum_recovery';
const RUST_TEST_NAME =
  'physically_recovers_and_transactionally_publishes_the_advertised_8_mib_maximum';
const RECEIPT_FORMAT = 'quantum-vault-v3-m2-rust-maximum-receipt/v1';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function checkCancellation(signal) {
  if (signal?.aborted === true) throw new Error('Rust maximum-recovery gate cancelled');
}

function exactKeys(value, keys, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...keys].sort()),
    `${label} keys mismatch`);
}

function isContained(root, path) {
  const value = relative(root, path);
  return value === '' || (!value.startsWith('..') && !isAbsolute(value));
}

async function canonicalRegularFile(path, root, label) {
  const absolute = resolve(path);
  assert(isContained(root, absolute), `${label} escapes its required root`);
  const info = await lstat(absolute);
  assert(info.isFile() && !info.isSymbolicLink(),
    `${label} must be a regular non-symbolic file`);
  const canonical = await realpath(absolute);
  assert(canonical === absolute && isContained(root, canonical),
    `${label} must not contain a symbolic-link path component`);
  return canonical;
}

async function canonicalDirectory(path, root, label) {
  const absolute = resolve(path);
  assert(isContained(root, absolute), `${label} escapes its required root`);
  const info = await lstat(absolute);
  assert(info.isDirectory() && !info.isSymbolicLink(),
    `${label} must be a regular non-symbolic directory`);
  const canonical = await realpath(absolute);
  assert(canonical === absolute && isContained(root, canonical),
    `${label} must not contain a symbolic-link path component`);
  return canonical;
}

async function assertPathMissing(path, label) {
  try {
    await lstat(path);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  throw new Error(`${label} already exists`);
}

export async function resolveV3M2RustCompanionRoot(
  configured = process.env.QV_M2_RUST_ROOT,
) {
  assert(typeof configured === 'string' && configured !== '',
    'QV_M2_RUST_ROOT must name the Rust companion checkout as an absolute path');
  assert(isAbsolute(configured), 'QV_M2_RUST_ROOT must be absolute');
  const absolute = resolve(configured);
  const info = await lstat(absolute);
  assert(info.isDirectory() && !info.isSymbolicLink(),
    'Rust companion root must be a regular non-symbolic directory');
  const canonical = await realpath(absolute);
  assert(canonical === absolute, 'Rust companion root must not contain symbolic-link components');
  await Promise.all([
    canonicalRegularFile(join(canonical, 'Cargo.toml'), canonical, 'Rust Cargo.toml'),
    canonicalRegularFile(join(canonical, 'Cargo.lock'), canonical, 'Rust Cargo.lock'),
    canonicalRegularFile(
      join(canonical, 'crates/qvault-core/tests/v3_m2_maximum_recovery.rs'),
      canonical,
      'dedicated Rust maximum-recovery integration target',
    ),
  ]);
  return canonical;
}

const RUST_TOOLCHAIN_FILE = 'rust-toolchain.toml';
const RUST_TOOLCHAIN_FILE_MAXIMUM_BYTES = 4_096;

// Closed subset of rustup's toolchain file: an exact release, an optional
// profile and an optional one-line component list. Anything else is refused.
export function parseV3M2RustToolchainFile(text) {
  assert(typeof text === 'string' && !text.includes('\0'),
    `${RUST_TOOLCHAIN_FILE} must be text`);
  const values = new Map();
  let header = false;
  for (const raw of text.split(/\r?\n/u)) {
    const line = raw.replace(/\s*#.*$/u, '').trim();
    if (line === '') continue;
    if (line === '[toolchain]') {
      assert(!header, `${RUST_TOOLCHAIN_FILE} repeats [toolchain]`);
      header = true;
      continue;
    }
    const entry = /^(channel|profile|components)\s*=\s*(.+)$/u.exec(line);
    assert(header && entry && !values.has(entry[1]),
      `${RUST_TOOLCHAIN_FILE} has an unsupported, repeated or misplaced line`);
    values.set(entry[1], entry[2]);
  }
  const channel = /^"(\d+\.\d+\.\d+)"$/u.exec(values.get('channel') ?? '')?.[1];
  assert(channel, `${RUST_TOOLCHAIN_FILE} must pin one exact release as channel = "X.Y.Z"`);
  const profile = values.has('profile')
    ? /^"(minimal|default|complete)"$/u.exec(values.get('profile'))?.[1]
    : undefined;
  assert(!values.has('profile') || profile, `${RUST_TOOLCHAIN_FILE} profile is not supported`);
  let components = [];
  if (values.has('components')) {
    const list = /^\[(.*)\]$/u.exec(values.get('components'))?.[1];
    assert(list !== undefined, `${RUST_TOOLCHAIN_FILE} components must be a one-line list`);
    const items = list.trim() === '' ? [] : list.split(',').map((item) => item.trim());
    if (items.at(-1) === '') items.pop();
    components = items.map((item) => /^"([a-z][a-z0-9-]*)"$/u.exec(item)?.[1]);
    assert(components.length <= 16 && components.every(Boolean)
      && new Set(components).size === components.length,
    `${RUST_TOOLCHAIN_FILE} components are invalid`);
  }
  return Object.freeze({ channel, components: Object.freeze(components), profile });
}

export async function readV3M2RustToolchainPin(companionRoot) {
  const path = await canonicalRegularFile(
    join(companionRoot, RUST_TOOLCHAIN_FILE), companionRoot, `Rust ${RUST_TOOLCHAIN_FILE}`,
  );
  const info = await lstat(path);
  assert(info.size > 0 && info.size <= RUST_TOOLCHAIN_FILE_MAXIMUM_BYTES,
    `${RUST_TOOLCHAIN_FILE} size is invalid`);
  return parseV3M2RustToolchainFile(
    new TextDecoder('utf-8', { fatal: true }).decode(await readFile(path)),
  );
}

// Every Rust tool runs as `rustup run <pinned release>`: a bare `cargo` may
// ignore the pin, and an ambient override or auto-install may substitute or
// download another toolchain.
export function v3M2RustToolchainInvocation(pin, tool, args) {
  return Object.freeze({ args: Object.freeze(['run', pin.channel, tool, ...args]), command: 'rustup' });
}

export async function verifyV3M2RustToolchain({
  companionRoot,
  env = cargoEnvironment(),
  pin,
  run = runBoundedProcess,
  signal,
}) {
  const probe = async (tool, args) => {
    const invocation = v3M2RustToolchainInvocation(pin, tool, args);
    let result;
    try {
      result = await run({
        ...invocation, cwd: companionRoot, env, signal, timeoutMs: 30_000,
      });
    } catch (error) {
      throw new Error(`Rust ${pin.channel} cannot run through rustup: ${error.message}`);
    }
    assert(result.stdout.length <= 16_384 && result.stdout.startsWith(`${tool} `),
      `${tool} version output is invalid`);
    const release = /^release: (\S+)$/mu.exec(result.stdout)?.[1];
    assert(release === pin.channel,
      `${tool} reports ${release ?? 'no release'} but ${RUST_TOOLCHAIN_FILE} pins ${pin.channel}`);
    return result.stdout.trim();
  };
  const rustc = await probe('rustc', ['-vV']);
  const cargo = await probe('cargo', ['--version', '--verbose']);
  return Object.freeze({ cargo, channel: pin.channel, rustc });
}

function sha3_512(bytes, digestProvider) {
  const stream = digestProvider.createStream();
  for (let offset = 0; offset < bytes.byteLength; offset += 1024 * 1024) {
    stream.update(bytes.subarray(offset, Math.min(bytes.byteLength, offset + (1024 * 1024))));
  }
  return Buffer.from(stream.finalize()).toString('hex');
}

function corpusFile(root, file) {
  assert(basename(file) === file && /^capsule-(?:0|[1-9][0-9]*)\.qvcs$/.test(file),
    'maximum corpus capsule filename is invalid');
  const path = resolve(root, file);
  assert(isContained(root, path), 'maximum corpus capsule path escapes its root');
  return path;
}

async function writeCorpus(root, fixture, signal) {
  const capsules = [];
  for (const [index, bytes] of fixture.capsules.entries()) {
    checkCancellation(signal);
    const file = `capsule-${index}.qvcs`;
    const path = corpusFile(root, file);
    await writeFile(path, bytes, { flag: 'wx', mode: 0o600 });
    await canonicalRegularFile(path, root, `maximum corpus ${file}`);
    capsules.push(Object.freeze({
      byteLength: bytes.byteLength,
      file,
      sha3_512: sha3_512(bytes, fixture.digestProvider),
    }));
  }
  checkCancellation(signal);
  const index = Object.freeze({
    advertisedRepresentationBytes: ADVERTISED_REPRESENTATION_BYTES,
    candidate: Object.freeze({
      claimedPublicKeyRef: fixture.candidate.claimedPublicKeyRef,
      kemSuiteId: fixture.candidate.kemSuiteId,
      keyObjectGeneration: fixture.candidate.keyObjectGeneration,
      // This is a public deterministic interoperability vector, never a real key.
      privateKeyDerHex: Buffer.from(fixture.candidate.privateKeyDer).toString('hex'),
      privateKeyEncodingId: fixture.candidate.privateKeyEncodingId,
    }),
    capsules: Object.freeze(capsules),
    corpus: 'quantum-vault-v3-m2-maximum-recovery/v1',
    expectedEntryLength: fixture.expectedEntry.byteLength,
    expectedEntrySha3_512: sha3_512(fixture.expectedEntry, fixture.digestProvider),
    expectedCohortRef: fixture.expectedCohortRef,
    qvrpByteLength: fixture.qvrpByteLength,
    status: 'exploratory-disabled',
    testMaterialClassification: V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
  });
  assert(index.qvrpByteLength === ADVERTISED_REPRESENTATION_BYTES,
    'maximum corpus QVRP does not equal the advertised encoded representation maximum');
  assert(index.qvrpByteLength > index.expectedEntryLength,
    'maximum corpus did not account for QVRP framing and manifest overhead');
  const indexPath = resolve(root, 'index.json');
  assert(isContained(root, indexPath), 'maximum corpus index path escapes its root');
  const indexBytes = Buffer.from(`${JSON.stringify(index, null, 2)}\n`, 'utf8');
  await writeFile(indexPath, indexBytes, {
    flag: 'wx',
    mode: 0o600,
  });
  await canonicalRegularFile(indexPath, root, 'maximum corpus index');
  return Object.freeze({ index, indexBytes });
}

async function sha3_512File(path, expectedByteLength) {
  const handle = await open(path, 'r');
  const buffer = Buffer.alloc(1_048_576);
  const digest = createHash('sha3-512');
  let offset = 0;
  try {
    const initial = await handle.stat();
    assert(initial.isFile() && initial.size === expectedByteLength,
      'maximum corpus file geometry changed');
    while (offset < expectedByteLength) {
      const length = Math.min(buffer.byteLength, expectedByteLength - offset);
      const { bytesRead } = await handle.read(buffer, 0, length, offset);
      assert(bytesRead > 0 && bytesRead <= length,
        'maximum corpus file ended before its declared length');
      digest.update(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    }
    const trailing = await handle.read(buffer, 0, 1, offset);
    assert(trailing.bytesRead === 0, 'maximum corpus file has trailing bytes');
    const final = await handle.stat();
    assert(final.dev === initial.dev
      && final.ino === initial.ino
      && final.size === initial.size
      && final.mtimeMs === initial.mtimeMs,
    'maximum corpus file changed while it was hashed');
    return digest.digest('hex');
  } finally {
    buffer.fill(0);
    await handle.close();
  }
}

async function verifyCorpusUnchanged(root, written) {
  const indexPath = await canonicalRegularFile(
    resolve(root, 'index.json'), root, 'maximum corpus index',
  );
  const indexInfo = await lstat(indexPath);
  assert(indexInfo.size === written.indexBytes.byteLength,
    'maximum corpus index length changed during Rust recovery');
  const currentIndex = await readFile(indexPath);
  assert(currentIndex.equals(written.indexBytes),
    'maximum corpus index changed during Rust recovery');
  for (const capsule of written.index.capsules) {
    const path = await canonicalRegularFile(
      corpusFile(root, capsule.file), root, `maximum corpus ${capsule.file}`,
    );
    assert(await sha3_512File(path, capsule.byteLength) === capsule.sha3_512,
      `maximum corpus ${capsule.file} changed during Rust recovery`);
  }
}

async function collectRustImplementationIdentity(companionRoot, executable, toolchain, signal) {
  const relativeFiles = ['Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml'];
  const sourceRoots = [
    'crates/qvault-core/src',
    'crates/qvault-core/tests',
    'crates/qvault-openssl-provider/src',
  ];
  const fixedFiles = [
    'crates/qvault-cli/Cargo.toml',
    'crates/qvault-core/Cargo.toml',
    'crates/qvault-openssl-provider/Cargo.toml',
    'crates/qvault-openssl-provider/build.rs',
  ];
  relativeFiles.push(...fixedFiles);
  for (const sourceRoot of sourceRoots) {
    const absoluteRoot = resolve(companionRoot, sourceRoot);
    const pending = [absoluteRoot];
    while (pending.length > 0) {
      checkCancellation(signal);
      const directory = pending.pop();
      const entries = await readdir(directory, { withFileTypes: true });
      for (const entry of entries) {
        const path = resolve(directory, entry.name);
        assert(isContained(companionRoot, path) && !entry.isSymbolicLink(),
          'Rust implementation manifest contains an escaping or symbolic path');
        if (entry.isDirectory()) pending.push(path);
        else if (entry.isFile() && entry.name.endsWith('.rs')) {
          relativeFiles.push(relative(companionRoot, path).replaceAll('\\', '/'));
        } else if (!entry.isFile()) {
          throw new Error('Rust implementation manifest contains a non-file entry');
        }
      }
    }
  }
  relativeFiles.sort();
  assert(relativeFiles.length > 10 && relativeFiles.length <= 1_024
    && new Set(relativeFiles).size === relativeFiles.length,
  'Rust implementation manifest file inventory is invalid');
  const files = [];
  let aggregateBytes = 0;
  for (const path of relativeFiles) {
    checkCancellation(signal);
    const absolute = await canonicalRegularFile(
      resolve(companionRoot, path), companionRoot, `Rust implementation ${path}`,
    );
    const info = await lstat(absolute);
    assert(Number.isSafeInteger(info.size) && info.size >= 0 && info.size <= 16 * 1_048_576,
      `Rust implementation ${path} exceeds its evidence bound`);
    aggregateBytes += info.size;
    assert(aggregateBytes <= 64 * 1_048_576,
      'Rust implementation evidence exceeds 64 MiB');
    files.push(Object.freeze({
      byteLength: info.size,
      path,
      sha3_512: await sha3_512File(absolute, info.size),
    }));
  }
  const manifest = Object.freeze({
    aggregateBytes,
    files: Object.freeze(files),
    format: 'quantum-vault-v3-m2-rust-implementation-manifest/v1',
  });
  const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
  const executableInfo = await lstat(executable);
  assert(executableInfo.isFile() && Number.isSafeInteger(executableInfo.size),
    'Rust maximum-recovery executable identity is unavailable');
  return Object.freeze({
    cargoLockSha3_512: files.find(({ path }) => path === 'Cargo.lock').sha3_512,
    cargoVersion: toolchain.cargo,
    executableByteLength: executableInfo.size,
    executableSha3_512: await sha3_512File(executable, executableInfo.size),
    format: 'quantum-vault-v3-m2-rust-execution-identity/v1',
    implementationManifestSha3_512: createHash('sha3-512').update(manifestBytes).digest('hex'),
    implementationSourceBytes: aggregateBytes,
    implementationSourceFiles: files.length,
    rustcVersion: toolchain.rustc,
  });
}

async function collectNodeRuntimeIdentity() {
  const executable = await realpath(process.execPath);
  const info = await lstat(executable);
  assert(info.isFile() && Number.isSafeInteger(info.size) && info.size > 0,
    'qualified Node executable identity is unavailable');
  return Object.freeze({
    architecture: process.arch,
    executableByteLength: info.size,
    executableSha3_512: await sha3_512File(executable, info.size),
    format: 'quantum-vault-v3-m2-node-execution-identity/v1',
    modulesAbi: process.versions.modules,
    node: process.version,
    openssl: process.versions.openssl,
    platform: process.platform,
    v8: process.versions.v8,
  });
}

function terminateChild(child, signal) {
  if (!child.pid) return;
  try {
    if (process.platform === 'win32') child.kill(signal);
    else process.kill(-child.pid, signal);
  } catch { /* process exit may race termination */ }
}

function darwinResidentBytes(pid) {
  return new Promise((resolveSample, reject) => {
    execFile('/bin/ps', ['-o', 'rss=', '-p', String(pid)], {
      encoding: 'utf8',
      maxBuffer: 4_096,
      timeout: 2_000,
    }, (error, stdout) => {
      if (error) {
        reject(error);
        return;
      }
      const kibibytes = Number(stdout.trim());
      if (!Number.isSafeInteger(kibibytes) || kibibytes < 1) {
        reject(new Error('ps returned an invalid RSS sample'));
        return;
      }
      resolveSample(kibibytes * 1024);
    });
  });
}

async function linuxResidentBytes(pid) {
  const status = await readFile(`/proc/${pid}/status`, 'utf8');
  const match = /^VmRSS:\s+([0-9]+)\s+kB$/mu.exec(status);
  assert(match, 'Linux process status omitted VmRSS');
  return Number(match[1]) * 1024;
}

async function residentBytes(pid) {
  if (process.platform === 'darwin') return darwinResidentBytes(pid);
  if (process.platform === 'linux') return linuxResidentBytes(pid);
  throw new Error(`RSS sampling is unsupported on ${process.platform}`);
}

export async function readV3M2ProcessResidentBytes(pid) {
  assert(Number.isSafeInteger(pid) && pid > 0, 'RSS sampling PID is invalid');
  return residentBytes(pid);
}

function createRssSampler(pid) {
  let peakResidentBytes = 0;
  let sampleCount = 0;
  let pending;
  const take = () => {
    if (pending !== undefined) return;
    pending = (async () => {
      try {
        const value = await residentBytes(pid);
        peakResidentBytes = Math.max(peakResidentBytes, value);
        sampleCount += 1;
      } catch {
        // Process exit may race a sample. At least one successful sample is
        // required below, so a wholly ineffective sampler still fails closed.
      } finally {
        pending = undefined;
      }
    })();
  };
  take();
  const interval = setInterval(take, 50);
  interval.unref();
  return Object.freeze({
    async finish() {
      clearInterval(interval);
      await pending;
      assert(sampleCount > 0 && peakResidentBytes > 0,
        'Rust maximum-recovery process produced no valid RSS sample');
      return Object.freeze({ peakResidentBytes, sampleCount });
    },
  });
}

export function runBoundedProcess({
  args,
  command,
  cwd,
  env,
  measureRss = false,
  mirrorOutput = false,
  signal,
  timeoutMs,
}) {
  assert(Array.isArray(args) && typeof command === 'string' && command.length > 0,
    'bounded process command is invalid');
  assert(Number.isSafeInteger(timeoutMs) && timeoutMs > 0,
    'bounded process timeout is invalid');
  if (signal?.aborted === true) return Promise.reject(new Error('bounded process cancelled'));

  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, {
      cwd,
      detached: process.platform !== 'win32',
      env,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdout = [];
    const stderr = [];
    let capturedBytes = 0;
    let forceTimer;
    let terminationError;
    let spawnError;
    let closed = false;
    const sampler = measureRss && child.pid ? createRssSampler(child.pid) : undefined;

    const requestTermination = (error) => {
      if (terminationError || closed) return;
      terminationError = error;
      terminateChild(child, 'SIGTERM');
      forceTimer = setTimeout(() => terminateChild(child, 'SIGKILL'), TERMINATION_GRACE_MS);
      forceTimer.unref();
    };
    const timeout = setTimeout(() => requestTermination(
      new Error(`bounded process exceeded ${timeoutMs} ms`),
    ), timeoutMs);
    timeout.unref();
    const onAbort = () => requestTermination(new Error('bounded process cancelled'));
    signal?.addEventListener('abort', onAbort, { once: true });

    const capture = (target, stream, chunk) => {
      capturedBytes += chunk.byteLength;
      if (capturedBytes > MAXIMUM_CAPTURED_OUTPUT_BYTES) {
        requestTermination(new Error('bounded process output exceeded 64 MiB'));
        return;
      }
      target.push(chunk);
      if (mirrorOutput) stream.write(chunk);
    };
    child.stdout.on('data', (chunk) => capture(stdout, process.stdout, chunk));
    child.stderr.on('data', (chunk) => capture(stderr, process.stderr, chunk));
    child.once('error', (error) => { spawnError = error; });
    child.once('close', async (code, childSignal) => {
      closed = true;
      clearTimeout(timeout);
      clearTimeout(forceTimer);
      signal?.removeEventListener('abort', onAbort);
      let rss;
      try {
        rss = await sampler?.finish();
      } catch (error) {
        reject(error);
        return;
      }
      const stdoutText = Buffer.concat(stdout).toString('utf8');
      const stderrText = Buffer.concat(stderr).toString('utf8');
      if (spawnError) {
        reject(spawnError);
      } else if (terminationError) {
        reject(terminationError);
      } else if (code !== 0 || childSignal !== null) {
        reject(new Error(`${command} failed (${childSignal ?? code}): `
          + `${stderrText.slice(-2_048)}${stdoutText.slice(-2_048)}`));
      } else {
        resolveRun(Object.freeze({ rss, stderr: stderrText, stdout: stdoutText }));
      }
    });
  });
}

export function parseV3M2RustMaximumReceipt(output, expected) {
  exactKeys(expected, [
    'aggregateEntryBytes',
    'capsuleSourceLengths',
    'capsuleSourceSha3_512',
    'corpusIndexSha3_512',
    'expectedEntrySha3_512',
    'expectedCohortRef',
    'qvrpByteLength',
  ], 'Rust maximum-recovery expected result');
  const lines = output.split(/\r?\n/u)
    .filter((line) => line.startsWith(V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX));
  assert(lines.length === 1,
    `Rust maximum-recovery process emitted ${lines.length} receipts instead of exactly one`);
  let receipt;
  try {
    receipt = JSON.parse(lines[0].slice(V3_M2_RUST_MAXIMUM_RECEIPT_PREFIX.length));
  } catch {
    throw new Error('Rust maximum-recovery receipt is not valid JSON');
  }
  exactKeys(receipt, [
    'aggregateEntryBytes',
    'allSpoolsRemovedBeforeCommit',
    'capsuleSourceSha3_512',
    'capsuleSourceLengths',
    'cleanupCompletedBeforeCommit',
    'commitCalls',
    'committed',
    'corpusIndexSha3_512',
    'elapsedMilliseconds',
    'expectedEntrySha3_512',
    'expectedCohortRef',
    'format',
    'materialClassification',
    'maximumReadBytes',
    'maximumWriteBytes',
    'plaintextCallbackCount',
    'publishedEntrySha3_512',
    'providerPreflight',
    'qvcsOpen',
    'qvfrSpool',
    'qvplSpool',
    'qvrpByteLength',
    'runRootRemovedBeforeReceipt',
    'stage10',
    'stage11',
    'stage12Spool',
    'status',
  ], 'Rust maximum-recovery receipt');
  const counterRecord = (value, keys, label) => {
    exactKeys(value, keys, label);
    assert(keys.every((key) => Number.isSafeInteger(value[key]) && value[key] >= 0),
      `${label} counters must be nonnegative safe integers`);
  };
  counterRecord(receipt.providerPreflight, [
    'aes256GcmDecrypt',
    'aes256GcmEncrypt',
    'aes256KwUnwrap32',
    'kmac256L256',
    'kmac256L64',
    'mlKemDecapsulate',
    'mlKemEncapsulate',
    'mlKemSeedExpand',
    'randomBytes',
  ], 'Rust maximum-recovery provider preflight');
  counterRecord(receipt.qvcsOpen, [
    'carrierDecapsulationCalls',
    'gcmDecryptCalls',
    'kmac256Calls',
    'pairwiseDecapsulationCalls',
    'pairwiseEncapsulationCalls',
    'preflightCalls',
    'seedExpandCalls',
    'sha3256Calls',
  ], 'Rust maximum-recovery QVCS opening');
  for (const [value, label] of [
    [receipt.qvfrSpool, 'QVFR spool'],
    [receipt.qvplSpool, 'QVPL spool'],
  ]) {
    counterRecord(value, [
      'decryptCalls', 'encryptCalls', 'maximumPlaintextRecordBytes',
    ], `Rust maximum-recovery ${label}`);
    assert(value.decryptCalls > 0
      && value.encryptCalls > 0
      && value.maximumPlaintextRecordBytes > 0
      && value.maximumPlaintextRecordBytes <= 1_048_576,
    `Rust maximum-recovery ${label} did not prove bounded authenticated I/O`);
  }
  counterRecord(receipt.stage12Spool, [
    'decryptCalls', 'encryptCalls', 'maximumPlaintextRecordBytes',
  ], 'Rust maximum-recovery bounded-memory schedule');
  assert(Object.values(receipt.stage12Spool).every((value) => value === 0)
    && receipt.qvplSpool.encryptCalls === 9
    && receipt.qvplSpool.decryptCalls === 18,
  'Rust maximum recovery must use two QVPL passes and no QVRP spool at the encoded cap');
  counterRecord(receipt.stage10, [
    'anchorEvaluationCount',
    'anchoredCapsuleCount',
    'disclosureEvaluationCount',
    'disclosureRejectedCount',
    'eligibleCapsuleCount',
  ], 'Rust maximum-recovery Stage 10');
  counterRecord(receipt.stage11, [
    'plaintextCallbackCount', 'providerWorkCount', 'rsChargedWorkUnits',
  ], 'Rust maximum-recovery Stage 11');
  const sourceCount = expected.capsuleSourceLengths.length;
  const lowercaseSha3_512 = (value) => typeof value === 'string'
    && /^[0-9a-f]{128}$/u.test(value);
  exactKeys(receipt.expectedCohortRef, [
    'digestAlgorithm', 'digestValue', 'objectType',
  ], 'Rust maximum-recovery cohort reference');
  const cohort = validateV3TypedReference(receipt.expectedCohortRef);
  const expectedCohort = validateV3TypedReference(expected.expectedCohortRef);
  assert(cohort.objectType === 'custody-cohort'
    && expectedCohort.objectType === 'custody-cohort',
  'Rust maximum-recovery requires an independent cohort reference');
  const expectedPreflight = Object.freeze({
    aes256GcmDecrypt: 3,
    aes256GcmEncrypt: 1,
    aes256KwUnwrap32: 1,
    kmac256L256: 9,
    kmac256L64: 2,
    mlKemDecapsulate: 1,
    mlKemEncapsulate: 1,
    mlKemSeedExpand: 1,
    randomBytes: 1,
  });
  assert(receipt.format === RECEIPT_FORMAT
    && receipt.status === 'passed-exploratory-disabled'
    && receipt.materialClassification === V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION
    && expected.qvrpByteLength === ADVERTISED_REPRESENTATION_BYTES
    && expected.aggregateEntryBytes > 0
    && expected.aggregateEntryBytes < expected.qvrpByteLength
    && receipt.aggregateEntryBytes === expected.aggregateEntryBytes
    && receipt.qvrpByteLength === expected.qvrpByteLength
    && JSON.stringify(receipt.capsuleSourceLengths)
      === JSON.stringify(expected.capsuleSourceLengths)
    && Array.isArray(receipt.capsuleSourceSha3_512)
    && receipt.capsuleSourceSha3_512.length === sourceCount
    && receipt.capsuleSourceSha3_512.every(lowercaseSha3_512)
    && JSON.stringify(receipt.capsuleSourceSha3_512)
      === JSON.stringify(expected.capsuleSourceSha3_512)
    && lowercaseSha3_512(receipt.corpusIndexSha3_512)
    && receipt.corpusIndexSha3_512 === expected.corpusIndexSha3_512
    && lowercaseSha3_512(receipt.expectedEntrySha3_512)
    && receipt.expectedEntrySha3_512 === expected.expectedEntrySha3_512
    && lowercaseSha3_512(receipt.publishedEntrySha3_512)
    && receipt.publishedEntrySha3_512 === expected.expectedEntrySha3_512
    && JSON.stringify(receipt.expectedCohortRef) === JSON.stringify(expected.expectedCohortRef)
    && receipt.committed === true
    && receipt.cleanupCompletedBeforeCommit === true
    && receipt.allSpoolsRemovedBeforeCommit === true
    && receipt.runRootRemovedBeforeReceipt === true
    && receipt.commitCalls === 1
    && receipt.plaintextCallbackCount === 0
    && receipt.stage11.plaintextCallbackCount === 0
    && receipt.stage11.providerWorkCount > 0
    && receipt.stage11.rsChargedWorkUnits > 0
    && receipt.stage11.rsChargedWorkUnits <= 64 * 1_048_576
    && receipt.stage10.anchorEvaluationCount === sourceCount
    && receipt.stage10.anchoredCapsuleCount === sourceCount
    && receipt.stage10.disclosureEvaluationCount === sourceCount
    && receipt.stage10.disclosureRejectedCount === 0
    && receipt.stage10.eligibleCapsuleCount === sourceCount
    && Number.isSafeInteger(receipt.elapsedMilliseconds)
    && receipt.elapsedMilliseconds >= 0
    && Number.isSafeInteger(receipt.maximumReadBytes)
    && receipt.maximumReadBytes > 0
    && receipt.maximumReadBytes <= 1_048_576
    && Number.isSafeInteger(receipt.maximumWriteBytes)
    && receipt.maximumWriteBytes > 0
    && receipt.maximumWriteBytes <= 1_048_576
    && Object.entries(expectedPreflight)
      .every(([key, value]) => receipt.providerPreflight[key] === value)
    && Object.values(receipt.qvcsOpen).every((value) => value > 0),
  'Rust maximum-recovery receipt does not prove the required result');
  return Object.freeze(receipt);
}

export function parseCargoTestExecutable(output) {
  const executables = [];
  for (const line of output.split(/\r?\n/u).filter(Boolean)) {
    let message;
    try { message = JSON.parse(line); } catch {
      throw new Error('Cargo emitted non-JSON stdout under --message-format=json');
    }
    if (message.reason === 'compiler-artifact'
      && message.target?.name === RUST_TEST_TARGET
      && message.target?.kind?.includes('test')
      && message.profile?.test === true
      && typeof message.executable === 'string') {
      executables.push(message.executable);
    }
  }
  const unique = [...new Set(executables)];
  assert(unique.length === 1,
    `Cargo emitted ${unique.length} dedicated maximum-recovery test executables`);
  return unique[0];
}

const ALLOWED_BUILD_ENVIRONMENT = Object.freeze([
  'AR',
  'CARGO_HOME',
  'CC',
  'CFLAGS',
  'COMSPEC',
  'CPATH',
  'CXX',
  'CXXFLAGS',
  'DEVELOPER_DIR',
  'HOME',
  'LANG',
  'LC_ALL',
  'LOGNAME',
  'MACOSX_DEPLOYMENT_TARGET',
  'MAKEFLAGS',
  'PATH',
  'PATHEXT',
  'RUSTUP_HOME',
  'SDKROOT',
  'SHELL',
  'SYSTEMROOT',
  'TEMP',
  'TMP',
  'TMPDIR',
  'USER',
  'WINDIR',
]);

function cargoEnvironment({ corpusRoot, runRoot } = {}) {
  for (const name of [
    'CARGO_BUILD_RUSTC_WRAPPER',
    'CARGO_ENCODED_RUSTFLAGS',
    'CARGO_TARGET_DIR',
    'RUSTC_WRAPPER',
    'RUSTC_WORKSPACE_WRAPPER',
    'RUSTFLAGS',
    'RUSTUP_TOOLCHAIN',
  ]) {
    assert(!process.env[name], `${name} is forbidden during the M2 technical gate`);
  }
  const environment = {
    CARGO_NET_OFFLINE: 'true',
    CARGO_TERM_COLOR: 'never',
    RUSTUP_AUTO_INSTALL: '0',
  };
  for (const name of ALLOWED_BUILD_ENVIRONMENT) {
    if (process.env[name] !== undefined) environment[name] = process.env[name];
  }
  if (corpusRoot !== undefined) environment.QV_M2_MAX_RECOVERY_CORPUS = corpusRoot;
  if (runRoot !== undefined) environment.QV_M2_MAX_RUN_ROOT = runRoot;
  return environment;
}

async function compileDedicatedRustMaximumTarget({ companionRoot, pin, signal, targetRoot }) {
  const build = await runBoundedProcess({
    ...v3M2RustToolchainInvocation(pin, 'cargo', [
      'test', '--locked', '--offline', '-p', 'qvault-core',
      '--test', RUST_TEST_TARGET, '--no-run', '--message-format=json',
      '--target-dir', targetRoot,
    ]),
    cwd: companionRoot,
    env: cargoEnvironment(),
    signal,
    timeoutMs: CARGO_BUILD_TIMEOUT_MS,
  });
  const reportedExecutable = parseCargoTestExecutable(build.stdout);
  assert(isAbsolute(reportedExecutable), 'Cargo reported a non-absolute test executable');
  const executable = resolve(reportedExecutable);
  await canonicalDirectory(targetRoot, dirname(targetRoot), 'private Rust target directory');
  return canonicalRegularFile(executable, targetRoot,
    'compiled Rust maximum-recovery test executable');
}

async function runDedicatedRustMaximumTarget({
  companionRoot,
  corpusRoot,
  executable,
  expected,
  runRoot,
  signal,
}) {
  const run = await runBoundedProcess({
    args: [RUST_TEST_NAME, '--ignored', '--exact', '--nocapture', '--test-threads=1'],
    command: executable,
    cwd: companionRoot,
    env: cargoEnvironment({ corpusRoot, runRoot }),
    measureRss: true,
    mirrorOutput: true,
    signal,
    timeoutMs: RUST_RECOVERY_TIMEOUT_MS,
  });
  return Object.freeze({
    receipt: parseV3M2RustMaximumReceipt(run.stdout, expected),
    rss: run.rss,
  });
}

export async function runV3M2RustMaximum({ signal } = {}) {
  assertV3M2QualifiedFixtureRuntime({
    node: process.version,
    openssl: process.versions.openssl,
  });
  const companionRoot = await resolveV3M2RustCompanionRoot();
  const nodeExecutionIdentity = await collectNodeRuntimeIdentity();
  const pin = await readV3M2RustToolchainPin(companionRoot);
  const toolchain = await verifyV3M2RustToolchain({ companionRoot, pin, signal });
  const temporaryBase = await realpath(tmpdir());
  const temporaryRoot = await mkdtemp(join(temporaryBase, 'qv-v3-m2-rust-maximum-'));
  let fixture;
  try {
    await chmod(temporaryRoot, 0o700);
    await canonicalDirectory(temporaryRoot, temporaryBase, 'maximum measurement directory');
    const targetRoot = join(temporaryRoot, 'cargo-target');
    const corpusRoot = join(temporaryRoot, 'corpus');
    const runRoot = join(temporaryRoot, 'rust-run');
    await Promise.all([
      mkdir(targetRoot, { mode: 0o700 }),
      mkdir(corpusRoot, { mode: 0o700 }),
    ]);
    await Promise.all([
      chmod(targetRoot, 0o700),
      chmod(corpusRoot, 0o700),
    ]);
    await Promise.all([
      canonicalDirectory(targetRoot, temporaryRoot, 'private Rust target directory'),
      canonicalDirectory(corpusRoot, temporaryRoot, 'private maximum corpus directory'),
      assertPathMissing(runRoot, 'private Rust maximum run directory'),
    ]);
    const executable = await compileDedicatedRustMaximumTarget({
      companionRoot,
      pin,
      signal,
      targetRoot,
    });
    const rustExecutionIdentity = await collectRustImplementationIdentity(
      companionRoot, executable, toolchain, signal,
    );
    fixture = await buildV3M2MaximumSealedRecoveryCorpusFixture({
      qvrpByteLength: ADVERTISED_REPRESENTATION_BYTES,
      signal,
    });
    const written = await writeCorpus(corpusRoot, fixture, signal);
    const { index } = written;
    fixture.dispose();
    fixture = undefined;
    const result = await runDedicatedRustMaximumTarget({
      companionRoot,
      corpusRoot,
      executable,
      expected: {
        aggregateEntryBytes: index.expectedEntryLength,
        capsuleSourceLengths: index.capsules.map(({ byteLength }) => byteLength),
        capsuleSourceSha3_512: index.capsules.map(({ sha3_512 }) => sha3_512),
        corpusIndexSha3_512: createHash('sha3-512').update(written.indexBytes).digest('hex'),
        expectedEntrySha3_512: index.expectedEntrySha3_512,
        expectedCohortRef: index.expectedCohortRef,
        qvrpByteLength: index.qvrpByteLength,
      },
      runRoot,
      signal,
    });
    await verifyCorpusUnchanged(corpusRoot, written);
    await assertPathMissing(runRoot, 'private Rust maximum run directory after recovery');
    const finalRustExecutionIdentity = await collectRustImplementationIdentity(
      companionRoot, executable,
      await verifyV3M2RustToolchain({ companionRoot, pin, signal }), signal,
    );
    assert(JSON.stringify(finalRustExecutionIdentity) === JSON.stringify(rustExecutionIdentity),
      'Rust implementation, toolchain, or executable changed during maximum recovery');
    return Object.freeze({
      advertisedRepresentationBytes: ADVERTISED_REPRESENTATION_BYTES,
      cargoDependencyResolution: 'locked-offline',
      format: 'quantum-vault-v3-m2-rust-maximum-wrapper-result/v1',
      networkClaim: 'cargo-resolution-only-no-process-network-sandbox-claim',
      nodeExecutionIdentity,
      qvrpByteLength: index.qvrpByteLength,
      rustExecutionIdentity,
      rustProcessPeakObservedRss: result.rss,
      rustReceipt: result.receipt,
      status: 'verified-exploratory-disabled',
      testMaterialClassification: V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
    });
  } finally {
    try {
      fixture?.dispose();
    } finally {
      await rm(temporaryRoot, { force: true, recursive: true });
    }
  }
}

async function main() {
  assert(process.argv.length === 2, 'usage: node scripts/verify-v3-m2-rust-maximum.mjs');
  const cancellation = new AbortController();
  const cancel = () => cancellation.abort();
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  try {
    const result = await runV3M2RustMaximum({ signal: cancellation.signal });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally {
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main().catch((error) => {
    console.error(`Rust M2 advertised maximum: FAIL: ${error.message}`);
    process.exitCode = 1;
  });
}
