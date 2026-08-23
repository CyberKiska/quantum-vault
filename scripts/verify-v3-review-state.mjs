import { createHash } from 'node:crypto';
import { access, lstat, readdir } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { runV3AdrCompletenessCheck, runV3AdrProgressCheck } from './verify-v3-adr-completeness.mjs';
import { runV3G0ReadinessCheck } from './verify-v3-g0-readiness.mjs';
import { runV3ReviewDispositionCheck, runV3ReviewProgressCheck } from './verify-v3-review-dispositions.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';
import { V3_REVIEW_PHASES } from './lib/v3-phase.mjs';
import { readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';

const ALLOWED_PHASES = new Set(V3_REVIEW_PHASES);
const CODE_BASELINE_PROFILE = 'QV-G0-CODE-BASELINE-JCS-v1';
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const MAX_BASELINE_FILE_BYTES = 16 * 1024 * 1024;
const MAX_BASELINE_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_BASELINE_FILES = 8192;
const MAX_BASELINE_DEPTH = 32;
const REQUIRED_M1_IMPLEMENTATION_ROOTS = Object.freeze([
  'docs/schema/corpus/v3/vectors',
  'rust/qv-verify',
  'src/core/crypto/v3',
]);
const REQUIRED_GROUNDWORK_PROTECTED_PATHS = Object.freeze([
  '.gitattributes',
  '.github/workflows',
  '.gitignore',
  '.nvmrc',
  'bin',
  'index.html',
  'package-lock.json',
  'package.json',
  'playwright.config.mjs',
  'public',
  'scripts',
  'src',
  'style.css',
  'tests',
]);
const ALLOWED_REPOSITORY_ROOT_ENTRIES = new Set([
  '.DS_Store', '.git', '.gitattributes', '.github', '.gitignore', '.nvmrc', '.vscode',
  'CONTRIBUTING.md', 'LICENSE', 'README.md', 'bin', 'dist', 'docs', 'examples', 'index.html',
  'node_modules', 'package-lock.json', 'package.json', 'playwright-report', 'playwright.config.mjs',
  'public', 'scripts', 'src', 'style.css', 'test-results', 'tests',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function portablePath(value) {
  return value.split(sep).join('/');
}

async function collectBaselineFiles(directory, rootDir, out, depth = 0) {
  if (depth > MAX_BASELINE_DEPTH) throw new Error(`groundwork code baseline exceeds directory depth ${MAX_BASELINE_DEPTH}`);
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const path = join(directory, entry.name);
    const relativePath = portablePath(relative(rootDir, path));
    if (entry.isSymbolicLink()) throw new Error(`groundwork code baseline forbids symbolic links: ${relativePath}`);
    if (entry.isDirectory()) {
      await collectBaselineFiles(path, rootDir, out, depth + 1);
    } else if (entry.isFile()) {
      out.push({ path, relativePath });
      if (out.length > MAX_BASELINE_FILES) throw new Error(`groundwork code baseline exceeds ${MAX_BASELINE_FILES} files`);
    } else {
      throw new Error(`groundwork code baseline contains unsupported filesystem entry: ${relativePath}`);
    }
  }
}

export async function buildGroundworkCodeBaseline({ rootDir, paths }) {
  assert(Array.isArray(paths) && paths.length > 0, 'groundwork protected-path set is missing');
  assert(new Set(paths).size === paths.length, 'groundwork protected-path set contains duplicates');
  assert(JSON.stringify(paths) === JSON.stringify([...paths].sort(compareText)), 'groundwork protected-path set must be sorted');
  const filesToRead = [];
  for (const protectedPath of paths) {
    assert(typeof protectedPath === 'string' && protectedPath.length > 0 && !protectedPath.startsWith('/') && !protectedPath.split('/').includes('..'), `invalid groundwork protected path ${protectedPath}`);
    const absolutePath = resolve(rootDir, protectedPath);
    const info = await lstat(absolutePath);
    assert(!info.isSymbolicLink(), `groundwork code baseline forbids symbolic links: ${protectedPath}`);
    if (info.isDirectory()) {
      await collectBaselineFiles(absolutePath, rootDir, filesToRead);
    } else if (info.isFile()) {
      filesToRead.push({ path: absolutePath, relativePath: portablePath(protectedPath) });
    } else {
      throw new Error(`groundwork code baseline contains unsupported filesystem entry: ${protectedPath}`);
    }
  }
  const files = [];
  let totalBytes = 0;
  for (const entry of filesToRead.sort((left, right) => compareText(left.relativePath, right.relativePath))) {
    const remainingBytes = MAX_BASELINE_TOTAL_BYTES - totalBytes;
    if (remainingBytes < 1) throw new Error(`groundwork baseline exceeds ${MAX_BASELINE_TOTAL_BYTES} total bytes`);
    const bytes = await readBoundedV3ReviewFile(
      entry.path,
      Math.min(MAX_BASELINE_FILE_BYTES, remainingBytes),
      entry.relativePath,
    );
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_BASELINE_TOTAL_BYTES) throw new Error(`groundwork baseline exceeds ${MAX_BASELINE_TOTAL_BYTES} total bytes`);
    files.push({
      byteLength: bytes.byteLength,
      path: entry.relativePath,
      sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
    });
  }
  const manifest = {
    files,
    format: 'quantum-vault-v3-groundwork-code-baseline/v1',
    paths,
  };
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: createHash('sha3-512').update(canonicalizeJsonToBytes(manifest)).digest('hex'),
    manifest,
    preimageProfile: CODE_BASELINE_PROFILE,
  };
}

export function evaluateV3ReviewPhase({ phaseRecord, detectedImplementationRoots, computedGroundworkCodeBaseline }) {
  assert(phaseRecord?.format === 'quantum-vault-v3-review-phase/v1', 'review phase format mismatch');
  assert(ALLOWED_PHASES.has(phaseRecord.phase), 'review phase is unknown');
  assert(Array.isArray(phaseRecord.m1ImplementationRoots) && phaseRecord.m1ImplementationRoots.length > 0, 'M1 implementation-root set is missing');
  assert(new Set(phaseRecord.m1ImplementationRoots).size === phaseRecord.m1ImplementationRoots.length, 'M1 implementation-root set contains duplicates');
  assert(JSON.stringify(phaseRecord.m1ImplementationRoots) === JSON.stringify([...phaseRecord.m1ImplementationRoots].sort(compareText)), 'M1 implementation-root set must be sorted');
  assert(JSON.stringify(phaseRecord.m1ImplementationRoots) === JSON.stringify(REQUIRED_M1_IMPLEMENTATION_ROOTS), 'M1 implementation-root set differs from the verifier-owned closed set');
  assert(Array.isArray(detectedImplementationRoots), 'detected M1 implementation roots are missing');
  assert(detectedImplementationRoots.every((path) => phaseRecord.m1ImplementationRoots.includes(path)), 'an unregistered M1 implementation root was reported');
  assert(Array.isArray(phaseRecord.groundworkProtectedPaths) && phaseRecord.groundworkProtectedPaths.length > 0, 'groundwork protected-path set is missing');
  assert(new Set(phaseRecord.groundworkProtectedPaths).size === phaseRecord.groundworkProtectedPaths.length, 'groundwork protected-path set contains duplicates');
  assert(JSON.stringify(phaseRecord.groundworkProtectedPaths) === JSON.stringify([...phaseRecord.groundworkProtectedPaths].sort(compareText)), 'groundwork protected-path set must be sorted');
  assert(JSON.stringify(phaseRecord.groundworkProtectedPaths) === JSON.stringify(REQUIRED_GROUNDWORK_PROTECTED_PATHS), 'groundwork protected-path set differs from the verifier-owned closed set');
  assert(phaseRecord.groundworkCodeBaseline?.digestAlgorithm === 'SHA3-512', 'groundwork code baseline must use SHA3-512');
  assert(phaseRecord.groundworkCodeBaseline?.preimageProfile === CODE_BASELINE_PROFILE, 'groundwork code baseline profile mismatch');
  assert(SHA3_512_HEX.test(phaseRecord.groundworkCodeBaseline?.digestValue), 'groundwork code baseline digest must be 128 lowercase hexadecimal characters');
  if (phaseRecord.phase !== 'm1-implementation' && detectedImplementationRoots.length > 0) {
    throw new Error(`M1 implementation exists before G0 acceptance: ${detectedImplementationRoots.join(', ')}`);
  }
  if (phaseRecord.phase !== 'm1-implementation') {
    assert(computedGroundworkCodeBaseline?.digestAlgorithm === phaseRecord.groundworkCodeBaseline.digestAlgorithm
      && computedGroundworkCodeBaseline?.preimageProfile === phaseRecord.groundworkCodeBaseline.preimageProfile
      && computedGroundworkCodeBaseline?.digestValue === phaseRecord.groundworkCodeBaseline.digestValue,
    'production code differs from the frozen G0 groundwork baseline');
  }
  return {
    phase: phaseRecord.phase,
    requireBlockedSnapshot: phaseRecord.phase === 'g0-groundwork',
    requireProgressState: phaseRecord.phase === 'g0-review',
    requireG0Readiness: phaseRecord.phase === 'm1-implementation',
    requireG0AcceptanceCheckpoint: phaseRecord.phase === 'm1-implementation',
    detectedImplementationRoots: [...detectedImplementationRoots],
  };
}

export function verifyV3M1AcceptanceCheckpoint() {
  throw new Error(
    'M1 transition is blocked until an immutable G0-acceptance checkpoint and predecessor-receipt verifier bind the reviewed subject, dispositions, authenticated approvals, protected baseline manifest, and pre-implementation code scope',
  );
}

export function g0ReviewValidationModeForDispositionStatus(status) {
  if (status === 'g0-accepted-later-gates-blocked') return 'composed-readiness';
  if (['blocked-open-findings', 'g0-review-in-progress'].includes(status)) return 'progress';
  throw new Error(`unsupported review-disposition status during g0-review: ${status}`);
}

async function pathExists(path) {
  try {
    await access(path);
    return true;
  } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
}

export async function runV3ReviewStateCheck({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const phaseRecord = await readJsonStrict(resolve(resolvedRoot, 'docs/schema/v3/registry/review-phase.json'));
  const rootEntries = await readdir(resolvedRoot);
  const unexpectedRootEntries = rootEntries.filter((entry) => !ALLOWED_REPOSITORY_ROOT_ENTRIES.has(entry)).sort(compareText);
  assert(unexpectedRootEntries.length === 0, `unregistered repository root entries may hide implementation: ${unexpectedRootEntries.join(', ')}`);
  const computedGroundworkCodeBaseline = await buildGroundworkCodeBaseline({
    rootDir: resolvedRoot,
    paths: phaseRecord.groundworkProtectedPaths,
  });
  const detectedImplementationRoots = [];
  for (const relativePath of phaseRecord.m1ImplementationRoots || []) {
    if (await pathExists(resolve(resolvedRoot, relativePath))) detectedImplementationRoots.push(relativePath);
  }
  const phase = evaluateV3ReviewPhase({ phaseRecord, detectedImplementationRoots, computedGroundworkCodeBaseline });
  if (phase.requireBlockedSnapshot) {
    await runV3AdrCompletenessCheck({ registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry') });
    await runV3ReviewDispositionCheck({
      registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry'),
      corpusPath: resolve(resolvedRoot, 'docs/schema/corpus/v3/index.json'),
    });
  } else if (phase.requireProgressState) {
    await runV3AdrProgressCheck({
      registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry'),
      internalDecisionDir: resolve(resolvedRoot, 'docs/internal/rework-v3/decisions'),
    });
    const dispositionState = await readJsonStrict(
      resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json'),
    );
    if (g0ReviewValidationModeForDispositionStatus(dispositionState.status) === 'composed-readiness') {
      const readiness = await runV3G0ReadinessCheck({
        rootDir: resolvedRoot,
        registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry'),
        releaseEvidenceDir: resolve(resolvedRoot, 'docs/schema/v3/release-evidence'),
      });
      assert(readiness.ready, `terminal G0 review state is not ready: ${readiness.blockers.map((blocker) => blocker.code).join(', ')}`);
    } else {
      await runV3ReviewProgressCheck({ registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry') });
    }
  } else {
    verifyV3M1AcceptanceCheckpoint();
  }
  return phase;
}

async function main() {
  const report = await runV3ReviewStateCheck();
  const predicate = report.requireG0Readiness
    ? 'G0 acceptance checkpoint and readiness required'
    : report.requireProgressState
      ? 'consistent partial G0 review required'
      : 'blocked groundwork snapshot required';
  console.log(`V3 review state: VALID (${report.phase}; ${predicate}; ${report.detectedImplementationRoots.length} M1 roots present)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 review state: FAIL: ${error.message}`);
    process.exit(1);
  });
}
