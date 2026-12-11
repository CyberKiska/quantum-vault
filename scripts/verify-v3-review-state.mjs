import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes as canonical } from '../src/core/crypto/manifest/jcs.js';
import { verifySuccessorCheckpoint } from './lib/v3-m1-authorization.mjs';
import { lstat, readdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runV3AdrCompletenessCheck, runV3AdrProgressCheck } from './verify-v3-adr-completeness.mjs';
import { runV3G0ReadinessCheck } from './verify-v3-g0-readiness.mjs';
import { runV3ReviewDispositionCheck, runV3ReviewProgressCheck } from './verify-v3-review-dispositions.mjs';
import {
  V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
  V3_GROUNDWORK_BASELINE_PROFILE,
  buildV3ReviewProtectedTree,
  verifyV3GroundworkBaselineAgainstCurrent,
  verifyV3GroundworkBaselineRecord,
} from './lib/v3-groundwork-baseline.mjs';
import {
  V3_GROUNDWORK_PROTECTED_PATHS,
  V3_M1_IMPLEMENTATION_ROOTS,
  assertV3ReviewPhaseRecord,
  readV3ReviewPhaseRecordWithBytes,
} from './lib/v3-phase.mjs';
import { parseJsonBytesStrict, readJsonStrict } from './lib/strict-json.mjs';
import { readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import {
  verifyV3GroundworkBaselineHistoryAgainstRepository,
  verifyV3GroundworkBaselineSourceAgainstRepository,
} from './capture-v3-groundwork-baseline.mjs';

const GROUNDWORK_BASELINE_DIRECTORY = 'docs/schema/v3/registry/groundwork-baselines';
const ALLOWED_REPOSITORY_ROOT_ENTRIES = new Set([
  '.DS_Store', '.git', '.gitattributes', '.github', '.gitignore', '.nvmrc', '.vscode',
  'AGENTS.md', 'CONTRIBUTING.md', 'LICENSE', 'README.md', 'bin', 'dist', 'docs', 'examples', 'index.html',
  'node_modules', 'package-lock.json', 'package.json', 'playwright-report', 'playwright.config.mjs',
  'public', 'scripts', 'src', 'style.css', 'test-results', 'tests',
  'rust', 'rust-toolchain.toml',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

async function readV3GroundworkBaselineRecord({ rootDir, reference } = {}) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'rootDir is required to load the groundwork baseline record');
  let referenceSnapshot;
  try {
    referenceSnapshot = structuredClone(reference);
  } catch {
    throw new Error('groundwork baseline reference must be structured-cloneable data');
  }
  assert(referenceSnapshot && typeof referenceSnapshot === 'object' && !Array.isArray(referenceSnapshot), 'groundwork baseline reference must be an object');
  assert(JSON.stringify(Object.keys(referenceSnapshot).sort(compareText))
    === JSON.stringify(['digestAlgorithm', 'digestValue', 'preimageProfile']), 'groundwork baseline reference member set mismatch');
  assert(referenceSnapshot.digestAlgorithm === 'SHA3-512', 'groundwork baseline reference digest algorithm mismatch');
  assert(referenceSnapshot.preimageProfile === V3_GROUNDWORK_BASELINE_PROFILE, 'groundwork baseline reference profile mismatch');
  assert(typeof referenceSnapshot.digestValue === 'string' && /^[0-9a-f]{128}$/.test(referenceSnapshot.digestValue), 'groundwork baseline reference digest is invalid');
  const relativePath = `${GROUNDWORK_BASELINE_DIRECTORY}/${referenceSnapshot.digestValue}.json`;
  const bytes = await readBoundedV3ReviewFile(
    resolve(rootDir, relativePath),
    V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
    relativePath,
    { rootDir },
  );
  const record = parseJsonBytesStrict(bytes, {
    maxBytes: V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
    maxDepth: 64,
    source: relativePath,
  });
  verifyV3GroundworkBaselineRecord(record);
  assert(record.digestAlgorithm === referenceSnapshot.digestAlgorithm
    && record.preimageProfile === referenceSnapshot.preimageProfile
    && record.digestValue === referenceSnapshot.digestValue,
  'content-addressed groundwork baseline record does not match its phase reference or filename');
  assert(JSON.stringify(record.subject.manifest.paths) === JSON.stringify(V3_GROUNDWORK_PROTECTED_PATHS), 'groundwork baseline record paths differ from the verifier-owned closed set');
  return { bytes, record };
}

export async function loadV3GroundworkBaselineRecord(options = {}) {
  return (await readV3GroundworkBaselineRecord(options)).record;
}

export function evaluateV3ReviewPhase({
  phaseRecord,
  detectedImplementationRoots,
  groundworkBaselineRecord,
  currentGroundworkManifest,
  successorReceipt,
}) {
  assertV3ReviewPhaseRecord(phaseRecord);
  assert(Array.isArray(detectedImplementationRoots), 'detected M1 implementation roots are missing');
  assert(detectedImplementationRoots.every((path) => phaseRecord.m1ImplementationRoots.includes(path)), 'an unregistered M1 implementation root was reported');
  verifyV3GroundworkBaselineRecord(groundworkBaselineRecord);
  assert(groundworkBaselineRecord.digestAlgorithm === phaseRecord.groundworkBaselineRef.digestAlgorithm
    && groundworkBaselineRecord.preimageProfile === phaseRecord.groundworkBaselineRef.preimageProfile
    && groundworkBaselineRecord.digestValue === phaseRecord.groundworkBaselineRef.digestValue,
  'groundwork baseline record does not match the review phase reference');
  assert(JSON.stringify(groundworkBaselineRecord.subject.manifest.paths) === JSON.stringify(V3_GROUNDWORK_PROTECTED_PATHS), 'groundwork baseline record paths differ from the verifier-owned closed set');
  if (phaseRecord.phase === 'm1-implementation' && verifiedSuccessors.has(successorReceipt)) {
    assert(successorReceipt.baselineDigest === groundworkBaselineRecord.digestValue &&
      successorReceipt.liveManifestDigest === manifestDigest(currentGroundworkManifest), 'successor receipt does not cover the current protected files');
  } else if (phaseRecord.phase !== 'm1-exploratory') {
    verifyV3GroundworkBaselineAgainstCurrent(groundworkBaselineRecord, currentGroundworkManifest);
  }
  if (['g0-groundwork', 'g0-review'].includes(phaseRecord.phase) && detectedImplementationRoots.length > 0) {
    throw new Error(`M1 implementation exists before G0 acceptance: ${detectedImplementationRoots.join(', ')}`);
  }
  return {
    phase: phaseRecord.phase,
    requireBlockedSnapshot: phaseRecord.phase === 'g0-groundwork',
    requireProgressState: phaseRecord.phase === 'g0-review',
    requireExploratoryReadiness: phaseRecord.phase === 'm1-exploratory',
    requireG0Readiness: phaseRecord.phase === 'm1-implementation',
    requireG0AcceptanceCheckpoint: phaseRecord.phase === 'm1-implementation',
    detectedImplementationRoots: [...detectedImplementationRoots],
  };
}

const verifiedSuccessors = new WeakSet();
const manifestDigest = manifest => createHash('sha3-512').update(canonical(manifest)).digest('hex');
export function verifyV3M1AcceptanceCheckpoint(root, bundle, pins) {
  if (!root || !bundle || !pins) throw new Error('M1 transition is blocked until an immutable G0-acceptance checkpoint and independently pinned successor chain are supplied');
  return verifySuccessorCheckpoint(root, bundle, pins).then(receipt => {
    verifiedSuccessors.add(receipt);
    return receipt;
  });
}

async function successorEvidence(root) {
  const { QV_M1_EVIDENCE: file, QV_M1_CHECKPOINT_DIGEST: checkpointDigest,
    QV_M1_POLICY_DIGEST: policyDigest, QV_M1_TIP_DIGEST: expectedTip } = process.env;
  if (!file) return verifyV3M1AcceptanceCheckpoint();
  const raw = await readBoundedV3ReviewFile(resolve(file), 16 * 1024 * 1024, 'M1 evidence');
  return verifyV3M1AcceptanceCheckpoint(root, parseJsonBytesStrict(raw, { maxBytes: 16 * 1024 * 1024, maxDepth: 64 }),
    { checkpointDigest, policyDigest, expectedTip });
}

export function g0ReviewValidationModeForDispositionStatus(status) {
  if (status === 'g0-accepted-later-gates-blocked') return 'composed-readiness';
  if (['blocked-open-findings', 'g0-review-in-progress'].includes(status)) return 'progress';
  throw new Error(`unsupported review-disposition status during g0-review: ${status}`);
}

async function realDirectoryNamespaceEntryExists(rootDir, relativePath) {
  const segments = relativePath.split('/');
  let path = resolve(rootDir);
  for (const [index, segment] of segments.entries()) {
    path = resolve(path, segment);
    let info;
    try {
      info = await lstat(path);
    } catch (error) {
      if (error?.code === 'ENOENT') return false;
      throw error;
    }
    assert(!info.isSymbolicLink(), `M1 implementation-root path contains a symbolic link: ${relativePath}`);
    assert(info.isDirectory(), `M1 implementation-root path contains a non-directory entry: ${relativePath}`);
    if (index === segments.length - 1) return true;
  }
  return false;
}

export async function detectV3M1ImplementationRoots(rootDir) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'rootDir is required to inspect M1 implementation roots');
  const detected = [];
  for (const relativePath of V3_M1_IMPLEMENTATION_ROOTS) {
    if (await realDirectoryNamespaceEntryExists(rootDir, relativePath)) detected.push(relativePath);
  }
  return detected;
}

export async function assertClosedRepositoryRoot(rootDir) {
  const rootEntries = await readdir(rootDir);
  const unexpected = rootEntries
    .filter((entry) => !ALLOWED_REPOSITORY_ROOT_ENTRIES.has(entry))
    .sort(compareText);
  assert(unexpected.length === 0, `unregistered repository root entries may hide implementation: ${unexpected.join(', ')}`);
  if (rootEntries.includes('AGENTS.md')) {
    const instructions = await lstat(resolve(rootDir, 'AGENTS.md'));
    assert(instructions.isFile() && !instructions.isSymbolicLink(), 'AGENTS.md must be a regular repository instruction file');
  }
}

export async function runV3ReviewStateCheck({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const initialPhase = await readV3ReviewPhaseRecordWithBytes({ rootDir: resolvedRoot });
  const phaseRecord = initialPhase.record;
  await assertClosedRepositoryRoot(resolvedRoot);
  const initialBaseline = await readV3GroundworkBaselineRecord({
    rootDir: resolvedRoot,
    reference: phaseRecord.groundworkBaselineRef,
  });
  const implementation = phaseRecord.phase === 'm1-implementation';
  const successorReceipt = implementation ? await successorEvidence(resolvedRoot) : undefined;
  const baselineSourceVerifier = implementation || phaseRecord.phase === 'm1-exploratory'
    ? verifyV3GroundworkBaselineHistoryAgainstRepository
    : verifyV3GroundworkBaselineSourceAgainstRepository;
  const initialSource = await baselineSourceVerifier({
    record: initialBaseline.record,
    rootDir: resolvedRoot,
  });
  const liveTree = () => buildV3ReviewProtectedTree({
    rootDir: resolvedRoot,
    paths: [...V3_GROUNDWORK_PROTECTED_PATHS],
  }, implementation ? 'm1-exploratory' : phaseRecord.phase);
  const currentGroundworkManifest = await liveTree();
  const detectedImplementationRoots = await detectV3M1ImplementationRoots(resolvedRoot);
  const phase = evaluateV3ReviewPhase({
    currentGroundworkManifest,
    detectedImplementationRoots,
    groundworkBaselineRecord: initialBaseline.record,
    successorReceipt, phaseRecord,
  });
  if (phase.requireBlockedSnapshot || phase.requireExploratoryReadiness) {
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
      assert(readiness.result === 'verified-ready', `terminal G0 review state is not ready: ${readiness.blockers.map((blocker) => blocker.code).join(', ')}`);
    } else {
      await runV3ReviewProgressCheck({ registryDir: resolve(resolvedRoot, 'docs/schema/v3/registry') });
    }
  } else {
    assert(successorReceipt.currentGitCommit === initialSource.currentGitCommit, 'authorized successor differs from live revision');
  }
  const [finalPhase, finalBaseline, finalGroundworkManifest, finalSource] = await Promise.all([
    readV3ReviewPhaseRecordWithBytes({ rootDir: resolvedRoot }),
    readV3GroundworkBaselineRecord({
      rootDir: resolvedRoot,
      reference: phaseRecord.groundworkBaselineRef,
    }),
    liveTree(),
    baselineSourceVerifier({
      record: initialBaseline.record,
      rootDir: resolvedRoot,
    }),
  ]);
  assert(Buffer.from(finalPhase.bytes).equals(Buffer.from(initialPhase.bytes)), 'review phase control changed during review-state verification');
  assert(Buffer.from(finalBaseline.bytes).equals(Buffer.from(initialBaseline.bytes)), 'groundwork baseline record changed during review-state verification');
  assert(JSON.stringify(finalGroundworkManifest.removed) === JSON.stringify(currentGroundworkManifest.removed),
    'removed protected roots changed during review-state verification');
  assert(finalSource.currentGitCommit === initialSource.currentGitCommit
    && finalSource.currentGitTree === initialSource.currentGitTree,
  'Git HEAD or tree changed during review-state verification');
  await assertClosedRepositoryRoot(resolvedRoot);
  const finalImplementationRoots = await detectV3M1ImplementationRoots(resolvedRoot);
  assert(JSON.stringify(finalImplementationRoots) === JSON.stringify(detectedImplementationRoots), 'M1 implementation-root state changed during review-state verification');
  const finalReceipt = implementation ? await successorEvidence(resolvedRoot) : undefined;
  if (implementation) assert(finalReceipt.expectedTip === successorReceipt.expectedTip && finalReceipt.checkpointDigest === successorReceipt.checkpointDigest && finalReceipt.currentGitCommit === finalSource.currentGitCommit && finalReceipt.baselineDigest === successorReceipt.baselineDigest, 'authorized chain changed during verification');
  evaluateV3ReviewPhase({
    successorReceipt: finalReceipt,
    currentGroundworkManifest: finalGroundworkManifest,
    detectedImplementationRoots: finalImplementationRoots,
    groundworkBaselineRecord: finalBaseline.record,
    phaseRecord: finalPhase.record,
  });
  return { ...phase, removedProtectedRoots: finalGroundworkManifest.removed ?? [] };
}

async function main() {
  const report = await runV3ReviewStateCheck();
  const predicate = report.requireG0Readiness
    ? 'G0 acceptance checkpoint and readiness required'
    : report.requireProgressState
      ? 'consistent partial G0 review required'
      : report.requireExploratoryReadiness
        ? 'exploratory disabled-state contract required'
        : 'blocked groundwork snapshot required';
  console.log(`V3 review state: VALID (${report.phase}; ${predicate}; ${report.detectedImplementationRoots.length} M1 roots present)`);
  if (report.removedProtectedRoots.length) console.log(`Removed exploratory roots: ${report.removedProtectedRoots.join(', ')}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 review state: FAIL: ${error.message}`);
    process.exit(1);
  });
}
