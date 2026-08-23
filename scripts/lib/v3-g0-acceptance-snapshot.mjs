import { createHash } from 'node:crypto';
import { lstat, realpath } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { captureV3GroundworkBaseline } from '../capture-v3-groundwork-baseline.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_GROUNDWORK_BASELINE_PROFILE,
  assertV3PortableBaselinePath,
  verifyV3GroundworkBaselineRecord,
} from './v3-groundwork-baseline.mjs';
import { V3_M1_PROTECTED_ROOTS } from './v3-g0-transition.mjs';

export const V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT = 'quantum-vault-v3-g0-acceptance-snapshot/v1';
export const V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE = 'QV-G0-ACCEPTANCE-SNAPSHOT-JCS-v1';
export const V3_G0_ACCEPTANCE_SNAPSHOT_STATE = 'g0-predecessor-zero-m1-roots';

// Compatibility-free v3 has one verifier-owned root set. Alias the transition
// policy constant rather than maintaining a second list that could drift.
export const V3_G0_M1_IMPLEMENTATION_ROOTS = V3_M1_PROTECTED_ROOTS;

const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const GIT_OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SNAPSHOT_SUBJECT_KEYS = Object.freeze([
  'groundworkBaselineRef',
  'implementationRoots',
  'repository',
  'state',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} member set mismatch`);
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function pathEscapesRoot(rootDir, path) {
  const relativePath = relative(rootDir, path);
  return relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath);
}

function directorySnapshot(info) {
  return {
    ctimeNs: info.ctimeNs,
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
    mtimeNs: info.mtimeNs,
    nlink: info.nlink,
    size: info.size,
  };
}

function sameDirectorySnapshot(left, right) {
  return ['ctimeNs', 'dev', 'ino', 'mode', 'mtimeNs', 'nlink', 'size']
    .every((field) => left[field] === right[field]);
}

function verifyFixedRootRecord(records) {
  assert(Array.isArray(records), 'G0 acceptance implementation roots must be an array');
  assert(records.length === V3_G0_M1_IMPLEMENTATION_ROOTS.length, 'G0 acceptance implementation root count mismatch');
  const paths = [];
  for (const record of records) {
    exactKeys(record, ['path', 'state'], 'G0 acceptance implementation-root record');
    assertV3PortableBaselinePath(record.path, 'G0 acceptance implementation root');
    assert(record.state === 'absent', `G0 acceptance implementation root is not absent: ${record.path}`);
    paths.push(record.path);
  }
  assert(sameJson(paths, [...paths].sort(compareText)), 'G0 acceptance implementation roots must be sorted');
  assert(sameJson(paths, V3_G0_M1_IMPLEMENTATION_ROOTS), 'G0 acceptance implementation root set mismatch');
}

function verifyBaselineReference(reference) {
  exactKeys(reference, ['digestAlgorithm', 'digestValue', 'preimageProfile'], 'G0 acceptance groundwork baseline reference');
  assert(reference.digestAlgorithm === 'SHA3-512', 'G0 acceptance groundwork baseline digest algorithm mismatch');
  assert(SHA3_512_HEX.test(reference.digestValue), 'G0 acceptance groundwork baseline digest is invalid');
  assert(reference.preimageProfile === V3_GROUNDWORK_BASELINE_PROFILE, 'G0 acceptance groundwork baseline profile mismatch');
}

function verifyRepositoryProvenance(repository) {
  exactKeys(repository, ['gitCommit', 'gitTree'], 'G0 acceptance repository provenance');
  assert(GIT_OBJECT_ID.test(repository.gitCommit), 'G0 acceptance Git commit is invalid');
  assert(GIT_OBJECT_ID.test(repository.gitTree), 'G0 acceptance Git tree is invalid');
  assert(repository.gitCommit.length === repository.gitTree.length, 'G0 acceptance Git object formats differ');
}

function buildSnapshot({ groundworkBaselineRecord, repository }) {
  const subject = {
    groundworkBaselineRef: {
      digestAlgorithm: 'SHA3-512',
      digestValue: groundworkBaselineRecord.digestValue,
      preimageProfile: V3_GROUNDWORK_BASELINE_PROFILE,
    },
    implementationRoots: V3_G0_M1_IMPLEMENTATION_ROOTS.map((path) => ({ path, state: 'absent' })),
    repository,
    state: V3_G0_ACCEPTANCE_SNAPSHOT_STATE,
  };
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestJson(subject),
    format: V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT,
    preimageProfile: V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
    subject,
  };
}

function captureTestingControls(testing) {
  assert(testing === undefined || (testing && typeof testing === 'object' && !Array.isArray(testing)), 'G0 acceptance snapshot testing controls must be an object');
  if (testing === undefined) return {};
  const allowedKeys = new Set([
    'afterFinalBaselineCapture',
    'afterInitialAbsenceCapture',
    'beforeFinalRevalidation',
  ]);
  for (const member of Object.keys(testing)) {
    assert(allowedKeys.has(member), `G0 acceptance snapshot testing controls contain unknown member ${member}`);
  }
  assert(testing.afterFinalBaselineCapture === undefined
    || typeof testing.afterFinalBaselineCapture === 'function', 'G0 acceptance post-baseline hook is invalid');
  assert(testing.afterInitialAbsenceCapture === undefined
    || typeof testing.afterInitialAbsenceCapture === 'function', 'G0 acceptance initial-absence hook is invalid');
  assert(testing.beforeFinalRevalidation === undefined
    || typeof testing.beforeFinalRevalidation === 'function', 'G0 acceptance final-revalidation hook is invalid');
  return testing;
}

function captureOptions(options) {
  assert(options && typeof options === 'object' && !Array.isArray(options), 'G0 acceptance snapshot options must be an object');
  const allowed = options.testing === undefined
    ? ['groundworkBaselineRecord', 'rootDir']
    : ['groundworkBaselineRecord', 'rootDir', 'testing'];
  exactKeys(options, allowed, 'G0 acceptance snapshot options');
  assert(typeof options.rootDir === 'string' && options.rootDir.length > 0, 'G0 acceptance snapshot rootDir is required');
  const groundworkBaselineRecord = structuredClone(options.groundworkBaselineRecord);
  verifyV3GroundworkBaselineRecord(groundworkBaselineRecord);
  return {
    controls: captureTestingControls(options.testing),
    groundworkBaselineRecord,
    rootDir: options.rootDir,
  };
}

function sameCanonicalJson(left, right) {
  return Buffer.from(canonicalizeJsonToBytes(left)).equals(Buffer.from(canonicalizeJsonToBytes(right)));
}

function assertFreshProtectedTreeMatchesPinned(pinned, fresh, stage) {
  verifyV3GroundworkBaselineRecord(fresh);
  assert(sameCanonicalJson(fresh.subject.manifest, pinned.subject.manifest), `groundwork baseline protected-tree mismatch ${stage}`);
}

function assertFreshCaptureUnchanged(expected, actual, stage) {
  verifyV3GroundworkBaselineRecord(actual);
  assert(sameCanonicalJson(actual, expected), `fresh groundwork baseline capture changed ${stage}`);
}

async function lstatOrAbsent(path) {
  try {
    return await lstat(path, { bigint: true });
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

async function captureAbsentRoot(rootDir, canonicalRoot, relativePath) {
  assertV3PortableBaselinePath(relativePath, 'G0 acceptance implementation root');
  const segments = relativePath.split('/');
  const components = [];
  let componentPath = rootDir;
  for (let index = 0; index <= segments.length; index += 1) {
    if (index > 0) componentPath = join(componentPath, segments[index - 1]);
    assert(!pathEscapesRoot(rootDir, componentPath), `G0 acceptance implementation root escapes repository: ${relativePath}`);
    const info = await lstatOrAbsent(componentPath);
    if (info === null) {
      assert(index > 0, 'G0 acceptance repository root disappeared during capture');
      return {
        components,
        missingAt: segments.slice(0, index).join('/'),
        path: relativePath,
      };
    }
    const componentLabel = index === 0 ? '.' : segments.slice(0, index).join('/');
    assert(!info.isSymbolicLink(), `G0 acceptance implementation-root components must not be symbolic links: ${componentLabel}`);
    if (index === segments.length) {
      throw new Error(`G0 acceptance implementation root must be absent: ${relativePath}`);
    }
    assert(info.isDirectory(), `G0 acceptance implementation-root parent must be a directory: ${componentLabel}`);
    const canonicalPath = await realpath(componentPath);
    assert(!pathEscapesRoot(canonicalRoot, canonicalPath), `G0 acceptance implementation-root parent escapes repository: ${componentLabel}`);
    const afterRealpath = await lstat(componentPath, { bigint: true });
    assert(!afterRealpath.isSymbolicLink() && afterRealpath.isDirectory()
      && sameDirectorySnapshot(directorySnapshot(info), directorySnapshot(afterRealpath)), `G0 acceptance implementation-root parent changed during capture: ${componentLabel}`);
    components.push({
      canonicalPath,
      path: componentPath,
      snapshot: directorySnapshot(info),
    });
  }
  throw new Error(`G0 acceptance implementation root absence was not established: ${relativePath}`);
}

async function captureAbsentRoots(rootDir) {
  const resolvedRoot = resolve(rootDir);
  const rootBefore = await lstat(resolvedRoot, { bigint: true });
  assert(!rootBefore.isSymbolicLink() && rootBefore.isDirectory(), 'G0 acceptance repository root must be a real directory');
  const canonicalRoot = await realpath(resolvedRoot);
  const rootAfter = await lstat(resolvedRoot, { bigint: true });
  assert(!rootAfter.isSymbolicLink() && rootAfter.isDirectory()
    && sameDirectorySnapshot(directorySnapshot(rootBefore), directorySnapshot(rootAfter)), 'G0 acceptance repository root changed during capture');
  const observations = [];
  for (const relativePath of V3_G0_M1_IMPLEMENTATION_ROOTS) {
    observations.push(await captureAbsentRoot(resolvedRoot, canonicalRoot, relativePath));
  }
  return { canonicalRoot, observations, resolvedRoot };
}

function assertAbsenceObservationUnchanged(expected, actual, stage) {
  assert(actual.resolvedRoot === expected.resolvedRoot
    && actual.canonicalRoot === expected.canonicalRoot, `G0 acceptance repository root changed ${stage}`);
  assert(actual.observations.length === expected.observations.length, `G0 acceptance root observation count changed ${stage}`);
  for (let rootIndex = 0; rootIndex < expected.observations.length; rootIndex += 1) {
    const before = expected.observations[rootIndex];
    const after = actual.observations[rootIndex];
    assert(after.path === before.path && after.missingAt === before.missingAt, `G0 acceptance root namespace changed ${stage}: ${before.path}`);
    assert(after.components.length === before.components.length, `G0 acceptance root parent chain changed ${stage}: ${before.path}`);
    for (let index = 0; index < before.components.length; index += 1) {
      const beforeComponent = before.components[index];
      const afterComponent = after.components[index];
      assert(afterComponent.path === beforeComponent.path
        && afterComponent.canonicalPath === beforeComponent.canonicalPath
        && sameDirectorySnapshot(afterComponent.snapshot, beforeComponent.snapshot), `G0 acceptance root parent changed ${stage}: ${before.path}`);
    }
  }
}

/**
 * Captures the G0 predecessor boundary from verifier-owned live observations.
 *
 * This is necessarily a finite, userspace, non-atomic observation. Repeated
 * baseline/Git captures and retained directory identities make observable
 * drift fail closed, but cannot defeat a hostile kernel or namespace state
 * changed and restored wholly between checks.
 */
export async function captureV3G0AcceptanceSnapshot(options) {
  const capturedOptions = captureOptions(options);
  const { controls, groundworkBaselineRecord } = capturedOptions;
  const resolvedRoot = resolve(capturedOptions.rootDir);

  const initialBaseline = await captureV3GroundworkBaseline({ rootDir: resolvedRoot });
  assertFreshProtectedTreeMatchesPinned(groundworkBaselineRecord, initialBaseline, 'before M1-root absence capture');
  const initialAbsence = await captureAbsentRoots(resolvedRoot);

  await controls.afterInitialAbsenceCapture?.();

  const middleBaseline = await captureV3GroundworkBaseline({ rootDir: resolvedRoot });
  assertFreshProtectedTreeMatchesPinned(groundworkBaselineRecord, middleBaseline, 'during M1-root absence capture');
  assertFreshCaptureUnchanged(initialBaseline, middleBaseline, 'during M1-root absence capture');
  const middleAbsence = await captureAbsentRoots(resolvedRoot);
  assertAbsenceObservationUnchanged(initialAbsence, middleAbsence, 'during capture');

  await controls.beforeFinalRevalidation?.();

  const finalAbsence = await captureAbsentRoots(resolvedRoot);
  assertAbsenceObservationUnchanged(initialAbsence, finalAbsence, 'during final revalidation');
  const finalBaseline = await captureV3GroundworkBaseline({ rootDir: resolvedRoot });
  assertFreshProtectedTreeMatchesPinned(groundworkBaselineRecord, finalBaseline, 'after M1-root absence capture');
  assertFreshCaptureUnchanged(initialBaseline, finalBaseline, 'across M1-root absence capture');

  await controls.afterFinalBaselineCapture?.();

  const postBaselineAbsence = await captureAbsentRoots(resolvedRoot);
  assertAbsenceObservationUnchanged(
    initialAbsence,
    postBaselineAbsence,
    'after final baseline and Git capture',
  );

  const snapshot = buildSnapshot({
    groundworkBaselineRecord,
    repository: {
      gitCommit: finalBaseline.subject.source.gitCommit,
      gitTree: finalBaseline.subject.source.gitTree,
    },
  });
  verifyV3G0AcceptanceSnapshot(snapshot);
  return snapshot;
}

export function verifyV3G0AcceptanceSnapshot(snapshot) {
  exactKeys(snapshot, ['digestAlgorithm', 'digestValue', 'format', 'preimageProfile', 'subject'], 'G0 acceptance snapshot');
  assert(snapshot.format === V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT, 'G0 acceptance snapshot format mismatch');
  assert(snapshot.digestAlgorithm === 'SHA3-512', 'G0 acceptance snapshot digest algorithm mismatch');
  assert(snapshot.preimageProfile === V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE, 'G0 acceptance snapshot preimage profile mismatch');
  assert(SHA3_512_HEX.test(snapshot.digestValue), 'G0 acceptance snapshot digest is invalid');
  exactKeys(snapshot.subject, SNAPSHOT_SUBJECT_KEYS, 'G0 acceptance snapshot subject');
  assert(snapshot.subject.state === V3_G0_ACCEPTANCE_SNAPSHOT_STATE, 'G0 acceptance snapshot state mismatch');
  verifyBaselineReference(snapshot.subject.groundworkBaselineRef);
  verifyRepositoryProvenance(snapshot.subject.repository);
  verifyFixedRootRecord(snapshot.subject.implementationRoots);
  assert(digestJson(snapshot.subject) === snapshot.digestValue, 'G0 acceptance snapshot digest mismatch');
  return {
    digestValue: snapshot.digestValue,
    gitCommit: snapshot.subject.repository.gitCommit,
    gitTree: snapshot.subject.repository.gitTree,
    implementationRootCount: snapshot.subject.implementationRoots.length,
  };
}

export function assertV3G0AcceptanceSnapshotEqual(expected, actual, label = 'G0 acceptance snapshot') {
  verifyV3G0AcceptanceSnapshot(expected);
  verifyV3G0AcceptanceSnapshot(actual);
  assert(sameCanonicalJson(actual, expected), `${label} canonical mismatch`);
  return true;
}
