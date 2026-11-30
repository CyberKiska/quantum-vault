import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

export const V3_GROUNDWORK_BASELINE_FORMAT = 'quantum-vault-v3-groundwork-code-baseline/v2';
export const V3_GROUNDWORK_BASELINE_PROFILE = 'QV-G0-CODE-BASELINE-JCS-v2';
export const V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES = 16 * 1024 * 1024;
export const V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
export const V3_GROUNDWORK_BASELINE_MAX_FILES = 8192;
export const V3_GROUNDWORK_BASELINE_MAX_DEPTH = 32;
export const V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES = 128 * 1024 * 1024;
export const V3_GROUNDWORK_BASELINE_MAX_TRAVERSED_ENTRIES = V3_GROUNDWORK_BASELINE_MAX_FILES * 4;

const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const GIT_OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PORTABLE_SEGMENT = /^[A-Za-z0-9._@+-]+$/;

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

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function portablePath(value) {
  return value.split(sep).join('/');
}

function pathLabel(rootDir, path) {
  return portablePath(relative(rootDir, path)) || '.';
}

function pathEscapesRoot(rootDir, path) {
  const relativePath = relative(rootDir, path);
  return relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath);
}

function statSnapshot(info) {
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

function sameStatSnapshot(left, right) {
  return ['ctimeNs', 'dev', 'ino', 'mode', 'mtimeNs', 'nlink', 'size']
    .every((field) => left[field] === right[field]);
}

function isExecutable(info) {
  return (info.mode & 0o111n) !== 0n;
}

export function assertV3PortableBaselinePath(value, label = 'baseline path') {
  assert(typeof value === 'string' && value.length > 0 && value.length <= 4096, `${label} is not a bounded string`);
  assert(value === value.normalize('NFC'), `${label} is not NFC-normalized`);
  assert(!value.startsWith('/') && !value.endsWith('/') && !value.includes('\\'), `${label} is not a relative portable path`);
  const segments = value.split('/');
  assert(segments.length <= V3_GROUNDWORK_BASELINE_MAX_DEPTH + 1, `${label} exceeds the path-depth limit`);
  assert(segments.every((segment) => segment.length <= 255 && segment !== '.' && segment !== '..' && PORTABLE_SEGMENT.test(segment)), `${label} contains an unsafe path segment`);
  return value;
}

function assertSortedUniquePortablePaths(values, label) {
  assert(Array.isArray(values) && values.length > 0, `${label} must be a nonempty array`);
  assert(values.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, `${label} exceeds the file limit`);
  for (const value of values) assertV3PortableBaselinePath(value, label);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  const aliases = new Set();
  for (const value of values) {
    const alias = value.normalize('NFC').toLocaleLowerCase('en-US');
    assert(!aliases.has(alias), `${label} contains a case-fold or Unicode alias`);
    aliases.add(alias);
  }
}

function testingControls(testing) {
  assert(testing === undefined || (testing && typeof testing === 'object' && !Array.isArray(testing)), 'groundwork baseline testing controls must be an object');
  const entryLimit = testing?.entryLimit ?? V3_GROUNDWORK_BASELINE_MAX_TRAVERSED_ENTRIES;
  assert(Number.isSafeInteger(entryLimit) && entryLimit >= 1
    && entryLimit <= V3_GROUNDWORK_BASELINE_MAX_TRAVERSED_ENTRIES, 'groundwork baseline testing entry limit is invalid');
  assert(testing?.beforeFinalRevalidation === undefined
    || typeof testing.beforeFinalRevalidation === 'function', 'groundwork baseline testing hook is invalid');
  return {
    beforeFinalRevalidation: testing?.beforeFinalRevalidation,
    entryLimit,
  };
}

function rememberDirectory(state, path, info) {
  const label = pathLabel(state.rootDir, path);
  assert(!info.isSymbolicLink() && info.isDirectory(), `groundwork baseline directory must be a real directory: ${label}`);
  const snapshot = statSnapshot(info);
  const existing = state.directories.get(path);
  if (existing) {
    assert(sameStatSnapshot(existing.snapshot, snapshot), `groundwork baseline directory changed during capture: ${label}`);
    return existing;
  }
  assert(state.directories.size < state.entryLimit + 1, 'groundwork baseline traversal exceeds its retained-directory limit');
  const retained = { path, snapshot };
  state.directories.set(path, retained);
  return retained;
}

function resolveContainedPortablePath(rootDir, relativePath, label = relativePath) {
  assertV3PortableBaselinePath(relativePath, label);
  const path = join(rootDir, ...relativePath.split('/'));
  assert(!pathEscapesRoot(rootDir, path), `groundwork protected path escapes root: ${relativePath}`);
  return path;
}

async function snapshotContainedPath(state, relativePath, expectedKind) {
  const path = resolveContainedPortablePath(state.rootDir, relativePath);
  const segments = relativePath.split('/');
  let componentPath = state.rootDir;
  for (let index = 0; index <= segments.length; index += 1) {
    if (index > 0) componentPath = join(componentPath, segments[index - 1]);
    const info = await lstat(componentPath, { bigint: true });
    const isFinal = index === segments.length;
    assert(!info.isSymbolicLink(), `groundwork baseline path components must not be symbolic links: ${relativePath}`);
    if (!isFinal || expectedKind === 'directory') {
      assert(info.isDirectory(), `groundwork baseline path component must be a directory: ${relativePath}`);
      rememberDirectory(state, componentPath, info);
    } else if (expectedKind === 'file') {
      assert(info.isFile(), `groundwork baseline path must be a regular file: ${relativePath}`);
    } else {
      assert(info.isDirectory() || info.isFile(), `groundwork baseline contains an unsupported filesystem entry: ${relativePath}`);
      if (info.isDirectory()) rememberDirectory(state, componentPath, info);
    }
  }
  const canonicalPath = await realpath(path);
  assert(!pathEscapesRoot(state.canonicalRoot, canonicalPath), `groundwork baseline real path escapes root: ${relativePath}`);
  const info = await lstat(path, { bigint: true });
  assert(!info.isSymbolicLink(), `groundwork baseline path components must not be symbolic links: ${relativePath}`);
  if (expectedKind === 'directory') {
    assert(info.isDirectory(), `groundwork baseline directory must be a real directory: ${relativePath}`);
    rememberDirectory(state, path, info);
  } else if (expectedKind === 'file') {
    assert(info.isFile(), `groundwork baseline path must be a regular file: ${relativePath}`);
  } else {
    assert(info.isDirectory() || info.isFile(), `groundwork baseline contains an unsupported filesystem entry: ${relativePath}`);
    if (info.isDirectory()) rememberDirectory(state, path, info);
  }
  return {
    canonicalPath,
    info,
    path,
    snapshot: statSnapshot(info),
  };
}

async function assertDirectoryUnchanged(state, retained) {
  const label = pathLabel(state.rootDir, retained.path);
  const after = await lstat(retained.path, { bigint: true });
  assert(!after.isSymbolicLink() && after.isDirectory(), `groundwork baseline directory changed during capture: ${label}`);
  assert(sameStatSnapshot(retained.snapshot, statSnapshot(after)), `groundwork baseline directory changed during capture: ${label}`);
  const canonicalPath = await realpath(retained.path);
  assert(!pathEscapesRoot(state.canonicalRoot, canonicalPath), `groundwork baseline directory escaped root during capture: ${label}`);
}

async function assertFileUnchangedAfterCapture(state, retained) {
  const after = await lstat(retained.path, { bigint: true });
  assert(!after.isSymbolicLink() && after.isFile()
    && sameStatSnapshot(retained.snapshot, statSnapshot(after)), `groundwork baseline file changed after capture: ${retained.relativePath}`);
  const canonicalPath = await realpath(retained.path);
  assert(canonicalPath === retained.canonicalPath
    && !pathEscapesRoot(state.canonicalRoot, canonicalPath), `groundwork baseline file changed after capture: ${retained.relativePath}`);
  await snapshotContainedPath(state, retained.relativePath, 'file');
}

async function readStableRegularFile(state, relativePath, maxBytes) {
  const before = await snapshotContainedPath(state, relativePath, 'file');
  const { path } = before;
  assert(before.info.size <= BigInt(maxBytes), `groundwork baseline file exceeds ${maxBytes} bytes: ${relativePath}`);
  assert(Number.isInteger(fsConstants.O_NOFOLLOW), 'groundwork baseline capture requires O_NOFOLLOW support');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = await handle.stat({ bigint: true });
    assert(opened.isFile(), `groundwork baseline path is not a regular file: ${relativePath}`);
    assert(opened.dev === before.info.dev && opened.ino === before.info.ino, `groundwork baseline path changed before open: ${relativePath}`);
    assert(opened.size <= BigInt(maxBytes), `groundwork baseline file exceeds ${maxBytes} bytes: ${relativePath}`);
    const expectedSize = Number(opened.size);
    const bytes = Buffer.alloc(Math.min(maxBytes + 1, expectedSize + 1));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    assert(offset === expectedSize && offset <= maxBytes, `groundwork baseline file changed while being read: ${relativePath}`);
    assert(sameStatSnapshot(statSnapshot(after), statSnapshot(opened)), `groundwork baseline file changed while being read: ${relativePath}`);
    const pathAfter = await snapshotContainedPath(state, relativePath, 'file');
    assert(pathAfter.canonicalPath === before.canonicalPath
      && sameStatSnapshot(pathAfter.snapshot, before.snapshot), `groundwork baseline file changed while being read: ${relativePath}`);
    return {
      bytes: bytes.subarray(0, offset),
      canonicalPath: before.canonicalPath,
      executable: isExecutable(before.info),
      path,
      relativePath,
      snapshot: before.snapshot,
    };
  } finally {
    await handle.close();
  }
}

async function readDirectoryEntriesBounded(directory, state) {
  const entries = [];
  const handle = await opendir(directory, { bufferSize: 32 });
  try {
    while (true) {
      const entry = await handle.read();
      if (entry === null) break;
      state.visitedEntries += 1;
      assert(state.visitedEntries <= state.entryLimit, 'groundwork baseline traversal exceeds its entry limit');
      entries.push(entry);
    }
  } finally {
    await handle.close();
  }
  return entries;
}

async function collectDirectory(directory, rootDir, out, state, depth) {
  assert(depth <= V3_GROUNDWORK_BASELINE_MAX_DEPTH, `groundwork baseline exceeds directory depth ${V3_GROUNDWORK_BASELINE_MAX_DEPTH}`);
  const directoryRelativePath = pathLabel(rootDir, directory);
  const before = await snapshotContainedPath(state, directoryRelativePath, 'directory');
  const entries = await readDirectoryEntriesBounded(directory, state);
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const relativePath = portablePath(join(directoryRelativePath, entry.name));
    assertV3PortableBaselinePath(relativePath);
    const path = resolveContainedPortablePath(rootDir, relativePath);
    const info = await lstat(path, { bigint: true });
    if (info.isSymbolicLink()) throw new Error(`groundwork baseline forbids symbolic links: ${relativePath}`);
    if (info.isDirectory()) {
      await collectDirectory(path, rootDir, out, state, depth + 1);
    } else if (info.isFile()) {
      out.push({ path, relativePath });
      assert(out.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, `groundwork baseline exceeds ${V3_GROUNDWORK_BASELINE_MAX_FILES} files`);
    } else {
      throw new Error(`groundwork baseline contains an unsupported filesystem entry: ${relativePath}`);
    }
  }
  await assertDirectoryUnchanged(state, { path: directory, snapshot: before.snapshot });
}

const EXPLORATORY_CUTOVER_ROOTS = new Set(['bin', 'index.html', 'public', 'style.css']);

async function isAbsent(path) {
  try { await lstat(path); return false; }
  catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}

export function buildV3GroundworkProtectedTree(options) {
  return collectProtectedTree(options, false);
}

export function buildV3ReviewProtectedTree(options, phase) {
  return collectProtectedTree(options, phase === 'm1-exploratory');
}

async function collectProtectedTree({ rootDir, paths, testing } = {}, exploratory) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'groundwork baseline rootDir is required');
  assertSortedUniquePortablePaths(paths, 'groundwork protected paths');
  const controls = testingControls(testing);
  const resolvedRoot = resolve(rootDir);
  const rootBefore = await lstat(resolvedRoot, { bigint: true });
  assert(rootBefore.isDirectory() && !rootBefore.isSymbolicLink(), 'groundwork baseline root must be a real directory');
  const canonicalRoot = await realpath(resolvedRoot);
  const rootAfterRealpath = await lstat(resolvedRoot, { bigint: true });
  assert(sameStatSnapshot(statSnapshot(rootBefore), statSnapshot(rootAfterRealpath)), 'groundwork baseline root changed during capture');
  const filesToRead = [];
  const removed = [];
  const state = {
    canonicalRoot,
    directories: new Map(),
    entryLimit: controls.entryLimit,
    rootDir: resolvedRoot,
    visitedEntries: 0,
  };
  rememberDirectory(state, resolvedRoot, rootBefore);
  for (const protectedPath of paths) {
    if (exploratory && EXPLORATORY_CUTOVER_ROOTS.has(protectedPath)
      && await isAbsent(resolveContainedPortablePath(resolvedRoot, protectedPath))) {
      removed.push(protectedPath);
      continue;
    }
    const pathState = await snapshotContainedPath(state, protectedPath, 'any');
    const absolutePath = pathState.path;
    const { info } = pathState;
    if (info.isDirectory()) {
      await collectDirectory(absolutePath, resolvedRoot, filesToRead, state, 0);
    } else if (info.isFile()) {
      filesToRead.push({ path: absolutePath, relativePath: protectedPath });
    } else {
      throw new Error(`groundwork baseline contains an unsupported filesystem entry: ${protectedPath}`);
    }
  }
  filesToRead.sort((left, right) => compareText(left.relativePath, right.relativePath));
  assertSortedUniquePortablePaths(filesToRead.map((entry) => entry.relativePath), 'groundwork baseline file paths');
  const files = [];
  let totalBytes = 0;
  for (const entry of filesToRead) {
    const remaining = V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES - totalBytes;
    assert(remaining > 0, `groundwork baseline exceeds ${V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES} total bytes`);
    const retained = await readStableRegularFile(state, entry.relativePath, Math.min(V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES, remaining));
    totalBytes += retained.bytes.byteLength;
    files.push({
      byteLength: retained.bytes.byteLength,
      executable: retained.executable,
      path: entry.relativePath,
      sha3_512: digestHex(retained.bytes),
    });
    entry.retained = retained;
  }

  // This is a userspace, deliberately non-atomic capture. The retained path
  // identities let observable races fail closed, but a hostile OS can always
  // change and restore namespace state between checks.
  await controls.beforeFinalRevalidation?.();
  for (const path of removed) {
    assert(await isAbsent(resolveContainedPortablePath(resolvedRoot, path)),
      `removed protected root reappeared during capture: ${path}`);
  }
  for (const entry of filesToRead) {
    await assertFileUnchangedAfterCapture(state, entry.retained);
  }
  for (const retained of [...state.directories.values()].sort((left, right) => compareText(left.path, right.path))) {
    await assertDirectoryUnchanged(state, retained);
  }
  return {
    files,
    format: exploratory ? 'quantum-vault-v3-exploratory-protected-tree/v1' : 'quantum-vault-v3-protected-tree-manifest/v2',
    ...(exploratory ? { removed } : {}),
    paths: [...paths],
    totalBytes,
  };
}

function verifySourceProvenance(source) {
  exactKeys(source, [
    'captureMode', 'gitCommit', 'gitStatusPorcelainSha3_512', 'gitTree', 'protectedPathsClean',
  ], 'groundwork baseline source');
  assert(source.captureMode === 'clean-git-protected-tree', 'groundwork baseline capture mode mismatch');
  assert(GIT_OBJECT_ID.test(source.gitCommit), 'groundwork baseline git commit is invalid');
  assert(GIT_OBJECT_ID.test(source.gitTree), 'groundwork baseline git tree is invalid');
  assert(source.protectedPathsClean === true, 'groundwork baseline source must record a clean protected tree');
  assert(source.gitStatusPorcelainSha3_512 === digestHex(new Uint8Array()), 'clean protected status digest mismatch');
}

function verifyProtectedTreeManifest(manifest) {
  exactKeys(manifest, ['files', 'format', 'paths', 'totalBytes'], 'groundwork protected-tree manifest');
  assert(manifest.format === 'quantum-vault-v3-protected-tree-manifest/v2', 'groundwork protected-tree manifest format mismatch');
  assertSortedUniquePortablePaths(manifest.paths, 'groundwork protected paths');
  assert(Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, 'groundwork baseline files are missing or excessive');
  const paths = [];
  let totalBytes = 0;
  for (const file of manifest.files) {
    exactKeys(file, ['byteLength', 'executable', 'path', 'sha3_512'], 'groundwork baseline file');
    assertV3PortableBaselinePath(file.path, 'groundwork baseline file path');
    assert(Number.isSafeInteger(file.byteLength) && file.byteLength >= 0 && file.byteLength <= V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES, `invalid groundwork baseline byte length for ${file.path}`);
    assert(typeof file.executable === 'boolean', `invalid groundwork baseline executable flag for ${file.path}`);
    assert(SHA3_512_HEX.test(file.sha3_512), `invalid groundwork baseline digest for ${file.path}`);
    paths.push(file.path);
    totalBytes += file.byteLength;
  }
  assertSortedUniquePortablePaths(paths, 'groundwork baseline file paths');
  assert(totalBytes === manifest.totalBytes && totalBytes <= V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES, 'groundwork baseline total byte count mismatch');
  for (const filePath of paths) {
    assert(manifest.paths.some((protectedPath) => filePath === protectedPath || filePath.startsWith(`${protectedPath}/`)), `groundwork baseline file is outside protected paths: ${filePath}`);
  }
}

export function buildV3GroundworkBaselineRecord({ manifest, source }) {
  verifyProtectedTreeManifest(manifest);
  verifySourceProvenance(source);
  const subject = {
    manifest,
    source,
  };
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestHex(canonicalizeJsonToBytes(subject)),
    format: V3_GROUNDWORK_BASELINE_FORMAT,
    preimageProfile: V3_GROUNDWORK_BASELINE_PROFILE,
    subject,
  };
}

export function verifyV3GroundworkBaselineRecord(record) {
  exactKeys(record, ['digestAlgorithm', 'digestValue', 'format', 'preimageProfile', 'subject'], 'groundwork baseline record');
  assert(record.format === V3_GROUNDWORK_BASELINE_FORMAT, 'groundwork baseline record format mismatch');
  assert(record.digestAlgorithm === 'SHA3-512', 'groundwork baseline record digest algorithm mismatch');
  assert(record.preimageProfile === V3_GROUNDWORK_BASELINE_PROFILE, 'groundwork baseline record preimage profile mismatch');
  assert(SHA3_512_HEX.test(record.digestValue), 'groundwork baseline record digest is invalid');
  exactKeys(record.subject, ['manifest', 'source'], 'groundwork baseline subject');
  verifyProtectedTreeManifest(record.subject.manifest);
  verifySourceProvenance(record.subject.source);
  assert(digestHex(canonicalizeJsonToBytes(record.subject)) === record.digestValue, 'groundwork baseline record digest mismatch');
  return {
    digestValue: record.digestValue,
    files: record.subject.manifest.files.length,
    totalBytes: record.subject.manifest.totalBytes,
  };
}

export function serializeV3GroundworkBaselineRecord(record) {
  let snapshot;
  try {
    snapshot = structuredClone(record);
  } catch {
    throw new Error('groundwork baseline record must be structured-cloneable data');
  }
  verifyV3GroundworkBaselineRecord(snapshot);
  const bytes = canonicalizeJsonToBytes(snapshot);
  assert(bytes.byteLength <= V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES, 'groundwork baseline record exceeds its serialized byte limit');
  return bytes;
}

export function compareV3ProtectedTrees(expected, actual, { allowedNewRoots = [] } = {}) {
  verifyProtectedTreeManifest(expected);
  verifyProtectedTreeManifest(actual);
  assert(Array.isArray(allowedNewRoots), 'allowed new roots must be an array');
  if (allowedNewRoots.length > 0) assertSortedUniquePortablePaths(allowedNewRoots, 'allowed new roots');
  const expectedByPath = new Map(expected.files.map((entry) => [entry.path, entry]));
  const actualByPath = new Map(actual.files.map((entry) => [entry.path, entry]));
  const removed = [];
  const changed = [];
  const added = [];
  const forbiddenAdded = [];
  for (const [path, file] of expectedByPath) {
    const current = actualByPath.get(path);
    if (!current) removed.push(path);
    else if (current.byteLength !== file.byteLength
      || current.executable !== file.executable
      || current.sha3_512 !== file.sha3_512) changed.push(path);
  }
  for (const path of actualByPath.keys()) {
    if (expectedByPath.has(path)) continue;
    added.push(path);
    if (!allowedNewRoots.some((root) => path === root || path.startsWith(`${root}/`))) forbiddenAdded.push(path);
  }
  return {
    added,
    changed,
    forbiddenAdded,
    matchesExactly: removed.length === 0 && changed.length === 0 && added.length === 0,
    matchesAllowedNewOnly: removed.length === 0 && changed.length === 0 && forbiddenAdded.length === 0,
    removed,
  };
}

export function verifyV3GroundworkBaselineAgainstCurrent(record, currentManifest) {
  verifyV3GroundworkBaselineRecord(record);
  const comparison = compareV3ProtectedTrees(record.subject.manifest, currentManifest);
  assert(comparison.matchesExactly, `protected groundwork tree mismatch: removed=${comparison.removed.join(',') || '-'} changed=${comparison.changed.join(',') || '-'} added=${comparison.added.join(',') || '-'}`);
  return comparison;
}
