import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

export const V3_GROUNDWORK_BASELINE_FORMAT = 'quantum-vault-v3-groundwork-code-baseline/v2';
export const V3_GROUNDWORK_BASELINE_PROFILE = 'QV-G0-CODE-BASELINE-JCS-v2';
export const V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES = 16 * 1024 * 1024;
export const V3_GROUNDWORK_BASELINE_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
export const V3_GROUNDWORK_BASELINE_MAX_FILES = 8192;
export const V3_GROUNDWORK_BASELINE_MAX_DEPTH = 32;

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

async function readStableRegularFile(path, maxBytes, label) {
  const before = await lstat(path, { bigint: true });
  assert(!before.isSymbolicLink() && before.isFile(), `groundwork baseline path must be a regular non-symlink file: ${label}`);
  assert(before.size <= BigInt(maxBytes), `groundwork baseline file exceeds ${maxBytes} bytes: ${label}`);
  assert(Number.isInteger(fsConstants.O_NOFOLLOW), 'groundwork baseline capture requires O_NOFOLLOW support');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = await handle.stat({ bigint: true });
    assert(opened.isFile(), `groundwork baseline path is not a regular file: ${label}`);
    assert(opened.dev === before.dev && opened.ino === before.ino, `groundwork baseline path changed before open: ${label}`);
    assert(opened.size <= BigInt(maxBytes), `groundwork baseline file exceeds ${maxBytes} bytes: ${label}`);
    const expectedSize = Number(opened.size);
    const bytes = Buffer.alloc(Math.min(maxBytes + 1, expectedSize + 1));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    assert(offset === expectedSize && offset <= maxBytes, `groundwork baseline file changed while being read: ${label}`);
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
      assert(after[field] === opened[field], `groundwork baseline file changed while being read: ${label}`);
    }
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

async function collectDirectory(directory, rootDir, out, state, depth) {
  assert(depth <= V3_GROUNDWORK_BASELINE_MAX_DEPTH, `groundwork baseline exceeds directory depth ${V3_GROUNDWORK_BASELINE_MAX_DEPTH}`);
  const before = await lstat(directory, { bigint: true });
  assert(before.isDirectory() && !before.isSymbolicLink(), `groundwork baseline directory must be real: ${portablePath(relative(rootDir, directory))}`);
  const entries = await readdir(directory, { withFileTypes: true });
  state.visitedEntries += entries.length;
  assert(state.visitedEntries <= V3_GROUNDWORK_BASELINE_MAX_FILES * 4, 'groundwork baseline traversal exceeds its entry limit');
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const path = join(directory, entry.name);
    const relativePath = portablePath(relative(rootDir, path));
    assertV3PortableBaselinePath(relativePath);
    if (entry.isSymbolicLink()) throw new Error(`groundwork baseline forbids symbolic links: ${relativePath}`);
    if (entry.isDirectory()) {
      await collectDirectory(path, rootDir, out, state, depth + 1);
    } else if (entry.isFile()) {
      out.push({ path, relativePath });
      assert(out.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, `groundwork baseline exceeds ${V3_GROUNDWORK_BASELINE_MAX_FILES} files`);
    } else {
      throw new Error(`groundwork baseline contains an unsupported filesystem entry: ${relativePath}`);
    }
  }
  const after = await lstat(directory, { bigint: true });
  for (const field of ['dev', 'ino', 'mtimeNs', 'ctimeNs']) {
    assert(after[field] === before[field], `groundwork baseline directory changed during traversal: ${portablePath(relative(rootDir, directory))}`);
  }
}

export async function buildV3GroundworkProtectedTree({ rootDir, paths }) {
  assert(typeof rootDir === 'string' && rootDir.length > 0, 'groundwork baseline rootDir is required');
  assertSortedUniquePortablePaths(paths, 'groundwork protected paths');
  const resolvedRoot = resolve(rootDir);
  const rootBefore = await lstat(resolvedRoot, { bigint: true });
  assert(rootBefore.isDirectory() && !rootBefore.isSymbolicLink(), 'groundwork baseline root must be a real directory');
  const filesToRead = [];
  const state = { visitedEntries: 0 };
  for (const protectedPath of paths) {
    const absolutePath = resolve(resolvedRoot, protectedPath);
    assert(absolutePath === resolvedRoot || absolutePath.startsWith(`${resolvedRoot}${sep}`), `groundwork protected path escapes root: ${protectedPath}`);
    const info = await lstat(absolutePath);
    assert(!info.isSymbolicLink(), `groundwork baseline forbids symbolic links: ${protectedPath}`);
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
    const bytes = await readStableRegularFile(entry.path, Math.min(V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES, remaining), entry.relativePath);
    totalBytes += bytes.byteLength;
    files.push({
      byteLength: bytes.byteLength,
      path: entry.relativePath,
      sha3_512: digestHex(bytes),
    });
  }
  const rootAfter = await lstat(resolvedRoot, { bigint: true });
  for (const field of ['dev', 'ino', 'mtimeNs', 'ctimeNs']) {
    assert(rootAfter[field] === rootBefore[field], 'groundwork baseline root changed during capture');
  }
  return {
    files,
    format: 'quantum-vault-v3-protected-tree-manifest/v1',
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
  assert(manifest.format === 'quantum-vault-v3-protected-tree-manifest/v1', 'groundwork protected-tree manifest format mismatch');
  assertSortedUniquePortablePaths(manifest.paths, 'groundwork protected paths');
  assert(Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= V3_GROUNDWORK_BASELINE_MAX_FILES, 'groundwork baseline files are missing or excessive');
  const paths = [];
  let totalBytes = 0;
  for (const file of manifest.files) {
    exactKeys(file, ['byteLength', 'path', 'sha3_512'], 'groundwork baseline file');
    assertV3PortableBaselinePath(file.path, 'groundwork baseline file path');
    assert(Number.isSafeInteger(file.byteLength) && file.byteLength >= 0 && file.byteLength <= V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES, `invalid groundwork baseline byte length for ${file.path}`);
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
    else if (current.byteLength !== file.byteLength || current.sha3_512 !== file.sha3_512) changed.push(path);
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
