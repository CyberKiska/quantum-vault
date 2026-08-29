import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import {
  assertV3PrivateReviewPacketPathSet,
  V3_PRIVATE_REVIEW_BUNDLE_FORMAT as BUNDLE_FORMAT,
  V3_PRIVATE_REVIEW_BUNDLE_PROFILE as PREIMAGE_PROFILE,
  V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS as BUNDLED_SCRIPT_PATHS,
  V3_PRIVATE_REVIEW_BUNDLED_SOURCE_PATHS as BUNDLED_SOURCE_PATHS,
  V3_PRIVATE_REVIEW_EXCLUDED_PATHS as EXCLUDED_RELATIVE_PATHS,
  V3_PRIVATE_REVIEW_EXCLUDED_PREFIXES as EXCLUDED_RELATIVE_PREFIXES,
  V3_PRIVATE_REVIEW_MAX_DIRECTORY_DEPTH as MAX_DIRECTORY_DEPTH,
  V3_PRIVATE_REVIEW_MAX_FILES as MAX_FILES,
  V3_PRIVATE_REVIEW_MAX_FILE_BYTES as MAX_FILE_BYTES,
  V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES as MAX_TOTAL_BYTES,
} from './lib/v3-private-review-packet.mjs';

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function toPortablePath(path) {
  return path.split(sep).join('/');
}

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function isEscapingRelativePath(path) {
  return path === '..' || path.startsWith(`..${sep}`) || path.startsWith('../') || resolve(path) === path;
}

function snapshotFields(info) {
  return Object.freeze({
    ctimeNs: info.ctimeNs,
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
    mtimeNs: info.mtimeNs,
    size: info.size,
  });
}

// Node does not expose openat2(RESOLVE_BENEATH), directory-fd-relative openat,
// or an atomic tree snapshot. The before/after component and realpath checks
// below detect ordinary replacement and alias attacks but cannot prove that a
// hostile parent was never swapped and restored between syscalls. Consequently
// this live walk is a packet-generation lane; a digest-bound verified packet is
// the authoritative input for a clean-checkout review.
async function snapshotContainedPath(rootDir, path, expectedType, label) {
  const resolvedRoot = resolve(rootDir);
  const resolvedPath = resolve(path);
  const lexicalRelative = relative(resolvedRoot, resolvedPath);
  if (isEscapingRelativePath(lexicalRelative)) throw new Error(`review bundle path escapes repository root: ${label}`);
  const relativeSegments = lexicalRelative === '' ? [] : lexicalRelative.split(sep);
  const componentPaths = [resolvedRoot];
  for (let index = 0; index < relativeSegments.length; index += 1) {
    componentPaths.push(join(resolvedRoot, ...relativeSegments.slice(0, index + 1)));
  }
  const components = [];
  for (const [index, componentPath] of componentPaths.entries()) {
    const info = await lstat(componentPath, { bigint: true });
    const isFinal = index === componentPaths.length - 1;
    if (info.isSymbolicLink()) throw new Error(`review bundle forbids symbolic-link path components: ${label}`);
    if (!isFinal && !info.isDirectory()) throw new Error(`review bundle path parent is not a directory: ${label}`);
    if (isFinal && expectedType === 'directory' && !info.isDirectory()) throw new Error(`review bundle path must be a real directory: ${label}`);
    if (isFinal && expectedType === 'file' && !info.isFile()) throw new Error(`review bundle path must be a real file: ${label}`);
    components.push({ path: componentPath, fields: snapshotFields(info) });
  }
  const canonicalRoot = await realpath(resolvedRoot);
  const canonicalPath = await realpath(resolvedPath);
  const canonicalRelative = relative(canonicalRoot, canonicalPath);
  if (isEscapingRelativePath(canonicalRelative)) throw new Error(`review bundle real path escapes repository root: ${label}`);
  return { canonicalPath, canonicalRoot, components, expectedType, label };
}

async function assertPathSnapshotUnchanged(rootDir, path, snapshot) {
  const current = await snapshotContainedPath(rootDir, path, snapshot.expectedType, snapshot.label);
  if (current.canonicalRoot !== snapshot.canonicalRoot || current.canonicalPath !== snapshot.canonicalPath) {
    throw new Error(`review bundle path changed while being collected: ${snapshot.label}`);
  }
  if (current.components.length !== snapshot.components.length) {
    throw new Error(`review bundle path components changed while being collected: ${snapshot.label}`);
  }
  for (let index = 0; index < snapshot.components.length; index += 1) {
    const before = snapshot.components[index];
    const after = current.components[index];
    if (before.path !== after.path) throw new Error(`review bundle path components changed while being collected: ${snapshot.label}`);
    for (const field of ['dev', 'ino', 'mode', 'size', 'mtimeNs', 'ctimeNs']) {
      if (before.fields[field] !== after.fields[field]) {
        throw new Error(`review bundle path changed while being collected: ${snapshot.label}`);
      }
    }
  }
}

function describeDirectoryEntries(entries) {
  return entries
    .map((entry) => `${entry.name}\0${entry.isFile() ? 'f' : entry.isDirectory() ? 'd' : entry.isSymbolicLink() ? 'l' : 'o'}`)
    .sort(compareText);
}

async function readBoundedDirectoryEntries(directory, maxEntries, limitMessage) {
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 0) {
    throw new RangeError('review bundle directory entry limit must be a non-negative safe integer');
  }
  const entries = [];
  const handle = await opendir(directory);
  try {
    while (true) {
      const entry = await handle.read();
      if (entry === null) break;
      if (entries.length >= maxEntries) throw new Error(limitMessage);
      entries.push(entry);
    }
  } finally {
    await handle.close();
  }
  return entries;
}

async function assertDirectorySnapshotUnchanged(rootDir, retained) {
  const finalEntries = await readBoundedDirectoryEntries(
    retained.path,
    retained.entryDescriptions.length,
    `${retained.label} changed while being collected`,
  );
  assertSameStringArray(
    describeDirectoryEntries(finalEntries),
    retained.entryDescriptions,
    retained.label,
  );
  await assertPathSnapshotUnchanged(rootDir, retained.path, retained.snapshot);
}

export function isExcludedV3PrivateReviewBundlePath(path) {
  return EXCLUDED_RELATIVE_PATHS.includes(path)
    || EXCLUDED_RELATIVE_PREFIXES.some((prefix) => path === prefix.slice(0, -1) || path.startsWith(prefix));
}

async function collectFiles(directory, rootDir, allowedExtensions, out, state, depth = 0) {
  if (depth > MAX_DIRECTORY_DEPTH) throw new Error(`review bundle exceeds directory depth ${MAX_DIRECTORY_DEPTH}`);
  state.visitedEntries += 1;
  if (state.visitedEntries > MAX_FILES * 4) throw new Error('review bundle traversal exceeds its entry limit');
  const directoryLabel = toPortablePath(relative(rootDir, directory));
  const directorySnapshot = await snapshotContainedPath(rootDir, directory, 'directory', directoryLabel);
  const entries = await readBoundedDirectoryEntries(
    directory,
    (MAX_FILES * 4) - state.visitedEntries,
    'review bundle traversal exceeds its entry limit',
  );
  state.visitedEntries += entries.length;
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const path = join(directory, entry.name);
    const portablePath = toPortablePath(relative(rootDir, path));
    if (entry.isSymbolicLink()) throw new Error(`review bundle forbids symbolic links: ${toPortablePath(relative(rootDir, path))}`);
    if (isExcludedV3PrivateReviewBundlePath(portablePath)) {
      if (!entry.isDirectory() && !entry.isFile()) throw new Error(`review bundle excluded path has an unsupported filesystem type: ${portablePath}`);
      state.excludedSnapshots.push({
        path,
        snapshot: await snapshotContainedPath(rootDir, path, entry.isDirectory() ? 'directory' : 'file', portablePath),
      });
      continue;
    }
    if (entry.isDirectory()) {
      await collectFiles(path, rootDir, allowedExtensions, out, state, depth + 1);
      continue;
    }
    if (!entry.isFile()) throw new Error(`review bundle contains unsupported filesystem entry: ${toPortablePath(relative(rootDir, path))}`);
    if (!allowedExtensions.has(extname(entry.name))) {
      throw new Error(`review bundle contains an unsupported file type: ${toPortablePath(relative(rootDir, path))}`);
    }
    out.push(path);
    if (out.length > MAX_FILES) throw new Error(`review bundle exceeds ${MAX_FILES} files`);
  }
  const retained = {
    entryDescriptions: describeDirectoryEntries(entries),
    label: `review bundle directory snapshot ${directoryLabel}`,
    path: directory,
    snapshot: directorySnapshot,
  };
  await assertDirectorySnapshotUnchanged(rootDir, retained);
  state.directorySnapshots.push(retained);
}

export async function readBoundedV3ReviewFile(path, maxBytes, label, { rootDir = null } = {}) {
  const containmentSnapshot = rootDir
    ? await snapshotContainedPath(rootDir, path, 'file', label)
    : null;
  const pathInfo = await lstat(path, { bigint: true });
  if (pathInfo.isSymbolicLink() || !pathInfo.isFile()) throw new Error(`review bundle path must be a real file: ${label}`);
  if (pathInfo.size > BigInt(maxBytes)) throw new Error(`review bundle file exceeds ${maxBytes} bytes: ${label}`);
  if (!Number.isInteger(fsConstants.O_NOFOLLOW)) throw new Error('review bundle requires O_NOFOLLOW support');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const info = await handle.stat({ bigint: true });
    if (!info.isFile() || info.size > BigInt(maxBytes)) throw new Error(`review bundle file exceeds ${maxBytes} bytes: ${label}`);
    if (info.dev !== pathInfo.dev || info.ino !== pathInfo.ino) throw new Error(`review bundle path changed before open: ${label}`);
    const expectedSize = Number(info.size);
    const bytes = Buffer.alloc(Math.min(maxBytes + 1, expectedSize + 1));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const finalInfo = await handle.stat({ bigint: true });
    if (offset > maxBytes || offset !== expectedSize) throw new Error(`review bundle file changed while being read: ${label}`);
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
      if (finalInfo[field] !== info[field]) throw new Error(`review bundle file changed while being read: ${label}`);
    }
    if (containmentSnapshot) await assertPathSnapshotUnchanged(rootDir, path, containmentSnapshot);
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

async function assertClosedBundledScriptInventory(rootDir) {
  const actual = [];
  const directories = ['scripts'];
  const retainedSnapshots = [];
  let visited = 0;
  while (directories.length > 0) {
    const relativeDirectory = directories.shift();
    const directory = resolve(rootDir, relativeDirectory);
    const directorySnapshot = await snapshotContainedPath(rootDir, directory, 'directory', relativeDirectory);
    const entries = await readBoundedDirectoryEntries(
      directory,
      (BUNDLED_SCRIPT_PATHS.length + 4) - visited,
      'review bundle script inventory exceeds its closed limit',
    );
    visited += entries.length;
    for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
      if (entry.name === '.DS_Store') continue;
      const relativePath = `${relativeDirectory}/${entry.name}`;
      if (entry.isDirectory()) {
        if (relativePath !== 'scripts/lib') throw new Error(`review bundle has an unregistered script directory: ${relativePath}`);
        directories.push(relativePath);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        actual.push(relativePath);
      } else {
        throw new Error(`review bundle contains an unsupported script entry: ${relativePath}`);
      }
    }
    const retained = {
      entryDescriptions: describeDirectoryEntries(entries),
      label: `review bundle script directory snapshot ${relativeDirectory}`,
      path: directory,
      snapshot: directorySnapshot,
    };
    await assertDirectorySnapshotUnchanged(rootDir, retained);
    retainedSnapshots.push(retained);
  }
  assertSameStringArray(actual.sort(compareText), BUNDLED_SCRIPT_PATHS, 'review bundle script inventory');
  return retainedSnapshots;
}

function assertSameStringArray(actual, expected, label) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${label} differs from its closed security-critical set`);
  }
}

export async function buildV3PrivateReviewBundle({ rootDir, includeFileBytes = false } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const scriptDirectorySnapshots = await assertClosedBundledScriptInventory(resolvedRoot);
  const paths = [];
  const traversalState = { directorySnapshots: [], excludedSnapshots: [], visitedEntries: 0 };
  await collectFiles(resolve(resolvedRoot, 'docs/internal/rework-v3'), resolvedRoot, new Set(['.json', '.md']), paths, traversalState);
  await collectFiles(resolve(resolvedRoot, 'docs/schema/v3'), resolvedRoot, new Set(['.json', '.md']), paths, traversalState);
  await collectFiles(resolve(resolvedRoot, 'docs/schema/corpus/v3'), resolvedRoot, new Set([
    '.json',
    '.md',
    '.qvcl',
    '.qvcs',
    '.qvct',
    '.qvfr',
    '.qvic',
    '.qvpl',
    '.qvre',
    '.qvrp',
    '.qvsh',
  ]), paths, traversalState);
  paths.push(
    resolve(resolvedRoot, '.github/workflows/reusable-verify-build.yml'),
    resolve(resolvedRoot, '.gitattributes'),
    resolve(resolvedRoot, '.gitignore'),
    resolve(resolvedRoot, 'docs/internal/matrix.md'),
    resolve(resolvedRoot, 'package-lock.json'),
    resolve(resolvedRoot, 'package.json'),
  );
  paths.push(
    ...BUNDLED_SCRIPT_PATHS.map((path) => resolve(resolvedRoot, path)),
    ...BUNDLED_SOURCE_PATHS.map((path) => resolve(resolvedRoot, path)),
    resolve(resolvedRoot, 'tests/core/v3-release-evidence-graph.test.mjs'),
  );

  const excluded = new Set(EXCLUDED_RELATIVE_PATHS);
  const relativePaths = [...new Set(paths.map((path) => toPortablePath(relative(resolvedRoot, path))))]
    .filter((path) => !excluded.has(path) && !isExcludedV3PrivateReviewBundlePath(path))
    .sort(compareText);
  assertV3PrivateReviewPacketPathSet(relativePaths);
  const files = [];
  const fileBytesByPath = includeFileBytes ? Object.create(null) : null;
  let totalBytes = 0;
  for (const path of relativePaths) {
    if (path.startsWith('../') || path === '..') throw new Error(`review bundle path escapes repository root: ${path}`);
    const remainingBytes = MAX_TOTAL_BYTES - totalBytes;
    if (remainingBytes < 1) throw new Error(`review bundle exceeds ${MAX_TOTAL_BYTES} total bytes`);
    const bytes = await readBoundedV3ReviewFile(
      resolve(resolvedRoot, path),
      Math.min(MAX_FILE_BYTES, remainingBytes),
      path,
      { rootDir: resolvedRoot },
    );
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_TOTAL_BYTES) throw new Error(`review bundle exceeds ${MAX_TOTAL_BYTES} total bytes`);
    files.push({
      byteLength: bytes.byteLength,
      path,
      sha3_512: digestHex(bytes),
    });
    if (fileBytesByPath) fileBytesByPath[path] = bytes;
  }
  for (const retained of traversalState.directorySnapshots) {
    await assertDirectorySnapshotUnchanged(resolvedRoot, retained);
  }
  for (const retained of scriptDirectorySnapshots) {
    await assertDirectorySnapshotUnchanged(resolvedRoot, retained);
  }
  for (const excluded of traversalState.excludedSnapshots) {
    await assertPathSnapshotUnchanged(resolvedRoot, excluded.path, excluded.snapshot);
  }
  const manifest = {
    canonicalization: 'RFC8785',
    digestAlgorithm: 'SHA3-512',
    excludedMutableOutputs: [...EXCLUDED_RELATIVE_PATHS, ...EXCLUDED_RELATIVE_PREFIXES.map((prefix) => `${prefix}**`)],
    files,
    format: BUNDLE_FORMAT,
    preimageProfile: PREIMAGE_PROFILE,
  };
  const digestValue = digestHex(canonicalizeJsonToBytes(manifest));
  const result = {
    manifest,
    reviewRevision: {
      digestAlgorithm: 'SHA3-512',
      digestValue,
      preimageProfile: PREIMAGE_PROFILE,
      sourceKind: 'private-content-addressed-review-bundle',
    },
    totalBytes,
  };
  if (fileBytesByPath) result.fileBytesByPath = fileBytesByPath;
  return result;
}

export async function verifyRecordedV3PrivateReviewBundle({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const rootSnapshot = await snapshotContainedPath(resolvedRoot, resolvedRoot, 'directory', '.');
  const bundle = await buildV3PrivateReviewBundle({ rootDir: resolvedRoot });
  const ledgerPath = resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json');
  const ledgerBytes = await readBoundedV3ReviewFile(
    ledgerPath,
    MAX_FILE_BYTES,
    'docs/schema/v3/registry/review-dispositions.json',
    { rootDir: resolvedRoot },
  );
  await assertPathSnapshotUnchanged(resolvedRoot, resolvedRoot, rootSnapshot);
  const ledger = parseJsonBytesStrict(
    ledgerBytes,
    { source: 'docs/schema/v3/registry/review-dispositions.json', maxBytes: MAX_FILE_BYTES, maxDepth: 256 },
  );
  const recordedBytes = Buffer.from(canonicalizeJsonToBytes(ledger.reviewRevision));
  const computedBytes = Buffer.from(canonicalizeJsonToBytes(bundle.reviewRevision));
  if (!recordedBytes.equals(computedBytes)) {
    throw new Error(`recorded private review revision does not match current bundle ${bundle.reviewRevision.digestValue}`);
  }
  return bundle;
}

export function summarizeV3PrivateReviewBundle(bundle, { verifiedRecorded = false } = {}) {
  if (!bundle?.manifest || !Array.isArray(bundle.manifest.files) || !bundle.reviewRevision) {
    throw new TypeError('private review bundle summary requires a complete bundle result');
  }
  return {
    digestAlgorithm: bundle.reviewRevision.digestAlgorithm,
    digestValue: bundle.reviewRevision.digestValue,
    fileCount: bundle.manifest.files.length,
    preimageProfile: bundle.reviewRevision.preimageProfile,
    sourceKind: bundle.reviewRevision.sourceKind,
    status: verifiedRecorded ? 'recorded-revision-verified' : 'computed-not-accepted',
    totalBytes: bundle.totalBytes,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const allowedArgs = new Set(['--full-manifest', '--verify-recorded']);
  const unknownArgs = args.filter((argument) => !allowedArgs.has(argument));
  if (unknownArgs.length > 0) throw new Error(`unknown argument ${unknownArgs[0]}`);
  const verify = args.includes('--verify-recorded');
  const fullManifest = args.includes('--full-manifest');
  const bundle = verify
    ? await verifyRecordedV3PrivateReviewBundle()
    : await buildV3PrivateReviewBundle();
  const output = fullManifest
    ? bundle
    : summarizeV3PrivateReviewBundle(bundle, { verifiedRecorded: verify });
  console.log(JSON.stringify(output, null, 2));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 private review bundle: FAIL: ${error.message}`);
    process.exit(1);
  });
}
