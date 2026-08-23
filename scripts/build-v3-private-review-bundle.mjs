import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';

const BUNDLE_FORMAT = 'quantum-vault-v3-private-review-bundle-manifest/v1';
const PREIMAGE_PROFILE = 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1';
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_FILES = 8192;
const MAX_DIRECTORY_DEPTH = 32;
const EXCLUDED_RELATIVE_PATHS = Object.freeze([
  'docs/schema/v3/registry/review-dispositions.json',
]);
const EXCLUDED_RELATIVE_PREFIXES = Object.freeze([
  'docs/internal/rework-v3/approval-evidence/',
]);
const BUNDLED_SCRIPT_PATHS = Object.freeze([
  'scripts/benchmark-v3-resources.mjs',
  'scripts/build-v3-private-review-bundle.mjs',
  'scripts/build.mjs',
  'scripts/cli-selftest.mjs',
  'scripts/corpus-verify.mjs',
  'scripts/dev.mjs',
  'scripts/lib/corpus-families.mjs',
  'scripts/lib/json-schema-lite.mjs',
  'scripts/lib/strict-json.mjs',
  'scripts/lib/v3-phase.mjs',
  'scripts/lib/v3-preimage-kat.mjs',
  'scripts/lib/v3-provider-public-probes.mjs',
  'scripts/lib/v3-resource-measurement-core.mjs',
  'scripts/probe-v3-provider-candidates.mjs',
  'scripts/schema-fixtures.mjs',
  'scripts/selftest.mjs',
  'scripts/serve-dist.mjs',
  'scripts/test-browser.mjs',
  'scripts/verify-build.mjs',
  'scripts/verify-reproducible-build.mjs',
  'scripts/verify-v3-adr-completeness.mjs',
  'scripts/verify-v3-browser-contract.mjs',
  'scripts/verify-v3-construction-gates.mjs',
  'scripts/verify-v3-corpus-manifest.mjs',
  'scripts/verify-v3-decision-dependencies.mjs',
  'scripts/verify-v3-g0-readiness.mjs',
  'scripts/verify-v3-provider-matrix.mjs',
  'scripts/verify-v3-registries.mjs',
  'scripts/verify-v3-release-evidence.mjs',
  'scripts/verify-v3-resource-plan.mjs',
  'scripts/verify-v3-review-dispositions.mjs',
  'scripts/verify-v3-review-state.mjs',
]);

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

export function isExcludedV3PrivateReviewBundlePath(path) {
  return EXCLUDED_RELATIVE_PATHS.includes(path)
    || EXCLUDED_RELATIVE_PREFIXES.some((prefix) => path === prefix.slice(0, -1) || path.startsWith(prefix));
}

async function collectFiles(directory, rootDir, allowedExtensions, out, state, depth = 0) {
  if (depth > MAX_DIRECTORY_DEPTH) throw new Error(`review bundle exceeds directory depth ${MAX_DIRECTORY_DEPTH}`);
  state.visitedEntries += 1;
  if (state.visitedEntries > MAX_FILES * 4) throw new Error('review bundle traversal exceeds its entry limit');
  const directoryInfo = await lstat(directory);
  if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
    throw new Error(`review bundle root must be a real directory: ${toPortablePath(relative(rootDir, directory))}`);
  }
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    state.visitedEntries += 1;
    if (state.visitedEntries > MAX_FILES * 4) throw new Error('review bundle traversal exceeds its entry limit');
    const path = join(directory, entry.name);
    const portablePath = toPortablePath(relative(rootDir, path));
    if (isExcludedV3PrivateReviewBundlePath(portablePath)) continue;
    if (entry.isSymbolicLink()) throw new Error(`review bundle forbids symbolic links: ${toPortablePath(relative(rootDir, path))}`);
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
}

export async function readBoundedV3ReviewFile(path, maxBytes, label) {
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
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

async function assertClosedBundledScriptInventory(rootDir) {
  const actual = [];
  const directories = ['scripts'];
  let visited = 0;
  while (directories.length > 0) {
    const relativeDirectory = directories.shift();
    const entries = await readdir(resolve(rootDir, relativeDirectory), { withFileTypes: true });
    for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
      visited += 1;
      if (visited > BUNDLED_SCRIPT_PATHS.length + 4) throw new Error('review bundle script inventory exceeds its closed limit');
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
  }
  assertSameStringArray(actual.sort(compareText), BUNDLED_SCRIPT_PATHS, 'review bundle script inventory');
}

function assertSameStringArray(actual, expected, label) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${label} differs from its closed security-critical set`);
  }
}

export async function buildV3PrivateReviewBundle({ rootDir, includeFileBytes = false } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  await assertClosedBundledScriptInventory(resolvedRoot);
  const paths = [];
  const traversalState = { visitedEntries: 0 };
  await collectFiles(resolve(resolvedRoot, 'docs/internal/rework-v3'), resolvedRoot, new Set(['.json', '.md']), paths, traversalState);
  await collectFiles(resolve(resolvedRoot, 'docs/schema/v3'), resolvedRoot, new Set(['.json', '.md']), paths, traversalState);
  await collectFiles(resolve(resolvedRoot, 'docs/schema/corpus/v3'), resolvedRoot, new Set(['.json', '.md']), paths, traversalState);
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
    resolve(resolvedRoot, 'src/core/crypto/manifest/jcs.js'),
    resolve(resolvedRoot, 'src/core/crypto/manifest/strict-json.js'),
  );

  const excluded = new Set(EXCLUDED_RELATIVE_PATHS);
  const relativePaths = [...new Set(paths.map((path) => toPortablePath(relative(resolvedRoot, path))))]
    .filter((path) => !excluded.has(path) && !isExcludedV3PrivateReviewBundlePath(path))
    .sort(compareText);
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
  const bundle = await buildV3PrivateReviewBundle({ rootDir: resolvedRoot });
  const ledgerPath = resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json');
  const ledger = parseJsonBytesStrict(
    await readBoundedV3ReviewFile(ledgerPath, MAX_FILE_BYTES, 'docs/schema/v3/registry/review-dispositions.json'),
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
