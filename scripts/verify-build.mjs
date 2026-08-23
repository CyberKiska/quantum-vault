import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';

const BUILD_MANIFEST_FILENAME = 'BUILD.manifest.json';
const MAX_BUILD_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_BUILD_ARTIFACTS = 4096;

function hashHex(bytes, algorithm) {
  return createHash(algorithm).update(bytes).digest('hex');
}

async function hashFile(absolutePath) {
  const sha256 = createHash('sha256');
  const sha3_512 = createHash('sha3-512');
  for await (const chunk of createReadStream(absolutePath)) {
    sha256.update(chunk);
    sha3_512.update(chunk);
  }
  return {
    sha256: sha256.digest('hex'),
    'sha3-512': sha3_512.digest('hex'),
  };
}

async function listFiles(rootDir, relativeDir = '') {
  const entries = await readdir(path.join(rootDir, relativeDir), { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
    const relativePath = relativeDir ? path.join(relativeDir, entry.name) : entry.name;
    if (entry.isSymbolicLink()) throw new Error(`Build contains a symbolic link: ${relativePath}`);
    if (entry.isDirectory()) files.push(...await listFiles(rootDir, relativePath));
    else if (entry.isFile()) files.push(relativePath.split(path.sep).join('/'));
    else throw new Error(`Build contains an unsupported filesystem entry: ${relativePath}`);
  }
  return files;
}

function validateArtifactPath(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.includes('\\') ||
    path.posix.normalize(value) !== value ||
    path.posix.isAbsolute(value) ||
    value === '..' ||
    value.startsWith('../') ||
    value === BUILD_MANIFEST_FILENAME
  ) {
    throw new Error('Build manifest contains an unsafe artifact path');
  }
  return value;
}

export async function verifyBuildDirectory(directory) {
  const rootDir = path.resolve(directory);
  const rootStat = await lstat(rootDir);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error('Build verification target must be a real directory');
  }

  const manifestPath = path.join(rootDir, BUILD_MANIFEST_FILENAME);
  const manifestStat = await lstat(manifestPath);
  if (
    !manifestStat.isFile() ||
    manifestStat.isSymbolicLink() ||
    manifestStat.size > MAX_BUILD_MANIFEST_BYTES
  ) {
    throw new Error('Build manifest must be a bounded regular file');
  }
  const manifestBytes = await readFile(manifestPath);
  const manifest = parseJsonBytesStrict(manifestBytes, {
    source: manifestPath,
    maxBytes: MAX_BUILD_MANIFEST_BYTES,
  });
  if (
    manifest?.type !== 'quantum-vault-build-manifest/v1' ||
    manifest?.version !== 1 ||
    !Array.isArray(manifest.artifacts) ||
    manifest.artifacts.length === 0 ||
    manifest.artifacts.length > MAX_BUILD_ARTIFACTS
  ) {
    throw new Error('Build manifest has an unsupported shape');
  }

  const expectedPaths = new Set();
  for (const artifact of manifest.artifacts) {
    const relativePath = validateArtifactPath(artifact?.path);
    if (
      !Number.isSafeInteger(artifact?.sizeBytes) ||
      artifact.sizeBytes < 0 ||
      !/^[0-9a-f]{64}$/.test(artifact?.sha256) ||
      !/^[0-9a-f]{128}$/.test(artifact?.['sha3-512'])
    ) {
      throw new Error('Build manifest contains invalid artifact metadata');
    }
    if (expectedPaths.has(relativePath)) throw new Error('Build manifest contains a duplicate artifact path');
    expectedPaths.add(relativePath);

    const absolutePath = path.join(rootDir, ...relativePath.split('/'));
    const artifactStat = await lstat(absolutePath);
    if (!artifactStat.isFile() || artifactStat.isSymbolicLink()) {
      throw new Error(`Build artifact is not a regular file: ${relativePath}`);
    }
    const digests = await hashFile(absolutePath);
    if (
      artifactStat.size !== artifact.sizeBytes ||
      digests.sha256 !== artifact.sha256 ||
      digests['sha3-512'] !== artifact['sha3-512']
    ) {
      throw new Error(`Build artifact verification failed: ${relativePath}`);
    }
  }

  const actualPaths = await listFiles(rootDir);
  const unmanifested = actualPaths.filter((filePath) => (
    filePath !== BUILD_MANIFEST_FILENAME && !expectedPaths.has(filePath)
  ));
  const missing = [...expectedPaths].filter((filePath) => !actualPaths.includes(filePath));
  if (unmanifested.length > 0 || missing.length > 0) {
    throw new Error('Build directory does not exactly match its manifest');
  }

  return Object.freeze({
    artifactCount: manifest.artifacts.length,
    manifestSha256: hashHex(manifestBytes, 'sha256'),
  });
}

async function main() {
  if (process.argv.length > 3) throw new Error('Usage: node verify-build.mjs [build-directory]');
  const directory = process.argv[2] || path.dirname(fileURLToPath(import.meta.url));
  const result = await verifyBuildDirectory(directory);
  console.log(`Verified ${result.artifactCount} build artifacts.`);
  console.log(`BUILD.manifest.json SHA-256: ${result.manifestSha256}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(error?.message || error);
    process.exit(1);
  });
}
