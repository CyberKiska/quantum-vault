import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { buildProject } from './build.mjs';
import { verifyBuildDirectory } from './verify-build.mjs';

const REPRODUCIBLE_TIMESTAMP = '2000-01-01T00:00:00.000Z';

async function listFiles(directory, relativeDir = '') {
  const entries = await readdir(path.join(directory, relativeDir), { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
    const relativePath = relativeDir ? path.join(relativeDir, entry.name) : entry.name;
    if (entry.isDirectory()) files.push(...await listFiles(directory, relativePath));
    else if (entry.isFile()) files.push(relativePath);
    else throw new Error(`Reproducible build emitted an unsupported entry: ${relativePath}`);
  }
  return files;
}

async function assertDirectoriesEqual(leftDir, rightDir) {
  const [leftFiles, rightFiles] = await Promise.all([listFiles(leftDir), listFiles(rightDir)]);
  if (JSON.stringify(leftFiles) !== JSON.stringify(rightFiles)) {
    throw new Error('Reproducible build emitted different file sets');
  }
  for (const relativePath of leftFiles) {
    const [leftBytes, rightBytes] = await Promise.all([
      readFile(path.join(leftDir, relativePath)),
      readFile(path.join(rightDir, relativePath)),
    ]);
    if (!leftBytes.equals(rightBytes)) {
      throw new Error(`Reproducible build mismatch: ${relativePath.split(path.sep).join('/')}`);
    }
  }
  return leftFiles.length;
}

const tempRoot = await mkdtemp(path.join(tmpdir(), 'quantum-vault-repro-'));
try {
  const buildTimestamp = process.env.BUILD_TIMESTAMP || REPRODUCIBLE_TIMESTAMP;
  const buildCommand = 'npm run release:repro';
  const firstDir = path.join(tempRoot, 'first');
  const secondDir = path.join(tempRoot, 'second');
  await buildProject({ distDir: firstDir, buildTimestamp, buildCommand });
  await buildProject({ distDir: secondDir, buildTimestamp, buildCommand });
  await Promise.all([verifyBuildDirectory(firstDir), verifyBuildDirectory(secondDir)]);
  const fileCount = await assertDirectoriesEqual(firstDir, secondDir);
  console.log(`Reproducible build verified: ${fileCount} byte-identical files.`);
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
