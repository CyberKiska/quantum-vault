import { readdir } from 'node:fs/promises';
import { extname, join } from 'node:path';

export const BINARY_CORPUS_FAMILIES = Object.freeze(['ots', 'pqpk', 'qcont', 'qsig']);
export const MANIFEST_CORPUS_FAMILIES = Object.freeze(['v3']);

const REGISTERED_CORPUS_FAMILIES = Object.freeze([
  ...BINARY_CORPUS_FAMILIES,
  ...MANIFEST_CORPUS_FAMILIES,
].sort());

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

async function listJsonFiles(directory) {
  const files = [];
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const fullPath = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...await listJsonFiles(fullPath));
    } else if (entry.isFile() && extname(entry.name) === '.json') {
      files.push(fullPath);
    }
  }
  return files;
}

export async function verifyCorpusFamilyRegistry(corpusDirectory) {
  const entries = await readdir(corpusDirectory, { withFileTypes: true });
  const actualFamilies = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort(compareText);
  if (JSON.stringify(actualFamilies) !== JSON.stringify(REGISTERED_CORPUS_FAMILIES)) {
    throw new Error(`corpus family registry mismatch: registered=${REGISTERED_CORPUS_FAMILIES.join(',')}; actual=${actualFamilies.join(',')}`);
  }
  return Object.freeze([...actualFamilies]);
}

export async function listRegisteredBinaryCorpusFiles(corpusDirectory) {
  await verifyCorpusFamilyRegistry(corpusDirectory);
  const files = [];
  for (const family of BINARY_CORPUS_FAMILIES) {
    files.push(...await listJsonFiles(join(corpusDirectory, family)));
  }
  return files;
}
