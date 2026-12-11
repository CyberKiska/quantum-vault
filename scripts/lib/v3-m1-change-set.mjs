import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { captureV3SuccessorGitTrees } from '../capture-v3-groundwork-baseline.mjs';
import { readBoundedV3ReviewFile } from '../build-v3-private-review-bundle.mjs';

function digest(value) {
  return createHash('sha3-512').update(canonical(value)).digest('hex');
}

export async function describeChangeSet(root, repository, taskId, predecessor, successor) {
  if (!['quantum-vault', 'qv-rs'].includes(repository) || !/^[A-Z][A-Za-z0-9.-]{0,63}$/.test(taskId)) {
    throw new Error('invalid repository or task identifier');
  }
  const [before, after] = await captureV3SuccessorGitTrees(root, predecessor, successor);
  const byPath = manifest => new Map(manifest.files.map(record => [record.path, record]));
  const oldFiles = byPath(before);
  const newFiles = byPath(after);
  const changedPaths = [...new Set([...oldFiles.keys(), ...newFiles.keys()])].sort()
    .filter(path => !isDeepStrictEqual(oldFiles.get(path), newFiles.get(path)));
  if (!changedPaths.length) throw new Error('empty milestone change set');
  return {
    format: 'quantum-vault-v3-proposed-change-set/v1',
    repository, taskId, predecessor, successor, changedPaths,
    predecessorProtectedTreeSha3_512: digest(before),
    successorProtectedTreeSha3_512: digest(after),
  };
}

export async function verifyProposedChangeSet(expectedBytes, ...args) {
  const actual = Buffer.from(canonical(await describeChangeSet(...args)));
  if (!actual.equals(expectedBytes)) throw new Error('proposal differs from recomputed change set');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [mode, root, repository, task, before, after, path, ...extra] = process.argv.slice(2);
  if (extra.length || !after || !(mode === 'describe' && !path || mode === 'verify' && path)) {
    throw new Error('expected describe ROOT REPOSITORY TASK BEFORE AFTER or verify with an additional proposal path');
  }
  const args = [resolve(root), repository, task, before, after];
  if (mode === 'describe') process.stdout.write(canonical(await describeChangeSet(...args)));
  else {
    await verifyProposedChangeSet(await readBoundedV3ReviewFile(resolve(path), 8 * 1024 * 1024, 'change set'), ...args);
    console.log('exact proposed change set verified');
  }
}
