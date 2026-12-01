import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import {
  runV3DigestBoundaryCheck,
  validateV3DigestBoundaryRegistry,
} from '../../scripts/verify-digest-boundary.mjs';

const REGISTRY_PATH = 'docs/schema/v3/registry/digest-boundaries.json';

async function loadRegistry() {
  return JSON.parse(await readFile(REGISTRY_PATH, 'utf8'));
}

async function withDigestBoundaryTree(callback) {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-digest-boundary-'));
  try {
    const registry = await loadRegistry();
    const copied = new Set();
    for (const path of [REGISTRY_PATH, ...registry.scan.roots, ...registry.rules.map((rule) => rule.path)]) {
      if ([...copied].some((parent) => path === parent || path.startsWith(`${parent}/`))) continue;
      const target = resolve(root, path);
      await mkdir(dirname(target), { recursive: true });
      await cp(resolve(path), target, { force: false, recursive: true });
      copied.add(path);
    }
    return await callback(root);
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

test('digest boundary registry closes every implementation surface without enabling creation', async () => {
  const report = await runV3DigestBoundaryCheck();
  assert.deepEqual(report, {
    enabledCreationDigests: 0,
    fileCount: 75,
    format: 'quantum-vault-v3-digest-boundary-registry/v1',
    registeredClasses: 12,
    registeredSurfaces: 4,
    status: 'valid-proposed-disabled',
  });
});

test('a retired digest implementation cannot return outside the scanned V3 tree', async () => {
  await withDigestBoundaryTree(async (root) => {
    for (const file of ['scripts/build.mjs', 'scripts/verify-build.mjs',
      'src/core/crypto/auth/opentimestamps.js', 'src/core/crypto/auth/stellar-sig.js']) {
      const p = resolve(root, file);
      await mkdir(dirname(p), { recursive: true });
      await writeFile(p, '');
      await assert.rejects(runV3DigestBoundaryCheck({ root }), /retired digest surface is present/);
      await rm(p);
    }
  });
});

test('digest boundary permits labels and negative-vector text but rejects planted implementations', async () => {
  await withDigestBoundaryTree(async (root) => {
    const plantedPath = resolve(root, 'src/core/crypto/v3/planted-digest.js');
    await writeFile(plantedPath, [
      "export const labels = ['SHA-256', 'SHA3-256', 'SHA3-512'];",
      "export const negativeImportText = \"from '@noble/hashes/sha3.js'\";",
      '',
    ].join('\n'));
    const labelsOnly = await runV3DigestBoundaryCheck({ root });
    assert.equal(labelsOnly.enabledCreationDigests, 0);

    await writeFile(plantedPath, [
      "import { createHash } from 'node:crypto';",
      "export const unauthorized = (bytes) => createHash('sha256').update(bytes).digest();",
      '',
    ].join('\n'));
    await assert.rejects(
      () => runV3DigestBoundaryCheck({ root }),
      /unregistered implementation surface/,
    );

    await writeFile(plantedPath, [
      'export function unauthorized(cryptoModule, algorithm, bytes) {',
      '  return cryptoModule.createHash(algorithm).update(bytes).digest();',
      '}',
      '',
    ].join('\n'));
    await assert.rejects(
      () => runV3DigestBoundaryCheck({ root }),
      /unregistered implementation surface/,
    );
  });
});

test('digest boundary rejects wildcard, status, ordering, and occurrence-count registry drift', async () => {
  const registry = await loadRegistry();
  for (const mutate of [
    (value) => { value.status = 'accepted'; },
    (value) => { value.scan.roots[0] = 'src/core/crypto/v3/**'; },
    (value) => { value.classes.reverse(); },
    (value) => { value.rules[0].expectedOccurrences = 0; },
    (value) => { value.rules.push(structuredClone(value.rules[0])); },
  ]) {
    const value = structuredClone(registry);
    mutate(value);
    assert.throws(() => validateV3DigestBoundaryRegistry(value));
  }
});
