import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES,
  buildV3GroundworkBaselineRecord,
  buildV3GroundworkProtectedTree,
  compareV3ProtectedTrees,
  verifyV3GroundworkBaselineAgainstCurrent,
  verifyV3GroundworkBaselineRecord,
} from '../../scripts/lib/v3-groundwork-baseline.mjs';

const EMPTY_SHA3_512 = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';

async function fixtureRoot() {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-baseline-'));
  await mkdir(join(root, 'scripts'));
  await mkdir(join(root, 'src'));
  await writeFile(join(root, 'scripts', 'verify.mjs'), 'export const verified = true;\n');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 1;\n');
  return root;
}

function source() {
  return {
    captureMode: 'clean-git-protected-tree',
    gitCommit: '1'.repeat(40),
    gitStatusPorcelainSha3_512: EMPTY_SHA3_512,
    gitTree: '2'.repeat(40),
    protectedPathsClean: true,
  };
}

test('groundwork baseline preserves a complete per-file manifest and source provenance', async () => {
  const root = await fixtureRoot();
  const manifest = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  const record = buildV3GroundworkBaselineRecord({ manifest, source: source() });
  assert.deepEqual(verifyV3GroundworkBaselineRecord(record), {
    digestValue: record.digestValue,
    files: 2,
    totalBytes: manifest.totalBytes,
  });
  assert.equal(verifyV3GroundworkBaselineAgainstCurrent(record, manifest).matchesExactly, true);
});

test('groundwork baseline identifies changed, removed, and newly added paths', async () => {
  const root = await fixtureRoot();
  const expected = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 2;\n');
  await writeFile(join(root, 'src', 'new.js'), 'export const added = true;\n');
  const actual = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  const comparison = compareV3ProtectedTrees(expected, actual, { allowedNewRoots: ['src'] });
  assert.deepEqual(comparison.changed, ['src/core.js']);
  assert.deepEqual(comparison.added, ['src/new.js']);
  assert.deepEqual(comparison.forbiddenAdded, []);
  assert.equal(comparison.matchesAllowedNewOnly, false, 'an allowed new file cannot mask a changed predecessor file');
});

test('M1 comparison permits only genuinely new files beneath explicit roots', async () => {
  const root = await fixtureRoot();
  const expected = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  await mkdir(join(root, 'src', 'core', 'crypto', 'v3'), { recursive: true });
  await writeFile(join(root, 'src', 'core', 'crypto', 'v3', 'reader.js'), 'export const reader = true;\n');
  const actual = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  const allowed = compareV3ProtectedTrees(expected, actual, { allowedNewRoots: ['src/core/crypto/v3'] });
  assert.equal(allowed.matchesAllowedNewOnly, true);
  const forbidden = compareV3ProtectedTrees(expected, actual, { allowedNewRoots: ['scripts/v3'] });
  assert.deepEqual(forbidden.forbiddenAdded, ['src/core/crypto/v3/reader.js']);
  assert.equal(forbidden.matchesAllowedNewOnly, false);
});

test('groundwork baseline digest rejects provenance and manifest mutation', async () => {
  const root = await fixtureRoot();
  const manifest = await buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] });
  const record = buildV3GroundworkBaselineRecord({ manifest, source: source() });
  const provenanceMutation = structuredClone(record);
  provenanceMutation.subject.source.gitCommit = '3'.repeat(40);
  assert.throws(() => verifyV3GroundworkBaselineRecord(provenanceMutation), /record digest mismatch/);
  const manifestMutation = structuredClone(record);
  manifestMutation.subject.manifest.files[0].sha3_512 = '4'.repeat(128);
  assert.throws(() => verifyV3GroundworkBaselineRecord(manifestMutation), /record digest mismatch/);
});

test('groundwork baseline rejects aliases, unsupported entries, and excessive file claims', async () => {
  const root = await fixtureRoot();
  await symlink(join(root, 'src', 'core.js'), join(root, 'src', 'alias.js'));
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({ rootDir: root, paths: ['scripts', 'src'] }),
    /forbids symbolic links/,
  );

  const cleanRoot = await fixtureRoot();
  const manifest = await buildV3GroundworkProtectedTree({ rootDir: cleanRoot, paths: ['scripts', 'src'] });
  const aliasManifest = structuredClone(manifest);
  aliasManifest.files.push({ ...aliasManifest.files[0], path: aliasManifest.files[0].path.toUpperCase() });
  aliasManifest.files.sort((left, right) => left.path < right.path ? -1 : 1);
  aliasManifest.totalBytes += aliasManifest.files[0].byteLength;
  assert.throws(() => buildV3GroundworkBaselineRecord({ manifest: aliasManifest, source: source() }), /case-fold or Unicode alias/);

  const sizeMutation = structuredClone(manifest);
  sizeMutation.files[0].byteLength = V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES + 1;
  assert.throws(() => buildV3GroundworkBaselineRecord({ manifest: sizeMutation, source: source() }), /invalid groundwork baseline byte length/);
});
