import assert from 'node:assert/strict';
import { execFile as execFileCallback } from 'node:child_process';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { chmod, mkdtemp, mkdir, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  captureV3CandidateGitRevision,
  captureV3ExploratoryIntakeTree,
  captureV3GroundworkBaseline,
  verifyV3GroundworkBaselineHistoryAgainstRepository,
  verifyV3GroundworkBaselineSourceAgainstRepository,
  writeV3GroundworkBaselineRecord,
} from '../../scripts/capture-v3-groundwork-baseline.mjs';
import { assertExploratoryIntakePhase, readPinnedIntakeManifest } from '../../scripts/verify-v3-candidate-intake.mjs';
import {
  V3_GROUNDWORK_BASELINE_MAX_FILE_BYTES,
  buildV3GroundworkBaselineRecord,
  buildV3GroundworkProtectedTree,
  buildV3ReviewProtectedTree,
  compareV3ProtectedTrees,
  serializeV3GroundworkBaselineRecord,
  verifyV3GroundworkBaselineAgainstCurrent,
  verifyV3GroundworkBaselineRecord,
} from '../../scripts/lib/v3-groundwork-baseline.mjs';

import {
  V3_GROUNDWORK_PROTECTED_PATHS,
  V3_M1_IMPLEMENTATION_ROOTS,
  V3_REVIEW_PHASE_CLAIM_LIMITS,
  V3_REVIEW_PHASE_FORMAT,
} from '../../scripts/lib/v3-phase.mjs';

const EMPTY_SHA3_512 = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';
const execFile = promisify(execFileCallback);

test('only the exploratory inventory records missing cutover roots', async (t) => {
  const rootDir = await mkdtemp(join(tmpdir(), 'qv-protected-removals-'));
  t.after(() => rm(rootDir, { recursive: true, force: true }));
  const paths = ['bin', 'index.html', 'package.json', 'public', 'style.css'];
  await writeFile(join(rootDir, 'package.json'), '{}');
  const options = { rootDir, paths };
  const inventory = await buildV3ReviewProtectedTree(options, 'm1-exploratory');
  assert.deepEqual(inventory.removed, ['bin', 'index.html', 'public', 'style.css']);
  assert.deepEqual(inventory.files.map(file => file.path), ['package.json']);
  await assert.rejects(buildV3GroundworkProtectedTree(options), { code: 'ENOENT' });
  for (const phase of ['g0-groundwork', 'g0-review', 'm1-implementation']) {
    await assert.rejects(buildV3ReviewProtectedTree(options, phase), { code: 'ENOENT' });
  }
  await assert.rejects(buildV3ReviewProtectedTree({ rootDir, paths: ['src'] }, 'm1-exploratory'), { code: 'ENOENT' });
  await assert.rejects(buildV3ReviewProtectedTree({
    ...options, testing: { beforeFinalRevalidation: () => writeFile(join(rootDir, 'style.css'), '') },
  }, 'm1-exploratory'), /reappeared/);
  await symlink('missing', join(rootDir, 'bin'));
  await assert.rejects(buildV3ReviewProtectedTree(options, 'm1-exploratory'), /symbolic link/);
});

async function fixtureRoot() {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-baseline-'));
  await mkdir(join(root, 'scripts'));
  await mkdir(join(root, 'src'));
  await writeFile(join(root, 'scripts', 'verify.mjs'), 'export const verified = true;\n');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 1;\n');
  return root;
}

async function git(root, ...args) {
  return execFile('git', args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
    windowsHide: true,
  });
}

async function gitFixtureRoot() {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-baseline-git-'));
  await mkdir(join(root, 'docs', 'schema', 'v3', 'registry'), { recursive: true });
  for (const directory of ['.github/workflows', 'bin', 'public', 'scripts', 'src', 'tests']) {
    await mkdir(join(root, directory), { recursive: true });
  }
  await writeFile(join(root, 'docs', 'schema', 'v3', 'registry', 'review-phase.json'), `${JSON.stringify({
    claimLimits: [...V3_REVIEW_PHASE_CLAIM_LIMITS],
    format: V3_REVIEW_PHASE_FORMAT,
    groundworkBaselineRef: {
      digestAlgorithm: 'SHA3-512',
      digestValue: '0'.repeat(128),
      preimageProfile: 'QV-G0-CODE-BASELINE-JCS-v2',
    },
    groundworkProtectedPaths: [...V3_GROUNDWORK_PROTECTED_PATHS],
    m1ImplementationRoots: [...V3_M1_IMPLEMENTATION_ROOTS],
    phase: 'g0-groundwork',
  }, null, 2)}\n`);
  for (const file of [
    '.gitattributes', '.gitignore', '.nvmrc', 'index.html', 'package-lock.json',
    'package.json', 'playwright.config.mjs', 'style.css',
  ]) await writeFile(join(root, file), file === '.gitignore' ? '# fixture\n' : `${file}\n`);
  await writeFile(join(root, '.github', 'workflows', 'ci.yml'), 'name: fixture\n');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 1;\n');
  await writeFile(join(root, 'unprotected.txt'), 'initial\n');
  await git(root, 'init', '--quiet');
  await git(root, 'config', 'user.email', 'baseline-test@example.invalid');
  await git(root, 'config', 'user.name', 'Baseline Test');
  await git(root, 'config', 'commit.gpgsign', 'false');
  await git(root, 'add', '--all');
  await git(root, 'commit', '--quiet', '-m', 'initial');
  return root;
}

async function replacementCommitForUnprotectedTree(root) {
  const originalCommit = (await git(root, 'rev-parse', 'HEAD')).stdout.trim();
  await writeFile(join(root, 'unprotected.txt'), 'replacement tree\n');
  await git(root, 'add', 'unprotected.txt');
  const replacementTree = (await git(root, 'write-tree')).stdout.trim();
  const replacementCommit = (await git(
    root,
    'commit-tree',
    replacementTree,
    '-p',
    originalCommit,
    '-m',
    'replacement',
  )).stdout.trim();
  await git(root, 'restore', '--source=HEAD', '--staged', '--worktree', '--', 'unprotected.txt');
  return { originalCommit, replacementCommit };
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

test('candidate intake anchors local review sources to the clean candidate commit', async (t) => {
  const root = await gitFixtureRoot();
  t.after(() => rm(root, { recursive: true, force: true }));
  const dispositionPath = 'docs/schema/v3/registry/review-dispositions.json';
  const committedBytes = Buffer.from('{"synthetic":true}\n');
  await writeFile(join(root, dispositionPath), committedBytes);
  await git(root, 'add', dispositionPath);
  await git(root, 'commit', '--quiet', '-m', 'Add a synthetic disposition fixture');
  const dispositionFile = (bytes) => ({
    byteLength: bytes.length, path: dispositionPath, sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  });
  const pinnedDisposition = dispositionFile(committedBytes);
  const head = (await git(root, 'rev-parse', 'HEAD')).stdout.trim();
  const { gitCommit, gitTree } = await captureV3CandidateGitRevision(root, head);
  assert.equal(gitCommit, head);
  const bytes = await readFile(join(root, 'unprotected.txt'));
  const publicFile = {
    byteLength: bytes.length, path: 'unprotected.txt', sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  };
  const tree = await captureV3ExploratoryIntakeTree(root, gitTree, [publicFile], pinnedDisposition);
  assert.equal(tree.format, 'quantum-vault-v3-exploratory-protected-tree/v1');
  await assert.rejects(captureV3ExploratoryIntakeTree(root, gitTree, [{ ...publicFile, sha3_512: '0'.repeat(128) }], pinnedDisposition),
    /public review inputs differ/);
  await git(root, 'update-index', '--assume-unchanged', dispositionPath);
  await writeFile(join(root, dispositionPath), '{"synthetic":true}  ');
  await captureV3CandidateGitRevision(root, head);
  const observedDisposition = dispositionFile(await readFile(join(root, dispositionPath)));
  await writeFile(join(root, dispositionPath), committedBytes);
  await assert.rejects(captureV3ExploratoryIntakeTree(root, gitTree, [publicFile], observedDisposition),
    /public review inputs differ/);
  await writeFile(join(root, 'src/core.js'), 'changed protected bytes');
  await assert.rejects(captureV3CandidateGitRevision(root, head), /pending changes/);
  await assert.rejects(captureV3ExploratoryIntakeTree(root, gitTree, [publicFile], pinnedDisposition), /protected files differ/);
});

test('candidate intake requires a verified packet-bound exploratory phase', () => {
  const phase = { status: 'verified-packet-live-non-review-phase', phaseRecord: { phase: 'm1-exploratory' } };
  assert.doesNotThrow(() => assertExploratoryIntakePhase(phase, 'blocked'));
  for (const status of ['invalid-closed-phase-record', 'packet-live-phase-divergence',
    'packet-missing-phase-baseline-record', 'packet-external-baseline-divergence', 'live-directory-diagnostic']) {
    assert.throws(() => assertExploratoryIntakePhase({ ...phase, status }, 'blocked'));
  }
  assert.throws(() => assertExploratoryIntakePhase({ ...phase, phaseRecord: { phase: 'g0-review' } }, 'blocked'));
  assert.throws(() => assertExploratoryIntakePhase(phase, 'ready'));
});

test('intake manifest pin covers exact bounded bytes and rejects linked input', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-intake-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const path = join(root, 'intake.json');
  const bytes = Buffer.from('{"synthetic":true}');
  const digest = createHash('sha3-512').update(bytes).digest('hex');
  await writeFile(path, bytes);
  assert.deepEqual(await readPinnedIntakeManifest(path, digest), bytes);
  await symlink(path, join(root, 'linked'));
  await assert.rejects(readPinnedIntakeManifest(join(root, 'linked'), digest), /real file/);
  await writeFile(path, Buffer.concat([bytes, Buffer.from('\n')]));
  await assert.rejects(readPinnedIntakeManifest(path, digest), /digest mismatch/);
  await writeFile(path, Buffer.alloc(64 * 1024 + 1));
  await assert.rejects(readPinnedIntakeManifest(path, digest), /exceeds/);
});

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

test('groundwork baseline bounds directory iteration before retaining excess entries', async () => {
  const root = await fixtureRoot();
  await writeFile(join(root, 'src', 'second.js'), 'export const second = true;\n');
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({
      rootDir: root,
      paths: ['src'],
      testing: { entryLimit: 1 },
    }),
    /traversal exceeds its entry limit/,
  );
});

test('groundwork baseline rejects file and directory replacement after all file reads', async () => {
  const fileRoot = await fixtureRoot();
  await writeFile(join(fileRoot, 'replacement-core.js'), 'export const core = 2;\n');
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({
      rootDir: fileRoot,
      paths: ['src'],
      testing: {
        beforeFinalRevalidation: async () => {
          await rename(join(fileRoot, 'replacement-core.js'), join(fileRoot, 'src', 'core.js'));
        },
      },
    }),
    /file changed after capture: src\/core\.js/,
  );

  const directoryRoot = await fixtureRoot();
  await mkdir(join(directoryRoot, 'src', 'empty'));
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({
      rootDir: directoryRoot,
      paths: ['src'],
      testing: {
        beforeFinalRevalidation: async () => {
          await rename(join(directoryRoot, 'src', 'empty'), join(directoryRoot, 'src', 'replaced-empty'));
          await mkdir(join(directoryRoot, 'src', 'empty'));
        },
      },
    }),
    /directory changed during capture: src/,
  );
});

test('groundwork baseline rejects intermediate symlinks and lexical component escape', async () => {
  const root = await fixtureRoot();
  const outside = await mkdtemp(join(tmpdir(), 'qv-v3-baseline-outside-'));
  await writeFile(join(outside, 'escaped.js'), 'export const escaped = true;\n');
  await symlink(outside, join(root, 'src', 'outside'));
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({ rootDir: root, paths: ['src/outside/escaped.js'] }),
    /path components must not be symbolic links/,
  );
  await assert.rejects(
    () => buildV3GroundworkProtectedTree({ rootDir: root, paths: ['src/../scripts/verify.mjs'] }),
    /unsafe path segment/,
  );
});

test('capture rejects protected-status and Git HEAD/tree drift after filesystem capture', async () => {
  const statusRoot = await gitFixtureRoot();
  await assert.rejects(
    () => captureV3GroundworkBaseline({
      rootDir: statusRoot,
      testing: {
        afterProtectedTreeCapture: async () => {
          await writeFile(join(statusRoot, 'src', 'core.js'), 'export const core = 2;\n');
        },
      },
    }),
    /protected groundwork paths or review-phase control are not clean after capture/,
  );

  const headRoot = await gitFixtureRoot();
  await assert.rejects(
    () => captureV3GroundworkBaseline({
      rootDir: headRoot,
      testing: {
        afterProtectedTreeCapture: async () => {
          await writeFile(join(headRoot, 'unprotected.txt'), 'changed\n');
          await git(headRoot, 'add', 'unprotected.txt');
          await git(headRoot, 'commit', '--quiet', '-m', 'drift');
        },
      },
    }),
    /Git HEAD changed during groundwork baseline capture/,
  );

  const treeRoot = await gitFixtureRoot();
  const { originalCommit, replacementCommit } = await replacementCommitForUnprotectedTree(treeRoot);
  await assert.rejects(
    () => captureV3GroundworkBaseline({
      rootDir: treeRoot,
      testing: {
        afterProtectedTreeCapture: async () => {
          await git(treeRoot, 'replace', originalCommit, replacementCommit);
        },
      },
    }),
    /Git replacement refs are forbidden after capture/,
  );

  const preexistingReplacementRoot = await gitFixtureRoot();
  const preexisting = await replacementCommitForUnprotectedTree(preexistingReplacementRoot);
  await git(
    preexistingReplacementRoot,
    'replace',
    preexisting.originalCommit,
    preexisting.replacementCommit,
  );
  await assert.rejects(
    () => captureV3GroundworkBaseline({ rootDir: preexistingReplacementRoot }),
    /Git replacement refs are forbidden before capture/,
  );
});

test('capture derives protected roots from pinned Git and rejects a dirty live phase control', async () => {
  const root = await gitFixtureRoot();
  await writeFile(join(root, 'docs', 'schema', 'v3', 'registry', 'review-phase.json'), `${JSON.stringify({
    format: 'quantum-vault-v3-review-phase/v1',
    groundworkProtectedPaths: ['unprotected.txt'],
  }, null, 2)}\n`);
  await assert.rejects(
    () => captureV3GroundworkBaseline({ rootDir: root }),
    /review-phase control are not clean before capture/,
  );
});

test('capture compares live bytes with pinned Git despite ignored and index-hidden changes', async () => {
  const ignoredRoot = await gitFixtureRoot();
  await writeFile(join(ignoredRoot, '.git', 'info', 'exclude'), 'src/ignored.js\n');
  await writeFile(join(ignoredRoot, 'src', 'ignored.js'), 'export const ignored = true;\n');
  await assert.rejects(
    () => captureV3GroundworkBaseline({ rootDir: ignoredRoot }),
    /live protected groundwork tree differs from pinned Git tree: .*added=src\/ignored\.js/,
  );

  for (const flag of ['--assume-unchanged', '--skip-worktree']) {
    const root = await gitFixtureRoot();
    await git(root, 'update-index', flag, 'src/core.js');
    await writeFile(join(root, 'src', 'core.js'), 'export const core = 2;\n');
    await assert.rejects(
      () => captureV3GroundworkBaseline({ rootDir: root }),
      /live protected groundwork tree differs from pinned Git tree: .*changed=src\/core\.js/,
    );
  }

  for (const flag of ['--assume-unchanged', '--skip-worktree']) {
    const root = await gitFixtureRoot();
    await git(root, 'update-index', flag, 'src/core.js');
    await assert.rejects(
      () => captureV3GroundworkBaseline({
        rootDir: root,
        testing: {
          afterProtectedTreeCapture: async () => {
            await writeFile(join(root, 'src', 'core.js'), 'export const core = 2;\n');
          },
        },
      }),
      /final live protected groundwork tree differs from pinned Git tree: .*changed=src\/core\.js/,
    );
  }

  const modeRoot = await gitFixtureRoot();
  await git(modeRoot, 'config', 'core.filemode', 'false');
  await chmod(join(modeRoot, 'src', 'core.js'), 0o755);
  await assert.rejects(
    () => captureV3GroundworkBaseline({ rootDir: modeRoot }),
    /live protected groundwork tree differs from pinned Git tree: .*changed=src\/core\.js/,
  );
});

test('baseline-source verification reconstructs the protected manifest from its ancestor Git tree', async () => {
  const root = await gitFixtureRoot();
  const record = await captureV3GroundworkBaseline({ rootDir: root });
  const mutableRecord = structuredClone(record);
  const pendingVerification = verifyV3GroundworkBaselineSourceAgainstRepository({
    rootDir: root,
    record: mutableRecord,
  });
  mutableRecord.subject.source.gitCommit = '9'.repeat(40);
  mutableRecord.digestValue = '8'.repeat(128);
  const report = await pendingVerification;
  assert.equal(report.sourceGitCommit, record.subject.source.gitCommit);
  assert.equal(report.sourceGitTree, record.subject.source.gitTree);
  assert.equal(report.currentGitCommit, record.subject.source.gitCommit);

  const forgedManifest = structuredClone(record.subject.manifest);
  forgedManifest.files[0].sha3_512 = '9'.repeat(128);
  const forgedRecord = buildV3GroundworkBaselineRecord({
    manifest: forgedManifest,
    source: record.subject.source,
  });
  await assert.rejects(
    () => verifyV3GroundworkBaselineSourceAgainstRepository({ rootDir: root, record: forgedRecord }),
    /groundwork baseline source manifest differs from pinned Git tree: .*changed=/,
  );
});

test('baseline-source verification rejects committed protected drift hidden by live bytes', async () => {
  const root = await gitFixtureRoot();
  const record = await captureV3GroundworkBaseline({ rootDir: root });
  await writeFile(join(root, 'src', 'core.js'), 'export const core = "changed in HEAD";\n');
  await git(root, 'add', 'src/core.js');
  await git(root, 'commit', '--quiet', '-m', 'change protected source');
  await git(root, 'update-index', '--assume-unchanged', 'src/core.js');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 1;\n');
  await assert.rejects(
    () => verifyV3GroundworkBaselineSourceAgainstRepository({ rootDir: root, record }),
    /current Git HEAD protected manifest differs from pinned Git tree: .*changed=src\/core\.js/,
  );
});

test('historical baseline verification permits exploratory protected drift while preserving source ancestry and fixity', async () => {
  const root = await gitFixtureRoot();
  const record = await captureV3GroundworkBaseline({ rootDir: root });
  await writeFile(join(root, 'src', 'core.js'), 'export const core = "exploratory HEAD";\n');
  await git(root, 'add', 'src/core.js');
  await git(root, 'commit', '--quiet', '-m', 'exploratory protected change');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = "exploratory working tree";\n');
  const report = await verifyV3GroundworkBaselineHistoryAgainstRepository({ rootDir: root, record });
  assert.equal(report.sourceGitCommit, record.subject.source.gitCommit);
  assert.notEqual(report.currentGitCommit, report.sourceGitCommit);
});

test('baseline-source verification rejects staged protected drift even when live bytes match HEAD', async () => {
  const root = await gitFixtureRoot();
  const record = await captureV3GroundworkBaseline({ rootDir: root });
  await writeFile(join(root, 'src', 'core.js'), 'export const core = "staged";\n');
  await git(root, 'add', 'src/core.js');
  await writeFile(join(root, 'src', 'core.js'), 'export const core = 1;\n');
  await assert.rejects(
    () => verifyV3GroundworkBaselineSourceAgainstRepository({ rootDir: root, record }),
    /protected groundwork paths or review-phase control are not clean before baseline-source verification/,
  );
});

test('baseline-source verification rejects a skip-worktree phase substitution', async () => {
  const root = await gitFixtureRoot();
  const record = await captureV3GroundworkBaseline({ rootDir: root });
  const phasePath = join(root, 'docs', 'schema', 'v3', 'registry', 'review-phase.json');
  const phase = JSON.parse(await readFile(phasePath, 'utf8'));
  await git(root, 'update-index', '--skip-worktree', 'docs/schema/v3/registry/review-phase.json');
  phase.phase = 'g0-review';
  await writeFile(phasePath, `${JSON.stringify(phase, null, 2)}\n`);
  await assert.rejects(
    () => verifyV3GroundworkBaselineSourceAgainstRepository({ rootDir: root, record }),
    /current live review-phase control differs from pinned Git tree/,
  );
});

test('record writer rejects symlinked output components and existing-record links', async () => {
  const directoryRoot = await fixtureRoot();
  const directoryManifest = await buildV3GroundworkProtectedTree({
    rootDir: directoryRoot,
    paths: ['scripts', 'src'],
  });
  const directoryRecord = buildV3GroundworkBaselineRecord({
    manifest: directoryManifest,
    source: source(),
  });
  const directoryRegistry = join(directoryRoot, 'docs', 'schema', 'v3', 'registry');
  const outsideDirectory = await mkdtemp(join(tmpdir(), 'qv-v3-baseline-record-outside-'));
  await mkdir(directoryRegistry, { recursive: true });
  await symlink(outsideDirectory, join(directoryRegistry, 'groundwork-baselines'));
  await assert.rejects(
    () => writeV3GroundworkBaselineRecord(directoryRoot, directoryRecord),
    /record directory components must be real directories/,
  );

  const fileRoot = await fixtureRoot();
  const fileManifest = await buildV3GroundworkProtectedTree({
    rootDir: fileRoot,
    paths: ['scripts', 'src'],
  });
  const fileRecord = buildV3GroundworkBaselineRecord({ manifest: fileManifest, source: source() });
  const fileDirectory = join(fileRoot, 'docs', 'schema', 'v3', 'registry', 'groundwork-baselines');
  await mkdir(fileDirectory, { recursive: true });
  const outsideFile = join(outsideDirectory, 'decoy.json');
  await writeFile(outsideFile, 'not a baseline record\n');
  await symlink(outsideFile, join(fileDirectory, `${fileRecord.digestValue}.json`));
  await assert.rejects(
    () => writeV3GroundworkBaselineRecord(fileRoot, fileRecord),
    /existing groundwork baseline record must be a regular non-symlink file/,
  );
});

test('record writer emits canonical bytes and is idempotent across member insertion order', async () => {
  const root = await fixtureRoot();
  const manifest = await buildV3GroundworkProtectedTree({
    rootDir: root,
    paths: ['scripts', 'src'],
  });
  const record = buildV3GroundworkBaselineRecord({ manifest, source: source() });
  const recordSnapshot = structuredClone(record);
  const expectedBytes = Buffer.from(canonicalizeJsonToBytes(recordSnapshot));
  await mkdir(join(root, 'docs', 'schema', 'v3', 'registry'), { recursive: true });
  const pendingWrite = writeV3GroundworkBaselineRecord(root, record);
  record.subject.source.gitCommit = '9'.repeat(40);
  record.digestValue = '8'.repeat(128);
  const path = await pendingWrite;
  const bytes = await readFile(path);
  assert(path.endsWith(`${recordSnapshot.digestValue}.json`));
  assert(bytes.equals(expectedBytes));
  assert(bytes.equals(Buffer.from(serializeV3GroundworkBaselineRecord(recordSnapshot))));
  assert.notEqual(bytes.at(-1), 0x0a);

  const reordered = {
    subject: {
      source: recordSnapshot.subject.source,
      manifest: recordSnapshot.subject.manifest,
    },
    preimageProfile: recordSnapshot.preimageProfile,
    format: recordSnapshot.format,
    digestValue: recordSnapshot.digestValue,
    digestAlgorithm: recordSnapshot.digestAlgorithm,
  };
  assert.equal(await writeV3GroundworkBaselineRecord(root, reordered), path);
  assert((await readFile(path)).equals(bytes));
});

test('record writer preserves a conflicting pre-existing record', async () => {
  const root = await fixtureRoot();
  const manifest = await buildV3GroundworkProtectedTree({
    rootDir: root,
    paths: ['scripts', 'src'],
  });
  const record = buildV3GroundworkBaselineRecord({ manifest, source: source() });
  const directory = join(root, 'docs', 'schema', 'v3', 'registry', 'groundwork-baselines');
  await mkdir(directory, { recursive: true });
  const path = join(directory, `${record.digestValue}.json`);
  const conflicting = Buffer.alloc(serializeV3GroundworkBaselineRecord(record).byteLength, 0x78);
  await writeFile(path, conflicting);
  await assert.rejects(
    () => writeV3GroundworkBaselineRecord(root, record),
    /existing groundwork baseline record differs/,
  );
  assert((await readFile(path)).equals(conflicting));
});
