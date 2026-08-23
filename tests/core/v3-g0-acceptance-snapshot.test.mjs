import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile as execFileCallback } from 'node:child_process';
import test from 'node:test';
import { mkdir, mkdtemp, rename, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { captureV3GroundworkBaseline } from '../../scripts/capture-v3-groundwork-baseline.mjs';
import {
  V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT,
  V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
  V3_G0_M1_IMPLEMENTATION_ROOTS,
  assertV3G0AcceptanceSnapshotEqual,
  captureV3G0AcceptanceSnapshot,
  verifyV3G0AcceptanceSnapshot,
} from '../../scripts/lib/v3-g0-acceptance-snapshot.mjs';
import {
  V3_GROUNDWORK_PROTECTED_PATHS,
  V3_M1_IMPLEMENTATION_ROOTS,
  V3_REVIEW_PHASE_CLAIM_LIMITS,
  V3_REVIEW_PHASE_FORMAT,
} from '../../scripts/lib/v3-phase.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const execFile = promisify(execFileCallback);

async function git(root, ...args) {
  return execFile('git', args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
    windowsHide: true,
  });
}

async function fixtureRoot({ withRustParent = false } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-g0-acceptance-'));
  await mkdir(join(root, 'docs', 'schema', 'v3', 'registry'), { recursive: true });
  for (const directory of ['.github/workflows', 'bin', 'public', 'scripts', 'src', 'tests']) {
    await mkdir(join(root, directory), { recursive: true });
  }
  if (withRustParent) await mkdir(join(root, 'rust'));
  await writeFile(join(root, 'src', 'core.mjs'), 'export const predecessor = true;\n');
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
  await git(root, 'init', '--quiet');
  await git(root, 'config', 'user.email', 'g0-acceptance-test@example.invalid');
  await git(root, 'config', 'user.name', 'G0 Acceptance Test');
  await git(root, 'config', 'commit.gpgsign', 'false');
  await git(root, 'add', '--all');
  await git(root, 'commit', '--quiet', '-m', 'fixture');
  return root;
}

async function fixtureEvidence(options) {
  const root = await fixtureRoot(options);
  return {
    baseline: await captureV3GroundworkBaseline({ rootDir: root }),
    root,
  };
}

function rehash(snapshot) {
  snapshot.digestValue = createHash('sha3-512')
    .update(canonicalizeJsonToBytes(snapshot.subject))
    .digest('hex');
  return snapshot;
}

test('captures a content-addressed verifier-owned zero-root acceptance state', async () => {
  const { baseline, root } = await fixtureEvidence();
  const snapshot = await captureV3G0AcceptanceSnapshot({
    groundworkBaselineRecord: baseline,
    rootDir: root,
  });
  assert.equal(snapshot.format, V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT);
  assert.equal(snapshot.preimageProfile, V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE);
  assert.deepEqual(snapshot.subject.implementationRoots, V3_G0_M1_IMPLEMENTATION_ROOTS.map((path) => ({ path, state: 'absent' })));
  assert.deepEqual(snapshot.subject.repository, {
    gitCommit: baseline.subject.source.gitCommit,
    gitTree: baseline.subject.source.gitTree,
  });
  assert.equal(snapshot.subject.groundworkBaselineRef.digestValue, baseline.digestValue);
  assert.equal(verifyV3G0AcceptanceSnapshot(snapshot).implementationRootCount, 3);
  assert.equal(assertV3G0AcceptanceSnapshotEqual(snapshot, structuredClone(snapshot)), true);
});

test('allows a pinned protected baseline to predate unrelated commits and binds fresh Git provenance', async () => {
  const { baseline, root } = await fixtureEvidence();
  await writeFile(join(root, 'private-review.md'), 'private disposition evidence\n');
  await git(root, 'add', 'private-review.md');
  await git(root, 'commit', '--quiet', '-m', 'private evidence');
  const currentCommit = (await git(root, 'rev-parse', '--verify', 'HEAD')).stdout.trim();
  assert.notEqual(currentCommit, baseline.subject.source.gitCommit);
  const snapshot = await captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: baseline, rootDir: root });
  assert.equal(snapshot.subject.groundworkBaselineRef.digestValue, baseline.digestValue);
  assert.equal(snapshot.subject.repository.gitCommit, currentCommit);
});

test('rejects caller root injection and structurally valid omitted, hidden, or substituted root claims', async () => {
  const { baseline, root } = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: baseline,
      implementationRoots: [],
      rootDir: root,
    }),
    /options member set mismatch/,
  );
  const snapshot = await captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: baseline, rootDir: root });
  for (const roots of [
    snapshot.subject.implementationRoots.slice(1),
    [...snapshot.subject.implementationRoots, { path: '.hidden-v3', state: 'absent' }],
    snapshot.subject.implementationRoots.map((entry, index) => index === 1 ? { path: 'rust/other-verifier', state: 'absent' } : entry),
  ]) {
    const mutation = structuredClone(snapshot);
    mutation.subject.implementationRoots = roots;
    rehash(mutation);
    assert.throws(() => verifyV3G0AcceptanceSnapshot(mutation), /implementation root (?:count|set) mismatch/);
  }
});

test('rejects an existing implementation root and a symbolic-link parent', async () => {
  const existing = await fixtureEvidence();
  await mkdir(join(existing.root, 'rust', 'qv-verify'), { recursive: true });
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: existing.baseline, rootDir: existing.root }),
    /implementation root must be absent: rust\/qv-verify/,
  );

  const symlinked = await fixtureEvidence();
  const outside = await mkdtemp(join(tmpdir(), 'qv-v3-g0-acceptance-outside-'));
  await symlink(outside, join(symlinked.root, 'rust'));
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: symlinked.baseline, rootDir: symlinked.root }),
    /components must not be symbolic links: rust/,
  );
});

test('rejects late root creation and parent replacement even while the root remains absent', async () => {
  const created = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: created.baseline,
      rootDir: created.root,
      testing: {
        afterInitialAbsenceCapture: async () => {
          await mkdir(join(created.root, 'rust', 'qv-verify'), { recursive: true });
        },
        beforeFinalRevalidation: undefined,
      },
    }),
    /implementation root must be absent: rust\/qv-verify/,
  );

  const replaced = await fixtureEvidence({ withRustParent: true });
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: replaced.baseline,
      rootDir: replaced.root,
      testing: {
        afterInitialAbsenceCapture: async () => {
          await rename(join(replaced.root, 'rust'), join(replaced.root, 'old-rust'));
          await mkdir(join(replaced.root, 'rust'));
        },
        beforeFinalRevalidation: undefined,
      },
    }),
    /root parent changed during capture:/,
  );
});

test('rejects very late namespace creation through final revalidation', async () => {
  const { baseline, root } = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: baseline,
      rootDir: root,
      testing: {
        afterInitialAbsenceCapture: undefined,
        beforeFinalRevalidation: async () => {
          await mkdir(join(root, 'src', 'core', 'crypto', 'v3'), { recursive: true });
        },
      },
    }),
    /implementation root must be absent: src\/core\/crypto\/v3/,
  );
});

test('rejects persistent root creation after the final baseline and Git capture', async () => {
  const { baseline, root } = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: baseline,
      rootDir: root,
      testing: {
        afterFinalBaselineCapture: async () => {
          await mkdir(join(root, 'rust', 'qv-verify'), { recursive: true });
        },
      },
    }),
    /implementation root must be absent: rust\/qv-verify/,
  );
});

test('rejects protected-tree drift and a stale or substituted baseline', async () => {
  const drifted = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: drifted.baseline,
      rootDir: drifted.root,
      testing: {
        afterInitialAbsenceCapture: async () => {
          await writeFile(join(drifted.root, 'src', 'core.mjs'), 'export const predecessor = false;\n');
        },
        beforeFinalRevalidation: undefined,
      },
    }),
    /protected groundwork paths or review-phase control are not clean|differs from pinned Git tree/,
  );

  const stale = await fixtureEvidence();
  await writeFile(join(stale.root, 'src', 'core.mjs'), 'export const predecessor = 2;\n');
  await git(stale.root, 'add', '--all');
  await git(stale.root, 'commit', '--quiet', '-m', 'new predecessor');
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: stale.baseline, rootDir: stale.root }),
    /groundwork baseline protected-tree mismatch before M1-root absence capture/,
  );
});

test('rejects Git commit and tree drift between verifier-owned observations', async () => {
  const { baseline, root } = await fixtureEvidence();
  await assert.rejects(
    () => captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: baseline,
      rootDir: root,
      testing: {
        afterInitialAbsenceCapture: async () => {
          await writeFile(join(root, 'late-private-review.md'), 'late commit\n');
          await git(root, 'add', 'late-private-review.md');
          await git(root, 'commit', '--quiet', '-m', 'late commit');
        },
        beforeFinalRevalidation: undefined,
      },
    }),
    /fresh groundwork baseline capture changed during M1-root absence capture/,
  );
});

test('strict verification rejects tampered subject, digest, references, and extra members', async () => {
  const { baseline, root } = await fixtureEvidence();
  const snapshot = await captureV3G0AcceptanceSnapshot({ groundworkBaselineRecord: baseline, rootDir: root });

  const subjectMutation = structuredClone(snapshot);
  subjectMutation.subject.state = 'accepted-with-unknown-roots';
  rehash(subjectMutation);
  assert.throws(() => verifyV3G0AcceptanceSnapshot(subjectMutation), /state mismatch/);

  const digestMutation = structuredClone(snapshot);
  digestMutation.digestValue = '0'.repeat(128);
  assert.throws(() => verifyV3G0AcceptanceSnapshot(digestMutation), /digest mismatch/);

  const referenceMutation = structuredClone(snapshot);
  referenceMutation.subject.groundworkBaselineRef.digestValue = '1'.repeat(128);
  rehash(referenceMutation);
  assert.throws(
    () => assertV3G0AcceptanceSnapshotEqual(snapshot, referenceMutation),
    /canonical mismatch/,
  );

  const extraMember = structuredClone(snapshot);
  extraMember.subject.implementationRoots[0].missingAt = dirname(V3_G0_M1_IMPLEMENTATION_ROOTS[0]);
  rehash(extraMember);
  assert.throws(() => verifyV3G0AcceptanceSnapshot(extraMember), /member set mismatch/);
});
