import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { describeChangeSet, verifyProposedChangeSet } from '../../scripts/lib/v3-m1-change-set.mjs';

test('a proposed change set binds its task, ancestry, file modes and exact path set', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'qv-successor-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
    '-c', 'commit.gpgSign=false', ...args], { cwd: dir, encoding: 'utf8' }).trim();
  git('init', '-q');
  writeFileSync(join(dir, 'mode'), 'stable\n', { mode: 0o644 });
  writeFileSync(join(dir, 'gone'), 'before');
  git('add', '.'); git('commit', '-qm', 'first');
  const before = git('rev-parse', 'HEAD');
  chmodSync(join(dir, 'mode'), 0o755);
  rmSync(join(dir, 'gone'));
  writeFileSync(join(dir, 'new'), 'after');
  git('add', '-A'); git('commit', '-qm', 'second');
  const after = git('rev-parse', 'HEAD');
  const args = [dir, 'quantum-vault', 'M1', before, after];
  const subject = await describeChangeSet(...args);
  assert.deepEqual(subject.changedPaths, ['gone', 'mode', 'new']);
  assert.notEqual(subject.predecessorProtectedTreeSha3_512, subject.successorProtectedTreeSha3_512);
  const bytes = Buffer.from(canonical(subject));
  await verifyProposedChangeSet(bytes, ...args);
  for (const patch of [{ changedPaths: ['new'] }, { taskId: 'M2' }, { repository: 'qv-rs' },
    { successorProtectedTreeSha3_512: subject.predecessorProtectedTreeSha3_512 }]) {
    await assert.rejects(verifyProposedChangeSet(Buffer.from(canonical({ ...subject, ...patch })), ...args), /differs/);
  }
  await assert.rejects(describeChangeSet(dir, 'quantum-vault', 'M1', after, before), /ancestor/);
  await assert.rejects(describeChangeSet(dir, 'quantum-vault', 'M1', before, 'HEAD'), /full commit IDs/);
});
