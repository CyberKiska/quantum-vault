import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { test } from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { createV3DirectoryPublication, inspectV3DirectoryOrphan, V3_TREE_NAMESPACE }
  from '../../src/core/cli/lib/v3-node-directory-publication.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';

const entries = [{ logicalName: 'A/empty', length: 0 }, { logicalName: 'A/sub/test', length: 140000 },
  { logicalName: 'B', length: 1 }];
const value = (index, length) => Buffer.alloc(length, index + 1);
const listing = dir => fs.readdirSync(dir).filter(n => V3_TREE_NAMESPACE.test(n));
function root(t) {
  const dir = fs.mkdtempSync('/private/tmp/qv-tree-');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
async function exercise({ adapter, dir, signal, fault }) {
  const publication = createV3DirectoryPublication({ adapter, outputPath: path.join(dir, 'out'), testOnlyFault: fault });
  const ops = publication.operations;
  try {
    ops.begin({ aggregateEntryBytes: 140001n, entryCount: entries.length, entries, signal });
    for (const [index, entry] of entries.entries()) {
      const entryTransaction = ops.beginEntry({ index, logicalName: entry.logicalName, expectedByteLength: BigInt(entry.length), signal });
      if (entry.length) await ops.writeEntry({ entryTransaction, bytes: value(index, entry.length), offset: 0n, signal });
      await ops.finishEntry({ entryTransaction, signal });
    }
    assert.equal(ops.finish({}), true);
    await ops.commit({});
  } catch { ops.rollback({}); }
  return publication.outcome();
}
function verifyFiles(dir) {
  for (const [index, { logicalName, length }] of entries.entries()) {
    const file = path.join(dir, 'out', logicalName);
    assert.deepEqual(fs.readFileSync(file), value(index, length));
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  }
  assert.equal(fs.statSync(path.join(dir, 'out/A/sub')).mode & 0o777, 0o700);
}

if (process.argv[2] === '--tree-worker') {
  const [, , , dir, stop] = process.argv;
  const controller = new AbortController();
  process.on('SIGTERM', () => controller.abort());
  const adapter = loadExploratoryV3PosixAdapter(path.join(process.env.QV_M3_READER, 'v3-posix.node'));
  const outcome = await exercise({ adapter, dir, signal: controller.signal, fault(event) {
    if (event === stop) { fs.writeSync(1, 'paused\n'); process.kill(process.pid, 'SIGSTOP'); }
  } });
  fs.writeSync(1, JSON.stringify(outcome));
} else if (process.env.QV_M3_QUALIFY !== '1') {
  test('directory restore requires the qualified packaged reader', { skip: 'set QV_M3_QUALIFY=1' }, () => {});
} else {
  const reader = process.env.QV_M3_READER;
  const adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
  test('directory output checks every file and atomically refuses a destination created at commit', async t => {
    for (const scenario of ['success', 'file', 'directory', 'symlink', 'tamper']) {
      const dir = root(t), out = path.join(dir, 'out');
      const result = await exercise({ adapter, dir, fault(event) {
        if (event !== 'before-rename') return;
        if (scenario === 'file') fs.writeFileSync(out, 'keep');
        if (scenario === 'directory') { fs.mkdirSync(out); fs.writeFileSync(path.join(out, 'keep'), 'keep'); }
        if (scenario === 'symlink') fs.symlinkSync('other', out);
        if (scenario === 'tamper') fs.writeFileSync(path.join(dir, listing(dir)[0], 'tree/B'), 'X');
      } });
      assert.deepEqual(listing(dir), []);
      assert.equal(result.cleanup, 'complete');
      if (scenario === 'success') {
        assert.equal(result.visibility, 'committed'); assert.equal(result.pathConfirmed, true);
        assert.equal(result.durability, 'full-sync-confirmed'); verifyFiles(dir);
      } else {
        assert.equal(result.visibility, 'not-committed');
        if (scenario === 'file') assert.equal(fs.readFileSync(out, 'utf8'), 'keep');
        if (scenario === 'directory') assert.deepEqual(fs.readdirSync(out), ['keep']);
        if (scenario === 'symlink') assert.equal(fs.readlinkSync(out), 'other');
        if (scenario === 'tamper') assert.equal(fs.existsSync(out), false);
      }
    }
  });

  test('path properties reject folded aliases, prefixes, absolute and nonportable names before staging', t => {
    const dir = root(t);
    const checkNames = (names) => {
      const pub = createV3DirectoryPublication({ adapter, outputPath: path.join(dir, 'out') });
      assert.throws(() => pub.operations.begin({ entryCount: names.length, aggregateEntryBytes: 0n,
        entries: names.map(logicalName => ({ logicalName, length: 0 })) }));
      assert.deepEqual(listing(dir), []);
    };
    for (const names of [['a','a'], ['A','a'], ['A','a/b'], ['A/a','a/B'], ['X/y','X'], ['z','a'],
      ['/a'], ['a/../q'], ['a/./q'], ['a//b'], ['a\\b'], ['CON.dat'], ['A/Ä'], ['A/A\u0308'], ['a'.repeat(129)],
      Array.from({ length: 129 }, (_, i) => String(i).padStart(3, '0'))]) checkNames(names);
    for (let i = 0; i < 64; i++) {
      const n = 'A' + i.toString(36);
      for (const pair of [[n + '/file', n.toLowerCase() + '/other'], [n, n.toLowerCase() + '/child']]) checkNames(pair.sort());
    }
  });

  test('real signals during authenticated output preserve atomicity and leave a bounded, cleanable private stage', async t => {
    for (const [stop, signal] of [['write','SIGTERM'], ['write','SIGKILL'], ['visible','SIGKILL']]) {
      const dir = root(t), output = path.join(dir, 'out');
      const child = spawn(process.execPath, [import.meta.filename, '--tree-worker', dir, stop],
        { stdio: ['ignore','pipe','pipe'], env: { PATH: '/usr/bin:/bin', QV_M3_READER: reader } });
      const exited = once(child, 'close');
      try {
        const [chunk] = await Promise.race([once(child.stdout, 'data'), exited.then(() => { throw new Error('worker exited early'); })]);
        assert.match(chunk.toString(), /paused/u);
        const [namespace] = listing(dir);
        assert.ok(namespace);
        assert.throws(() => inspectV3DirectoryOrphan({ adapter, directoryPath: dir, namespace }));
        assert.equal(fs.existsSync(output), stop === 'visible');
        if (stop === 'write') assert.equal(fs.statSync(path.join(dir, namespace, 'tree/A/sub/test')).mode & 0o777, 0o600);
        child.kill(signal); if (signal === 'SIGTERM') child.kill('SIGCONT');
        const [code, actual] = await exited;
        assert.deepEqual([code, actual], signal === 'SIGTERM' ? [0, null] : [null, 'SIGKILL']);
        if (signal === 'SIGKILL') {
          const cfg = path.join(dir, 'clean.json');
          fs.writeFileSync(cfg, canonicalizeJsonToBytes({ directory: dir, namespace }));
          const clean = await createReaderCli({ reader, cwd: dir, home: dir })('clean-orphan', cfg);
          assert.equal(clean.code, 0, JSON.stringify(clean.result));
        }
        assert.deepEqual(listing(dir), []);
        if (stop !== 'visible') {
          assert.equal(fs.existsSync(output), false);
          assert.equal((await exercise({ adapter, dir })).visibility, 'committed');
        }
        verifyFiles(dir);
      } finally { child.kill('SIGKILL'); await exited; }
    }
  });

  test('unexpected symlinks, special files, hard links and foreign names prevent orphan deletion', async t => {
    for (const kind of ['symlink','hardlink','foreign','fifo','replaced']) {
      const dir = root(t), out = path.join(dir, 'out');
      const marker = path.join(dir, 'keep');
      fs.writeFileSync(marker, 'protected', { mode: 0o600 });
      const result = await exercise({ adapter, dir, fault(at) {
        if (at !== 'before-rename') return;
        const tree = path.join(dir, listing(dir)[0], 'tree'), target = path.join(tree, 'B');
        if (kind === 'foreign') fs.writeFileSync(path.join(tree, 'unplanned'), 'x');
        else {
          fs.unlinkSync(target);
          if (kind === 'symlink') fs.symlinkSync(marker, target);
          if (kind === 'hardlink') fs.linkSync(marker, target);
          if (kind === 'replaced') fs.writeFileSync(target, 'X', { mode: 0o600 });
          if (kind === 'fifo') {
            // macOS mkfifo is present on the qualified tuple.
            const result = spawnSync('/usr/bin/mkfifo', [target]);
            assert.equal(result.status, 0);
          }
        }
      } });
      assert.equal(result.visibility, 'not-committed');
      assert.equal(result.cleanup, 'incomplete');
      assert.throws(() => inspectV3DirectoryOrphan({ adapter, directoryPath: dir, namespace: result.namespace }));
      assert.deepEqual(fs.readFileSync(marker, 'utf8'), 'protected');
      assert.equal(fs.existsSync(path.join(dir, result.namespace, 'tree/A/empty')), true);
      assert.equal(fs.existsSync(out), false);
    }
  });
  test('the packaged command extracts an authenticated private path and preserves an existing tree', async t => {
    const dir = root(t), out = path.join(dir, 'out'), config = path.join(dir, 'restore.json');
    const corpus = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/deep-archive');
    fs.writeFileSync(config, canonicalizeJsonToBytes({ output: out, outputMode: 'directory',
      capsules: [0,1].map(i => path.join(corpus, `positive-${i}.qvct`)), intent: path.join(corpus, 'positive-pin.json'),
      keyBackup: [], keyRef: [] }));
    const cli = createReaderCli({ reader, cwd: dir, home: dir });
    const first = await cli('restore', config);
    assert.equal(first.code, 0, JSON.stringify(first.result));
    assert.equal(fs.readFileSync(path.join(out,'restored/output.txt'),'utf8'), 'authenticated recovery output\n');
    assert.equal((await cli('restore', config)).code, 1);
    assert.deepEqual(listing(dir), []);
  });
}
