import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';

test('large creator handles process signals during payload, fragment, capsule and pin delivery', {
  skip: process.env.QV_M3_QUALIFY !== '1' && 'requires the packaged APFS reader',
}, async t => {
  const reader = process.env.QV_M3_READER;
  const worker = fileURLToPath(new URL('../helpers/v31-streamed-creator-signal.mjs', import.meta.url));
  const root = fs.mkdtempSync('/private/tmp/qv-creator-signals-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const provision = createReaderCli({ reader, cwd: root, home: root });
  for (let i = 0; i < 3; i++) {
    const dir = path.join(root, 'provisioned-' + i); fs.mkdirSync(dir, { mode: 0o700 });
    const config = path.join(dir, 'request'); fs.writeFileSync(config, canonicalizeJsonToBytes({ keyBackupOutput: path.join(dir, 'key.p8') }));
    assert.equal((await provision('provision-key', config, { secret: Buffer.from(String(i + 1).repeat(64)) })).code, 0);
  }
  const phases = [
    ['transparent','payload-write',0], ['transparent','fragment-write',0], ['transparent','two-capsules',2], ['transparent','pin-write',3],
    ['owner-key','sealed-ciphertext-write',0], ['owner-key','protected-key-write',3],
    ['distinct-custodian','sealed-ciphertext-write',0], ['distinct-custodian','two-capsules',2],
  ];
  for (const signal of ['SIGKILL', 'SIGTERM']) {
    for (const [custody, phase, expected] of phases) {
      await t.test(`${signal} at ${custody} ${phase}`, async () => {
        const dir = fs.mkdtempSync(path.join(root, 'case-'));
        const capsuleDirs = (custody === 'distinct-custodian' ? ['caps','caps-1','caps-2'] : ['caps']).map(name => path.join(dir, name));
        const pinDirs = ['pin-a','pin-b'].map(name => path.join(dir, name));
        const keyDirs = custody === 'owner-key' ? [path.join(dir, 'retained')] : [];
        const dirs = [...capsuleDirs, ...pinDirs, ...keyDirs];
        for (const d of dirs) fs.mkdirSync(d, { mode: 0o700 });
        fs.writeFileSync(path.join(dir, 'source'), Buffer.alloc(512 * 1024, 0xa3));
        const child = spawn(process.execPath, [worker, dir, reader, phase, custody], { stdio: ['ignore','pipe','pipe','pipe'] });
        let stdout = '', stderr = '';
        child.stdout.on('data', b => { stdout += b; }); child.stderr.on('data', b => { stderr += b; });
        const done = new Promise((resolve, reject) => {
          child.on('error', reject); child.on('close', (code, term) => resolve({ code, term }));
        });
        try {
          const deadline = performance.now() + 30_000;
          while (performance.now() < deadline && child.exitCode === null && child.signalCode === null) {
            if (stdout.includes('checkpoint')) break;
            await delay(10);
          }
          assert.ok(stdout.includes('checkpoint'), stderr.slice(-1000));
          assert.equal(child.kill(signal), true);
          if (signal === 'SIGTERM') child.stdio[3].end(Buffer.of(1));
          const exit = await done;
          assert.deepEqual(exit, signal === 'SIGKILL' ? { code: null, term: signal } : { code: 0, term: null }, stderr.slice(-1000));
        } finally {
          if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); await done; }
        }
        const clean = createReaderCli({ reader, cwd: dir, home: dir });
        for (const directory of dirs) {
          for (const namespace of fs.readdirSync(directory).filter(name => name.startsWith('.qv-v3-transaction-'))) {
            assert.equal(signal, 'SIGKILL');
            assert.deepEqual(fs.readdirSync(path.join(directory, namespace)), []);
            const config = path.join(dir, 'clean.json');
            fs.writeFileSync(config, canonicalizeJsonToBytes({ directory, namespace }));
            const outcome = await clean('clean-orphan', config);
            assert.equal(outcome.code, 0, JSON.stringify(outcome));
            assert.equal(outcome.result.cleanup, 'complete');
          }
        }
        const capsules = capsuleDirs.flatMap(d => fs.readdirSync(d));
        assert.equal(capsules.length, expected);
        assert.ok(capsules.every(name => name.endsWith(custody === 'transparent' ? '.qvct' : '.qvcs')));
        for (const d of [...pinDirs, ...keyDirs]) assert.deepEqual(fs.readdirSync(d), []);
      });
    }
  }
});
