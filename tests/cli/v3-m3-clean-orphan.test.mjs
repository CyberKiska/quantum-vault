import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const exactRuntime = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';
const repository = fileURLToPath(new URL('../../', import.meta.url));
const transactionModule = new URL('../../src/core/cli/lib/v3-node-file-transaction.js', import.meta.url).href;

test('clean-orphan removes the stage of an interrupted publication and refuses everything else',
  { skip: (!exactRuntime || process.env.QV_M3_QUALIFY !== '1')
    && 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, async () => {
    const scratch = fs.mkdtempSync('/private/tmp/qv-clean-orphan-');
    const reader = path.join(scratch, 'reader');
    const home = path.join(scratch, 'home');
    fs.mkdirSync(home, { mode: 0o700 });
    try {
      const build = spawnSync(process.execPath, [path.join(repository, 'scripts/build-v3-offline-reader.mjs'), reader],
        { cwd: repository, encoding: 'utf8', timeout: 60_000 });
      assert.equal(build.status, 0, build.stdout + build.stderr);
      const native = path.join(reader, 'v3-posix.node');
      const clean = (directory, namespace, extra = {}) => {
        const config = path.join(scratch, 'clean.json');
        fs.writeFileSync(config, canonicalizeJsonToBytes({ acknowledgeUnqualifiedEnvironment: true, directory, namespace, ...extra }));
        const child = spawnSync(path.join(reader, 'node'), [path.join(reader, 'reader.mjs'), 'clean-orphan', config],
          { cwd: scratch, env: { HOME: home, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' }, encoding: 'utf8', timeout: 30_000 });
        assert.ifError(child.error);
        return { code: child.status, result: JSON.parse(child.stdout) };
      };
      const fresh = (name) => { const d = path.join(scratch, name); fs.mkdirSync(d, { mode: 0o700 }); return d; };
      const stages = (d) => fs.readdirSync(d).filter((n) => n.startsWith('.qv-v3-transaction-'));

      // A killed publication leaves a stage; the command removes it and publishes nothing.
      const crashed = fresh('crashed');
      const code = `import {loadExploratoryV3PosixAdapter,publishExploratoryV3File} from ${JSON.stringify(transactionModule)};
        publishExploratoryV3File({adapter:loadExploratoryV3PosixAdapter(${JSON.stringify(native)}),
        outputPath:${JSON.stringify(path.join(crashed, 'out'))},bytes:new Uint8Array([1,2,3]),
        testOnlyFault:(e)=>{if(e==='before-link')process.kill(process.pid,'SIGKILL')}});`;
      assert.equal(spawnSync(process.execPath, ['--input-type=module', '-e', code]).signal, 'SIGKILL');
      const [namespace] = stages(crashed);
      assert.ok(namespace);
      assert.equal(fs.statSync(path.join(crashed, namespace, 'output')).mode & 0o777, 0o600);
      const cleaned = clean(crashed, namespace);
      assert.equal(cleaned.code, 0, JSON.stringify(cleaned));
      assert.deepEqual([cleaned.result.visibility, cleaned.result.cleanup, cleaned.result.namespace],
        ['not-committed', 'complete', namespace]);
      assert.deepEqual(fs.readdirSync(crashed), []);

      const visible = fresh('after-link');
      assert.equal(spawnSync(process.execPath, ['--input-type=module', '-e',
        code.replace(crashed, visible).replace('before-link', 'visible')]).signal, 'SIGKILL');
      const [linked] = stages(visible);
      assert.equal(fs.statSync(path.join(visible, 'out')).nlink, 2);
      assert.equal(clean(visible, linked).result.cleanup, 'complete');
      assert.deepEqual(fs.readdirSync(visible), ['out']);
      assert.deepEqual(fs.readFileSync(path.join(visible, 'out')), Buffer.from([1,2,3]));

      // Malformed names, traversal and unknown fields never reach the filesystem.
      const guarded = fresh('guarded');
      for (const name of ['out', '.qv-v3-transaction-x', `${namespace}/..`, '../.qv-v3-transaction-' + namespace.slice(19),
        `${namespace}0`, namespace.toUpperCase()]) {
        const refused = clean(guarded, name);
        assert.deepEqual([refused.code, refused.result.error], [1, 'invalid-configuration'], name);
      }
      assert.equal(clean(guarded, namespace, { resume: true }).result.error, 'invalid-configuration');

      // An active (locked) transaction is refused and left intact.
      const { loadExploratoryV3PosixAdapter, createExploratoryV3FileTransaction } = await import(transactionModule);
      const live = fresh('live');
      const adapter = loadExploratoryV3PosixAdapter(native);
      const tx = createExploratoryV3FileTransaction({ adapter, outputPath: path.join(live, 'out'), expectedByteLength: 1 });
      const [active] = stages(live);
      const locked = clean(live, active);
      assert.deepEqual([locked.code, locked.result.error], [1, 'orphan-refused']);
      assert.deepEqual(stages(live), [active]);
      assert.equal(tx.rollback(), true);

      const foreign = fresh('foreign'), stage = path.join(foreign, namespace);
      fs.mkdirSync(stage, { mode: 0o700 });
      for (const n of ['output', 'unexpected']) fs.writeFileSync(path.join(stage, n), 'keep', { mode: 0o600 });
      assert.equal(clean(foreign, namespace).result.error, 'orphan-refused');
      assert.deepEqual(fs.readdirSync(stage).sort(), ['output', 'unexpected']);

      // A symbolic link in place of the namespace, or of the staged file, is not followed.
      const links = fresh('links'), target = fresh('link-target');
      fs.writeFileSync(path.join(target, 'output'), 'keep', { mode: 0o600 });
      fs.symlinkSync(target, path.join(links, namespace));
      assert.equal(clean(links, namespace).result.error, 'orphan-refused');
      assert.equal(fs.readFileSync(path.join(target, 'output'), 'utf8'), 'keep');
      fs.unlinkSync(path.join(links, namespace));
      const inner = path.join(links, namespace);
      fs.mkdirSync(inner, { mode: 0o700 });
      const outside = path.join(scratch, 'outside');
      fs.writeFileSync(outside, 'keep', { mode: 0o600 });
      fs.symlinkSync(outside, path.join(inner, 'output'));
      assert.equal(clean(links, namespace).result.error, 'orphan-refused');
      assert.equal(fs.readFileSync(outside, 'utf8'), 'keep');
      assert.ok(fs.lstatSync(path.join(inner, 'output')).isSymbolicLink());
    } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
  });
