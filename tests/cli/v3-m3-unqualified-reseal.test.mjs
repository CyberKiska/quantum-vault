import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const exactRuntime = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';
const repository = fileURLToPath(new URL('../../', import.meta.url));
const shared = path.join(process.env.QV_M2_RUST_ROOT ?? path.resolve(repository, '../qv-rs'),
  'crates/qvault-cli/tests/data/v3-kit-cases/transparent');

// Hand-over by reseal (provision-key, rotate) needs a qualified OS build; only acknowledged recovery runs elsewhere.
test('on an unlisted OS build provision-key and rotate refuse even when acknowledged, and acknowledged restore is not refused for the build',
  { skip: (!exactRuntime || !fs.existsSync(path.join(shared, 'pin.json'))) && 'exact runtime and shared kit cases required' }, () => {
    const scratch = fs.mkdtempSync('/private/tmp/qv-unqualified-reseal-');
    const reader = path.join(scratch, 'reader');
    const home = path.join(scratch, 'home');
    fs.mkdirSync(home, { mode: 0o700 });
    try {
      const build = spawnSync(process.execPath, [path.join(repository, 'scripts/build-v3-offline-reader.mjs'), reader],
        { cwd: repository, encoding: 'utf8', timeout: 60_000 });
      assert.equal(build.status, 0, build.stdout + build.stderr);
      // The real addon behind a directory shim that reports an OS build outside the qualified tuple. Tests only.
      const shim = path.join(scratch, 'shim');
      fs.mkdirSync(path.join(shim, 'v3-posix.node'), { recursive: true });
      fs.copyFileSync(path.join(reader, 'reader.mjs'), path.join(shim, 'reader.mjs'));
      fs.writeFileSync(path.join(shim, 'v3-posix.node', 'index.js'),
        `module.exports = { ...require(${JSON.stringify(path.join(reader, 'v3-posix.node'))}), osBuild: '99Z999' };\n`);
      const run = (command, value) => {
        const config = path.join(scratch, `${command}.json`);
        fs.writeFileSync(config, canonicalizeJsonToBytes(value));
        const child = spawnSync(path.join(reader, 'node'), [path.join(shim, 'reader.mjs'), command, config],
          { cwd: scratch, env: { HOME: home, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' }, encoding: 'utf8', timeout: 30_000 });
        assert.ifError(child.error);
        return { code: child.status, result: JSON.parse(child.stdout) };
      };
      const acknowledged = { acknowledgeUnqualifiedEnvironment: true };
      for (const [command, config] of [
        ['provision-key', { ...acknowledged, keyBackupOutput: path.join(scratch, 'never.p8') }],
        ['rotate', { ...acknowledged, capsule: path.join(shared, 'capsule-1.qvct'), intent: path.join(shared, 'pin.json'),
          keyBackup: path.join(scratch, 'k.p8'), keyRef: path.join(scratch, 'k.ref'),
          newPublicKey: path.join(scratch, 'new.der'), output: path.join(scratch, 'never-rotated.qvcs') }]]) {
        const refused = run(command, config);
        assert.deepEqual([refused.code, refused.result.error, refused.result.component, refused.result.osBuild],
          [1, 'unsupported-environment', 'os-build', '99Z999'], command);
      }
      assert.deepEqual(fs.readdirSync(scratch).filter((name) => name.startsWith('never')), []);
      const output = path.join(scratch, 'restored.bin');
      const restored = run('restore', { ...acknowledged, capsules: [1, 2].map((i) => path.join(shared, `capsule-${i}.qvct`)),
        intent: path.join(shared, 'pin.json'), keyBackup: [], keyRef: [], output });
      assert.equal(restored.code, 0, JSON.stringify(restored));
      assert.equal(restored.result.environment, 'unqualified');
      assert.equal(fs.statSync(output).size, 4096);
    } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
  });
