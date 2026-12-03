import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const exactRuntime = process.version === 'v26.14.0' && process.versions.openssl === '3.5.9';
const repository = fileURLToPath(new URL('../../', import.meta.url));
const helper = fileURLToPath(new URL('../helpers/v3-disable-asymmetric.cjs', import.meta.url));
const suite = fileURLToPath(new URL('v3-m3-transparent.test.mjs', import.meta.url));
const platformSuite = fileURLToPath(new URL('v3-m3-transparent-kit.test.mjs', import.meta.url));
const shared = path.join(process.env.QV_M2_RUST_ROOT ?? path.resolve(repository, '../qv-rs'),
  'crates/qvault-cli/tests/data/v3-kit-cases');
const selected = '^(a transparent archive is three public carriers|every transparent carrier commits|'
  + 'any two transparent capsules recover|a copy is a duplicate|a transparent archive takes no recipient)';

test('QVCT creation, envelope inspection and recovery work with asymmetric APIs disabled',
  { skip: !exactRuntime && 'exact Node 26.14.0 / OpenSSL 3.5.9 required' }, () => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const child = spawnSync(process.execPath, [
      '--require', helper,
      '--test',
      '--test-reporter=tap',
      `--test-name-pattern=${selected}`,
      suite,
    ], { encoding: 'utf8', env, timeout: 30_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stdout + child.stderr);
    assert.match(child.stdout, /# pass 5\n/u);
    assert.match(child.stdout, /# fail 0\n/u);
  });

test('packaged offline reader restores QVCT with asymmetric APIs disabled and refuses sealed fallback',
  { skip: (!exactRuntime || !fs.existsSync(path.join(shared, 'transparent/pin.json')))
    && 'exact runtime and shared kit cases required' }, () => {
    const scratch = fs.mkdtempSync('/private/tmp/qv-p0-lattice-disabled-');
    const reader = path.join(scratch, 'reader');
    const home = path.join(scratch, 'empty-home');
    fs.mkdirSync(home, { mode: 0o700 });
    const run = (args, options = {}) => spawnSync(process.execPath, args,
      { cwd: repository, encoding: 'utf8', timeout: 30_000, ...options });
    try {
      const build = run([path.join(repository, 'scripts/build-v3-offline-reader.mjs'), reader]);
      assert.ifError(build.error);
      assert.equal(build.status, 0, build.stdout + build.stderr);
      const transparent = path.join(shared, 'transparent');
      const output = path.join(scratch, 'restored.bin');
      const config = path.join(scratch, 'transparent.json');
      fs.writeFileSync(config, canonicalizeJsonToBytes({
        acknowledgeUnqualifiedEnvironment: true,
        capsules: [1, 2].map((index) => path.join(transparent, `capsule-${index}.qvct`)),
        intent: path.join(transparent, 'pin.json'), keyBackup: [], keyRef: [], output,
      }));
      const direct = (command, configPath) => spawnSync(path.join(reader, 'node'), [
        '--require', helper, path.join(reader, 'reader.mjs'), command, configPath,
      ], { cwd: scratch, env: { HOME: home, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' },
        encoding: 'utf8', timeout: 30_000 });
      const recovered = direct('restore', config);
      assert.ifError(recovered.error);
      assert.equal(recovered.status, 0, recovered.stdout + recovered.stderr);
      assert.deepEqual(JSON.parse(recovered.stdout).inputs, ['opened', 'opened']);
      const plaintext = fs.readFileSync(output);
      assert.equal(plaintext.length, 4_096);
      assert.equal(plaintext.every((byte) => byte === 0x5a), true);

      const sealed = path.join(shared, 'owner');
      const sealedConfig = path.join(scratch, 'sealed.json');
      fs.writeFileSync(sealedConfig, canonicalizeJsonToBytes({
        acknowledgeUnqualifiedEnvironment: true,
        capsules: [1, 2].map((index) => path.join(sealed, `capsule-${index}.qvcs`)),
        intent: path.join(sealed, 'pin.json'), keyBackup: [path.join(sealed, 'key.p8')],
        keyRef: [path.join(sealed, 'key.p8.public-ref.json')],
      }));
      const refused = direct('verify', sealedConfig);
      assert.ifError(refused.error);
      assert.equal(refused.status, 1, refused.stdout + refused.stderr);
      assert.deepEqual([JSON.parse(refused.stdout).error, JSON.parse(refused.stdout).component],
        ['unsupported-environment', 'runtime']);
    } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
  });

test('a fresh full transparent kit creates and restores with asymmetric APIs disabled',
  { skip: (!exactRuntime || process.env.QV_M3_QUALIFY !== '1')
    && 'run only on a qualified OS build with QV_M3_QUALIFY=1' }, () => {
    const scratch = fs.mkdtempSync('/private/tmp/qv-p0-full-kit-');
    const reader = path.join(scratch, 'reader');
    try {
      const build = spawnSync(process.execPath,
        [path.join(repository, 'scripts/build-v3-offline-reader.mjs'), reader],
        { cwd: repository, encoding: 'utf8', timeout: 30_000 });
      assert.ifError(build.error);
      assert.equal(build.status, 0, build.stdout + build.stderr);
      const env = { ...process.env, QV_M3_QUALIFY: '1', QV_M3_READER: reader };
      delete env.NODE_TEST_CONTEXT;
      // The preserved-reader probe uses the cleared qv launcher; its transparent plan probes only symmetric ops.
      // The creator and recovery under test run in this trapped child process.
      const child = spawnSync(process.execPath, [
        '--require', helper, '--test', '--test-reporter=tap',
        '--test-name-pattern=^fresh full transparent kit restores its own delivered capsules$',
        platformSuite,
      ], { cwd: repository, encoding: 'utf8', env, timeout: 60_000 });
      assert.ifError(child.error);
      assert.equal(child.status, 0, child.stdout + child.stderr);
      assert.match(child.stdout, /# pass 1\n/u);
      assert.match(child.stdout, /# fail 0\n/u);
    } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
  });
