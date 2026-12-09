import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_PERSONAL_THRESHOLD_PROFILE_ID as personal } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { selectExploratoryV3SelfCheckSubsets as sets } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

test('cold personal threshold creation, every minimal subset, and refusals before publication', {
  skip: (process.env.QV_M3_QUALIFY !== '1' && 'requires the packaged platform reader') || rustBinarySkip(),
}, async (t) => {
  const root = fs.mkdtempSync('/private/tmp/qv-personal-threshold-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = (name) => { const p = path.join(root, name); fs.mkdirSync(p, { mode: 0o700 }); return p; };
  const creator = dir('creator'), home = dir('home'), output = path.join(dir('restore'), 'output');
  const source = path.join(creator, 'input'); fs.writeFileSync(source, Buffer.alloc(5500, 93));
  const sha = (file) => createHash('sha3-512').update(fs.readFileSync(file)).digest('hex');
  const expected = sha(source);
  const policy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(creator)}))`;
  // Copy the entire reader from the build machine to the cold filesystem.
  const reader = path.join(root, 'reader'); fs.cpSync(process.env.QV_M3_READER, reader, { recursive: true });
  const cli = createReaderCli({ reader, cwd: root, home, coldPolicy: policy });
  const rust = path.join(root, 'qvault-cli');
  fs.copyFileSync(rustCompanionBinary, rust);
  fs.chmodSync(rust, 0o700);
  const rustRestore = (inputs, intent) => spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'v3',
    'restore', '--capsule', ...inputs, '--intent', intent, '--output', output], { cwd: root,
    env: { HOME: home, PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
  const config = path.join(root, 'config.json');
  const call = (verb, value, opts = {}) => { fs.writeFileSync(config, canonical(value)); return cli(verb, config, opts); };
  const create = ['create', '--profile', personal];
  const setsWritten = [];
  for (const threshold of [2, 3]) {
    const capsuleDirectories = Array.from({ length: 4 }, (_, i) => dir(`caps-${threshold}-${i}`));
    const pinOutputs = [0, 1].map((i) => path.join(dir(`pin-${threshold}-${i}`), 'pin'));
    const request = { threshold, capsuleDirectories, pinOutputs, source, acknowledgeIndependentRetention: true };
    for (const invalid of [{ threshold: 1 }, { threshold: 4 }, { threshold: '3' },
      { capsuleDirectories: capsuleDirectories.slice(0, threshold) }, { capsuleDirectories: Array(4).fill(capsuleDirectories[0]) },
      { capsuleDirectories: [...capsuleDirectories.slice(0, 3), path.dirname(pinOutputs[0])] },
      { keyBackup: [] }, { capsuleDirectory: capsuleDirectories[0] }]) {
      const bad = await call(create, { ...request, ...invalid }); assert.equal(bad.code, 1);
      assert.ok([...capsuleDirectories, ...pinOutputs.map((p) => path.dirname(p))].every((d) => fs.readdirSync(d).length === 0));
    }
    const good = await call(create, request);
    assert.equal(good.code, 0, JSON.stringify(good)); assert.equal(good.result.kitComplete, true);
    assert.equal(good.result.archiveStateProfileId, personal);
    assert.equal(good.result.deliveryCheck.planned, threshold === 2 ? 6 : 4);
    assert.ok(good.result.deliveryCheck.subsets.every((s) => s.recovered));
    const capsules = good.result.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
    assert.deepEqual(capsules.map((p) => path.dirname(p)), capsuleDirectories);
    assert.equal(sha(pinOutputs[0]), sha(pinOutputs[1]));
    assert.equal(JSON.parse(fs.readFileSync(pinOutputs[0])).expectedArchiveStateProfileId, personal);
    setsWritten.push({ threshold, capsules, pin: pinOutputs[0] });
  }
  const fixtures = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/personal-threshold');
  const copied = path.join(root, 'vectors'); fs.cpSync(fixtures, copied, { recursive: true });
  for (const name of ['extra-slot', 'unequal']) {
    const pin = path.join(copied, name + '-pin.json');
    const capsules = [0, 1, 2, 3].map((j) => path.join(copied, name + '-' + j + '.qvct'));
    const bad = await call('restore', { intent: pin, keyRef: [], keyBackup: [], output, capsules }, { cold: true });
    assert.equal(bad.code, 1); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
    assert.notEqual(rustRestore(capsules, pin).status, 0); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
  }
  fs.unlinkSync(source);
  for (const { threshold, capsules, pin } of setsWritten) {
    const value = { intent: pin, keyRef: [], keyBackup: [], output };
    for (const subset of sets(4, threshold).subsets) {
      const restored = await call('restore', { ...value, capsules: subset.map((i) => capsules[i]) }, { cold: true });
      assert.equal(restored.code, 0, JSON.stringify(restored)); assert.equal(sha(output), expected); fs.unlinkSync(output);
      const independent = rustRestore(subset.map((i) => capsules[i]), pin);
      assert.equal(independent.status, 0, independent.stderr + independent.stdout);
      assert.equal(sha(output), expected); fs.unlinkSync(output);
    }
    const other = setsWritten.find((s) => s.threshold !== threshold);
    const downgraded = path.join(root, 'downgraded');
    fs.writeFileSync(downgraded, canonical({ expectedCohortRef: JSON.parse(fs.readFileSync(pin)).expectedCohortRef }));
    for (const bad of [{ capsules: capsules.slice(0, threshold - 1) }, { capsules, intent: downgraded }, { capsules, intent: other.pin },
      { capsules: [...capsules, capsules[0]] }, { capsules: [...capsules, other.capsules[0]] }]) {
      const refused = await call('restore', { ...value, ...bad }, { cold: true });
      assert.equal(refused.code, 1); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
      const independent = rustRestore(bad.capsules, bad.intent ?? pin);
      assert.notEqual(independent.status, 0); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
    }
  }
});
