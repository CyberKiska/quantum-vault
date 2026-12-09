import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_PERSONAL_INVENTORY_PROFILE_ID as inventory } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { selectExploratoryV3SelfCheckSubsets as sets } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { disposeExploratoryV3VerifiedQvic, verifyExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

test('cold inventory creation lists the cohort in every capsule and restores from every minimal subset in both readers', {
  skip: (process.env.QV_M3_QUALIFY !== '1' && 'requires the packaged platform reader') || rustBinarySkip(),
}, async (t) => {
  const root = fs.mkdtempSync('/private/tmp/qv-inventory-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = (name) => { const p = path.join(root, name); fs.mkdirSync(p, { mode: 0o700 }); return p; };
  const creator = dir('creator'), home = dir('home'), output = path.join(dir('restore'), 'output');
  const source = path.join(creator, 'input'); fs.writeFileSync(source, Buffer.alloc(7000, 41));
  const sha = (file) => createHash('sha3-512').update(fs.readFileSync(file)).digest('hex');
  const expected = sha(source);
  const policy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(creator)}))`;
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
  const capsuleDirectories = Array.from({ length: 5 }, (_, i) => dir(`caps-${i}`));
  const pinOutputs = [0, 1].map((i) => path.join(dir(`pin-${i}`), 'pin'));
  const created = await call(['create', '--profile', inventory],
    { threshold: 3, capsuleDirectories, pinOutputs, source, acknowledgeIndependentRetention: true });
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.equal(created.result.kitComplete, true);
  assert.equal(created.result.archiveStateProfileId, inventory);
  assert.ok(created.result.deliveryCheck.subsets.every((s) => s.recovered));
  const capsules = created.result.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  assert.deepEqual(capsules.map((p) => path.dirname(p)), capsuleDirectories);
  const pin = pinOutputs[0];
  assert.equal(JSON.parse(fs.readFileSync(pin)).expectedArchiveStateProfileId, inventory);
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  for (const file of capsules) {
    const verified = await verifyExploratoryV3Qvic({ bytes: Uint8Array.from(fs.readFileSync(file).subarray(16)),
      digestProvider: provider.digestProvider });
    try {
      assert.equal(verified.capsule.descriptor.profileId, 'QV-INNER-CAPSULE-INVENTORY-v1');
      assert.equal(verified.capsule.descriptor.cohortLeafHashesHex.length, 5);
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
  }
  // A keyless audit by both readers: the same positions, cohort ordinals and coordinates.
  const audited = [capsules[4], capsules[1], capsules[1], path.join(root, 'absent'), capsules[0]];
  const jsAudit = await call('audit', { capsules: audited, intent: pin }, { cold: true });
  assert.equal(jsAudit.code, 0, JSON.stringify(jsAudit));
  const rustAudit = spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'v3', 'audit', '--capsule', ...audited,
    '--intent', pin], { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' }, encoding: 'utf8' });
  assert.equal(rustAudit.status, 0, rustAudit.stderr);
  const rustReport = JSON.parse(rustAudit.stdout);
  for (const key of ['inputs', 'cohorts', 'pinMatched']) assert.deepEqual(rustReport[key], jsAudit.result[key], key);
  assert.deepEqual(jsAudit.result.cohorts, [{ cohort: 0, pinned: true, capsules: 5, threshold: 3, inventory: 'listed',
    present: [0, 1, 4], missing: [2, 3], repeated: [1], thresholdMet: true }]);
  assert.deepEqual(jsAudit.result.inputs.map((input) => input.status), ['authentic', 'authentic', 'authentic', 'unreadable', 'authentic']);
  fs.unlinkSync(source);
  const value = { intent: pin, keyRef: [], keyBackup: [], output };
  for (const subset of sets(5, 3).subsets) {
    const inputs = subset.map((i) => capsules[i]);
    const restored = await call('restore', { ...value, capsules: inputs }, { cold: true });
    assert.equal(restored.code, 0, JSON.stringify(restored)); assert.equal(sha(output), expected); fs.unlinkSync(output);
    const independent = rustRestore(inputs, pin);
    assert.equal(independent.status, 0, independent.stderr + independent.stdout);
    assert.equal(sha(output), expected); fs.unlinkSync(output);
  }
  for (const inputs of [capsules.slice(0, 2), [...capsules.slice(0, 3), capsules[0]]]) {
    const refused = await call('restore', { ...value, capsules: inputs }, { cold: true });
    assert.equal(refused.code, 1); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
    assert.notEqual(rustRestore(inputs, pin).status, 0); assert.deepEqual(fs.readdirSync(path.dirname(output)), []);
  }
});
