import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { PERSONAL_THRESHOLD_PROFILE_ID as personal } from '../../src/core/crypto/archive-objects/archive-state.js';
import { selectSelfCheckSubsets as subsets } from '../../src/core/cli/lib/node-kit-transaction.js';
import { createReaderCli } from '../helpers/reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

test('owner-signed same-state threshold handoff and cold old/new restore with both readers', {
  skip: (process.env.QV_QUALIFY !== '1' && 'requires the packaged platform reader') || rustBinarySkip(),
}, async (t) => {
  const root = fs.mkdtempSync('/private/tmp/qv-personal-reshare-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = (name) => { const p = path.join(root, name); fs.mkdirSync(p, { mode: 0o700 }); return p; };
  const creator = dir('creator'), home = dir('home'), output = path.join(dir('restore'), 'out');
  const source = path.join(creator, 'source');
  const original = Buffer.from('personal resharing fixture\n'.repeat(137));
  fs.writeFileSync(source, original, { mode: 0o600 });
  const policy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(creator)}))`;
  const reader = path.join(root, 'reader');
  fs.cpSync(process.env.QV_READER, reader, { recursive: true });
  const cli = createReaderCli({ reader, cwd: root, home, coldPolicy: policy });
  const rust = path.join(root, 'qvault-cli');
  fs.copyFileSync(rustCompanionBinary, rust);
  const rustRestore = (inputs, intent) => spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'restore',
    '--capsule', ...inputs, '--intent', intent, '--output', output], { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' } });
  const config = path.join(root, 'config.json');
  const call = async (verb, options, args) => { fs.writeFileSync(config, canonical(options), {mode: 0o600}); return cli(verb, config, args); };
  // Both verifiers need independent pins for both components. The embedded key is never sufficient.
  const { candidateSuiteId, syntheticNativeKeys, vectorUrl } = await import('../experiments/composite-qsig/generate.mjs');
  const files = {};
  const put = (name, bytes) => { const file = path.join(root, name); fs.writeFileSync(file, bytes, { mode: 0o600 }); return file; };
  const originalCorpus = new URL('../../docs/schema/corpus/v3/m2/personal-reshare/', import.meta.url);
  files.intent = put('fixture-old', fs.readFileSync(new URL('old.json', originalCorpus)));
  files.successorIntent = put('fixture-new', fs.readFileSync(new URL('new.json', originalCorpus)));
  const legacy = { ...files,
    ownerPublicKey: put('legacy-owner', Buffer.from(JSON.parse(fs.readFileSync(new URL('owner-spki.json', originalCorpus))).spkiDerHex, 'hex')),
    receipt: put('legacy-receipt', fs.readFileSync(new URL('receipt.json', originalCorpus))) };
  const historicalReceiptProfile = 'QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1';
  for (const [request, valid] of [[legacy, false], [{ ...legacy, historicalReceiptProfile }, true],
    [{ ...legacy, historicalReceiptProfile, successorIntent: legacy.intent }, false],
    [{ ...legacy, historicalReceiptProfile: 'unknown' }, false]]) {
    const result = await call('check-reshare', request, { cold: true });
    assert.equal(result.code === 0, valid, JSON.stringify(result));
    const atom = spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'check-reshare', '--config', config],
      { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' } });
    assert.equal(atom.status === 0, valid, atom.stdout.toString());
  }
  const owners = syntheticNativeKeys().map(k => createPublicKey(k).export({ format: 'der', type: 'spki' }));
  files.ownerPublicKey = put('fixture-ml', owners[0]);
  files.ownerSlhPublicKey = put('fixture-slh', owners[1]);
  files.receiptSuiteId = candidateSuiteId;
  for (const [name, url] of [['noble', vectorUrl], ['rust', new URL('./rust.qsig', vectorUrl)]]) {
    files.receipt = put('fixture-' + name, fs.readFileSync(url));
    for (const [request, valid] of [[files, true], [{ ...files, ownerSlhPublicKey: files.ownerPublicKey }, false],
      [{ ...files, successorIntent: files.intent }, false]]) {
      const result = await call('check-reshare', request, { cold: true });
      assert.equal(result.code === 0, valid, JSON.stringify(result));
      const atom = spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'check-reshare', '--config', config],
        { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' } });
      assert.equal(atom.status === 0, valid, atom.stdout.toString());
    }
  }
  const oldThreshold = 3, oldCount = 4;
  const oldDirs = Array.from({ length: oldCount }, (_, i) => dir('old'+i));
  const oldPins = [0, 1].map((i) => path.join(dir('oldpin'+i), 'intent'));
  const old = await call(['create', '--profile', personal], { acknowledgeIndependentRetention: true, capsuleDirectories: oldDirs,
    pinOutputs: oldPins, threshold: oldThreshold, source });
  assert.equal(old.code, 0, JSON.stringify(old));
  const capsules = old.result.outputs.filter((out) => out.kind === 'capsule').map((out) => out.outputPath);
  const newDirs = [0, 1, 2].map((i) => dir('new'+i)), pins = [0, 1].map((i) => path.join(dir('newpin'+i), 'intent'));
  const ownerPublicKey = path.join(root, 'owner.der'), owner = generateKeyPairSync('ml-dsa-87');
  fs.writeFileSync(ownerPublicKey, owner.publicKey.export({ type: 'spki', format: 'der' }));
  const privateKey = owner.privateKey.export({ type: 'pkcs8', format: 'der' });
  t.after(() => privateKey.fill(0));
  const secret = { cold: true, secret: privateKey, binarySecret: true };
  const receipt = path.join(dir('handoff'), 'receipt');
  const request = { acknowledgeIndependentRetention: true, capsuleDirectories: newDirs, capsules: capsules.slice(0,3),
    intent: oldPins[0], ownerPublicKey, pinOutputs: pins, receiptOutput: receipt, threshold: 2 };
  const wrong = generateKeyPairSync('ml-dsa-87').privateKey.export({ type: 'pkcs8', format: 'der' });
  try {
    for (const [options, credentials] of [[{ ...request, capsules: capsules.slice(0,2) }, secret],
      [{ ...request, capsules: [capsules[0],capsules[0],capsules[1],capsules[2]] }, secret],
      [{ ...request, capsuleDirectories: [newDirs[0],newDirs[0],newDirs[1]] }, secret], [request, {...secret,secret: wrong}],
      [request, {...secret,binarySecret: false}]]) {
      assert.equal((await call('reshare', options, credentials)).code, 1);
      assert.ok([...newDirs, ...pins.map(path.dirname), path.dirname(receipt)].every((d) => fs.readdirSync(d).length === 0));
    }
  } finally { wrong.fill(0); }
  const transition = await call('reshare', request, secret);
  assert.equal(transition.code, 0, JSON.stringify(transition));
  assert.equal(transition.result.subsetsChecked, 3);
  const delivered = transition.result.outputs.filter((e) => e.kind === 'capsule').map((e) => e.outputPath);
  const verify = { intent: oldPins[0], ownerPublicKey, receipt, successorIntent: pins[0] };
  assert.notEqual((await call('check-reshare', { ...verify, historicalReceiptProfile }, { cold: true })).code, 0);
  assert.equal((await call('check-reshare', verify, { cold: true })).result.continuityVerified, true);
  // The Rust reader checks the same suite-1 receipt from the same configuration.
  const rustCheck = () => spawnSync('/usr/bin/sandbox-exec', ['-p', policy, rust, '--json', 'check-reshare', '--config', config],
    { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' } });
  const independentReceipt = rustCheck();
  assert.equal(independentReceipt.status, 0, independentReceipt.stdout.toString());
  const altered = fs.readFileSync(receipt);
  assert.equal(altered.subarray(0, 4).toString('ascii'), 'QVSG');
  const inputLength = altered.readUInt32BE(12);
  const body = JSON.parse(altered.subarray(24, 24 + inputLength));
  body.continuityRecord.stateRef.digestValue = '11'.repeat(64);
  const changedInput = canonical(body);
  assert.equal(changedInput.length, inputLength);
  altered.set(changedInput, 24);
  const other = path.join(root, 'changed'); fs.writeFileSync(other, altered);
  assert.equal((await call('check-reshare', { ...verify, receipt: other }, {cold:true})).code, 1);
  assert.notEqual(rustCheck().status, 0);
  assert.equal((await call('check-reshare', { ...verify, successorIntent: oldPins[1] }, {cold:true})).code, 1);
  for (const [selected, pin, t] of [[capsules,oldPins[0],3],[delivered,pins[1],2]]) {
    for (const list of subsets(selected.length,t).subsets) {
      const group = list.map((i) => selected[i]);
      const ok = await call('restore', { capsules: group, intent: pin, keyBackup: [], keyRef: [], output }, {cold:true});
      assert.equal(ok.code,0,JSON.stringify(ok)); assert.deepEqual(fs.readFileSync(output), original); fs.unlinkSync(output);
      const independent = rustRestore(group, pin); assert.equal(independent.status,0,independent.stderr.toString());
      assert.deepEqual(fs.readFileSync(output),original); fs.unlinkSync(output);
    }
  }
  for (const [group,pin] of [[delivered.slice(0,1),pins[0]], [[capsules[0],delivered[1],delivered[2]],pins[1]], [delivered,oldPins[0]]]) {
    assert.notEqual((await call('restore',{capsules:group,intent:pin,keyBackup:[],keyRef:[],output},{cold:true})).code,0);
    assert.notEqual(rustRestore(group,pin).status,0);
    assert.deepEqual(fs.readdirSync(path.dirname(output)),[]);
  }
});
