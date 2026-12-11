import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_PERSONAL_MULTI_ENTRY_PROFILE_ID as multiEntry, V3_PERSONAL_THRESHOLD_PROFILE_ID as threshold }
  from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

// Cross-creation, J4.2/R4.11: kits created by each creator are restored, rotated, reshared and
// checked by the other language's reader, and both readers refuse the same mismatched or
// damaged inputs. The Rust creator takes the same canonical configuration as the JavaScript
// reader. Each language's sealed key backups also open in the other.
test('kits created by either language are maintained and restored by the other', {
  skip: (process.env.QV_M3_QUALIFY !== '1' && 'requires the packaged platform reader') || rustBinarySkip(),
}, async (t) => {
  const root = fs.mkdtempSync('/private/tmp/qv-cross-creation-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = (name) => { const p = path.join(root, name); fs.mkdirSync(p, { mode: 0o700 }); return p; };
  const home = dir('home');
  const reader = path.join(root, 'reader');
  fs.cpSync(process.env.QV_M3_READER, reader, { recursive: true });
  const js = createReaderCli({ reader, cwd: root, home, coldPolicy: '(version 1)(allow default)' });
  let configs = 0;
  const write = (value) => { const p = path.join(root, `config-${configs++}.json`); fs.writeFileSync(p, canonical(value), { mode: 0o600 }); return p; };
  const jsRun = (verb, value, options) => js(verb, write(value), options);
  // The Rust CLI: `--json v3 <verb...> --config <file>`, or restore's own flags; secrets on fd 3.
  const rustRun = (args, secret) => new Promise((resolve, reject) => {
    const child = spawn(rustCompanionBinary, ['--json', 'v3', ...args], { cwd: root, env: { HOME: home, PATH: '/usr/bin:/bin' },
      stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', (b) => { stdout += b; }); child.stderr.on('data', (b) => { stderr += b; });
    child.stdio[3].on('error', () => {}); child.stdio[3].end(secret ?? Buffer.alloc(0));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stderr, result: stdout.trim() ? JSON.parse(stdout.trim()) : null }));
  });
  const rust = (verb, value, secret) => rustRun([...verb, '--config', write(value)], secret);
  const lines = (...secrets) => Buffer.from(secrets.map((s) => `${s}\n`).join(''));
  const capsulesOf = (run) => run.result.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  const ok = (run) => { assert.equal(run.code, 0, JSON.stringify(run)); return run; };

  const original = Buffer.from(Array.from({ length: 30_000 }, (_, i) => (i * 7 + 3) & 0xff));
  const source = path.join(dir('source'), 'source.bin');
  fs.writeFileSync(source, original, { mode: 0o600 });
  const pins = (name) => [0, 1].map((i) => path.join(dir(`${name}-pin-${i}`), 'intent.json'));

  // Restores with both readers and compares the bytes; `keys` pairs a backup with its secret.
  let restores = 0;
  const restoreBoth = async (capsules, intent, keys = []) => {
    const outputs = [];
    for (const language of ['js', 'rust']) {
      const output = path.join(dir(`restore-${restores++}`), 'recovered.bin');
      const secret = keys.length ? lines(...keys.map(([, s]) => s)) : undefined;
      const run = language === 'js'
        ? await jsRun('restore', { capsules, intent, keyBackup: keys.map(([b]) => b), keyRef: keys.map(([b]) => `${b}.public-ref.json`), output },
          { secret: secret ? secret.subarray(0, -1) : Buffer.alloc(0), binarySecret: !secret })
        : await rustRun(['restore', '--capsule', ...capsules, '--intent', intent, '--output', output,
          ...keys.flatMap(([b]) => ['--key-backup', b, '--key-ref', `${b}.public-ref.json`])], secret);
      outputs.push({ language, run, output });
    }
    return outputs;
  };
  const recovers = async (capsules, intent, keys) => {
    for (const { language, run, output } of await restoreBoth(capsules, intent, keys)) {
      assert.equal(run.code, 0, `${language}: ${JSON.stringify(run)}`);
      assert.deepEqual(fs.readFileSync(output), original, language);
    }
  };
  const refusedByBoth = async (name, capsules, intent, keys) => {
    for (const { language, run, output } of await restoreBoth(capsules, intent, keys)) {
      assert.notEqual(run.code, 0, `${name}: ${language} restored`);
      assert.equal(fs.existsSync(output), false, `${name}: ${language} left output`);
    }
  };

  // One key provisioned by each language, under generated-format synthetic secrets.
  const rustSecret = 'a'.repeat(64), jsSecret = 'b'.repeat(64);
  const rustKey = path.join(dir('rust-key'), 'key.p8'), jsKey = path.join(dir('js-key'), 'key.p8');
  assert.equal(ok(await rust(['provision-key'], { keyBackupOutput: rustKey }, lines(rustSecret))).result.keyProvisioned, true);
  assert.equal(ok(await jsRun('provision-key', { keyBackupOutput: jsKey }, { secret: Buffer.from(jsSecret) })).result.keyProvisioned, true);

  // Owner key, both ways: each creator opens the other's backup and re-seals it, and that
  // re-sealed backup opens in the other reader.
  const rustOwner = path.join(dir('rust-owner-key'), 'owner.p8'), rustOwnerPins = pins('rust-owner');
  const rustKit = capsulesOf(ok(await rust(['create'], { acknowledgeIndependentRetention: true, capsuleDirectory: dir('rust-owner-caps'),
    keyBackup: jsKey, keyBackupOutput: rustOwner, keyRef: `${jsKey}.public-ref.json`, pinOutputs: rustOwnerPins, source }, lines(jsSecret))));
  const jsOwner = path.join(dir('js-owner-key'), 'owner.p8'), jsOwnerPins = pins('js-owner');
  const jsKit = capsulesOf(ok(await jsRun('create', { acknowledgeIndependentRetention: true, capsuleDirectory: dir('js-owner-caps'),
    keyBackup: rustKey, keyBackupOutput: jsOwner, keyRef: `${rustKey}.public-ref.json`, pinOutputs: jsOwnerPins, source },
  { secret: Buffer.from(rustSecret) })));
  await recovers(rustKit.slice(1), rustOwnerPins[0], [[rustOwner, jsSecret]]);
  await recovers([jsKit[0], jsKit[2]], jsOwnerPins[0], [[jsOwner, rustSecret]]);

  // Rotation, both ways: each reader moves one of the other creator's carriers to the other key
  // in its class, and the moved carrier recovers beside an untouched one.
  const rotated = (name) => path.join(dir(name), 'capsule.qvcs');
  const rustMoved = rotated('rust-rotated');
  const rustRotation = ok(await rust(['rotate'], { capsule: jsKit[0], intent: jsOwnerPins[0], keyBackup: jsOwner,
    keyRef: `${jsOwner}.public-ref.json`, newPublicKey: `${jsKey}.public-key.der`, output: rustMoved }, lines(rustSecret)));
  assert.equal(rustRotation.result.rotated, true);
  assert.equal(fs.statSync(rustMoved).size, fs.statSync(jsKit[0]).size);
  await recovers([rustMoved, jsKit[1]], jsOwnerPins[0], [[jsKey, jsSecret], [jsOwner, rustSecret]]);
  const jsMoved = rotated('js-rotated');
  const jsRotation = ok(await jsRun('rotate', { capsule: rustKit[0], intent: rustOwnerPins[0], keyBackup: rustOwner,
    keyRef: `${rustOwner}.public-ref.json`, newPublicKey: `${rustKey}.public-key.der`, output: jsMoved }, { secret: Buffer.from(jsSecret) }));
  assert.equal(jsRotation.result.rotated, true);
  assert.equal(fs.statSync(jsMoved).size, fs.statSync(rustKit[0]).size);
  await recovers([jsMoved, rustKit[2]], rustOwnerPins[0], [[rustKey, rustSecret], [rustOwner, jsSecret]]);

  // Transparent threshold, both ways, then a reshare by the other language that the first
  // language's check-reshare verifies.
  const owner = generateKeyPairSync('ml-dsa-87');
  const ownerPublicKey = path.join(root, 'owner.spki');
  fs.writeFileSync(ownerPublicKey, owner.publicKey.export({ type: 'spki', format: 'der' }));
  const signingKey = owner.privateKey.export({ type: 'pkcs8', format: 'der' });
  t.after(() => signingKey.fill(0));
  const thresholdKit = async (creator, name) => {
    const pinOutputs = pins(name);
    const config = { acknowledgeIndependentRetention: true, capsuleDirectories: [0, 1, 2].map((i) => dir(`${name}-${i}`)),
      pinOutputs, source, threshold: 2 };
    const run = creator === 'rust' ? await rust(['create', '--profile', threshold], config)
      : await jsRun(['create', '--profile', threshold], config);
    return { capsules: capsulesOf(ok(run)), pin: pinOutputs[0] };
  };
  const rustThreshold = await thresholdKit('rust', 'rust-threshold');
  const jsThreshold = await thresholdKit('js', 'js-threshold');
  await recovers([rustThreshold.capsules[0], rustThreshold.capsules[2]], rustThreshold.pin);
  await recovers(jsThreshold.capsules.slice(1), jsThreshold.pin);
  const reshare = async (resharer, kit, name, count, successorThreshold) => {
    const pinOutputs = pins(name), receiptOutput = path.join(dir(`${name}-receipt`), 'receipt.json');
    const config = { acknowledgeIndependentRetention: true, capsuleDirectories: Array.from({ length: count }, (_, i) => dir(`${name}-${i}`)),
      capsules: kit.capsules.slice(0, 2), intent: kit.pin, ownerPublicKey, pinOutputs, receiptOutput, threshold: successorThreshold };
    const run = ok(resharer === 'rust' ? await rust(['reshare'], config, signingKey)
      : await jsRun('reshare', config, { secret: signingKey, binarySecret: true }));
    assert.equal(run.result.reshared, true);
    return { capsules: capsulesOf(run), pin: pinOutputs[0], receipt: receiptOutput };
  };
  const check = async (checker, predecessor, successor, publicKey = ownerPublicKey) => {
    const config = { intent: predecessor.pin, ownerPublicKey: publicKey, receipt: successor.receipt, successorIntent: successor.pin };
    return checker === 'rust' ? rust(['check-reshare'], config) : jsRun('check-reshare', config, { binarySecret: true });
  };
  const byJs = await reshare('js', rustThreshold, 'js-reshare', 4, 3);
  const byRust = await reshare('rust', jsThreshold, 'rust-reshare', 5, 3);
  for (const packet of [byJs.receipt, byRust.receipt]) {
    const header = fs.readFileSync(packet).subarray(0, 24);
    assert.equal(header.subarray(0, 4).toString('ascii'), 'QVSG');
    assert.equal(header.readUInt16BE(10), 1);
  }
  for (const [predecessor, successor] of [[rustThreshold, byJs], [jsThreshold, byRust]]) {
    for (const checker of ['rust', 'js']) {
      assert.equal(ok(await check(checker, predecessor, successor)).result.continuityVerified, true, checker);
      const swapped = { pin: successor.pin }, reversed = { pin: predecessor.pin, receipt: successor.receipt };
      assert.notEqual((await check(checker, swapped, reversed)).code, 0, checker);
    }
    await recovers([successor.capsules[0], successor.capsules[1], successor.capsules.at(-1)], successor.pin);
  }
  const stranger = path.join(root, 'stranger.spki');
  fs.writeFileSync(stranger, generateKeyPairSync('ml-dsa-87').publicKey.export({ type: 'spki', format: 'der' }));
  for (const checker of ['rust', 'js']) assert.notEqual((await check(checker, jsThreshold, byRust, stranger)).code, 0, checker);

  // Multi-entry, Rust-created, restored as a tree by the JavaScript reader.
  const second = path.join(dir('second'), 'second.bin');
  fs.writeFileSync(second, Buffer.from('second entry\n'.repeat(50)), { mode: 0o600 });
  const multiPins = pins('multi');
  const multi = capsulesOf(ok(await rust(['create', '--profile', multiEntry, '--custody', 'transparent'], {
    acknowledgeIndependentRetention: true, capsuleDirectory: dir('multi-caps'), pinOutputs: multiPins, sources: [
      { logicalName: 'docs/b.txt', mediaType: 'text/plain', source: second },
      { logicalName: 'docs/a.bin', mediaType: 'application/octet-stream', source }] })));
  const tree = path.join(dir('multi-restore'), 'tree');
  ok(await jsRun('restore', { capsules: multi.slice(0, 2), intent: multiPins[0], keyBackup: [], keyRef: [], output: tree,
    outputMode: 'directory' }, { binarySecret: true }));
  assert.deepEqual(fs.readFileSync(path.join(tree, 'docs/a.bin')), original);
  assert.deepEqual(fs.readFileSync(path.join(tree, 'docs/b.txt')), fs.readFileSync(second));

  // One case per refusal class, refused by both readers with no output.
  const tampered = path.join(dir('tampered'), 'capsule.qvct');
  const flipped = fs.readFileSync(rustThreshold.capsules[1]); flipped[flipped.length - 100] ^= 1;
  fs.writeFileSync(tampered, flipped);
  await refusedByBoth('below threshold', [rustThreshold.capsules[0]], rustThreshold.pin);
  await refusedByBoth('foreign pin', rustThreshold.capsules.slice(0, 2), jsThreshold.pin);
  await refusedByBoth('mixed cohorts', [rustThreshold.capsules[0], jsThreshold.capsules[1]], rustThreshold.pin);
  await refusedByBoth('tampered capsule', [rustThreshold.capsules[0], tampered], rustThreshold.pin);
  await refusedByBoth('successor under predecessor pin', byRust.capsules.slice(0, 3), jsThreshold.pin);
  await refusedByBoth('wrong key', rustKit.slice(1), rustOwnerPins[0], [[rustKey, rustSecret]]);
  await refusedByBoth('wrong secret', jsKit.slice(1), jsOwnerPins[0], [[jsOwner, jsSecret]]);
});
