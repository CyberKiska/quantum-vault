import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_PERSONAL_MULTI_ENTRY_PROFILE_ID as profile } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { validateV3MultiEntryNames } from '../../src/core/crypto/v3/m2/qvrp.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';
import { rustBinarySkip, rustCompanionBinary } from '../helpers/rust-companion.mjs';

test('multi-entry creation rejects ambiguous path trees and accepts private siblings in either order', () => {
  const names = (...paths) => paths.map((logicalName) => ({ logicalName, mediaType: null }));
  for (const unsafe of ['../x', '/etc', 'q//d', 'a/../b', 'a/./b', 'x\\y', 'a\0b', 'é', 'e\u0301', 'aux.txt']) {
    assert.throws(() => validateV3MultiEntryNames(names('ok.bin', unsafe)));
  }
  for (const root of ['docs', 'a', 'A1']) {
    for (const leaf of ['b', 'C2', 'D.txt']) {
      for (
        const [a, b] of [[root, root + '/' + leaf], [root, root.toUpperCase()], [root, root], [
          root.toLowerCase() + '/one',
          root.toUpperCase() + '/two',
        ]]
      ) {
        assert.throws(() => validateV3MultiEntryNames(names(a, b)));
        assert.throws(() => validateV3MultiEntryNames(names(b, a)));
      }
      assert.doesNotThrow(() => validateV3MultiEntryNames(names(root + '/' + leaf, root + '/another')));
    }
  }
  for (const count of [0, 1, 17]) {
    assert.throws(() => validateV3MultiEntryNames(names(...Array.from({ length: count }, (_, i) => 'n' + i))));
  }
});

test('all custody modes create multi-entry kits recoverable by both offline readers from each minimum pair', {
  skip: (process.env.QV_M3_QUALIFY !== '1' && 'requires both packaged platform readers') || rustBinarySkip(),
}, async (t) => {
  const root = fs.mkdtempSync('/private/tmp/qv-multifile-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = (name) => {
    const p = path.join(root, name);
    fs.mkdirSync(p, { mode: 0o700 });
    return p;
  };
  const creator = dir('creator'), home = dir('home'), dest = dir('dest'), reader = path.join(root, 'js');
  fs.cpSync(process.env.QV_M3_READER, reader, { recursive: true });
  const rust = path.join(root, 'rust');
  fs.copyFileSync(rustCompanionBinary, rust);
  fs.chmodSync(rust, 0o700);
  const policy =
    `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${
      JSON.stringify(creator)
    }))`;
  const cli = createReaderCli({ reader, cwd: root, home, coldPolicy: policy });
  const config = path.join(root, 'config.json');
  const command = (args, doc, options = {}) => {
    fs.writeFileSync(config, canonical(doc));
    return cli(args, config, options);
  };
  const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
  const sourceNames = ['private/sub/data.bin', 'empty.bin', 'private/other.txt'];
  const entries = [Buffer.alloc(66_003, 0xa7), Buffer.alloc(0), Buffer.from('synthetic private content')];
  const expected = entries.map(digest);
  const sources = entries.map((bytes, i) => {
    const source = path.join(creator, 'input-' + i);
    fs.writeFileSync(source, bytes);
    return { source, logicalName: sourceNames[i], mediaType: null };
  });
  const keys = [];
  for (let i = 0; i < 3; i++) {
    const backup = path.join(dir('key-' + i), 'backup.p8'), secret = Buffer.from(randomBytes(32).toString('hex'));
    const provision = await command('provision-key', { keyBackupOutput: backup }, { secret });
    assert.equal(provision.code, 0, JSON.stringify(provision));
    keys.push({ backup, ref: backup + '.public-ref.json', publicKey: backup + '.public-key.der', secret });
  }
  t.after(() => keys.forEach((key) => key.secret.fill(0)));
  async function rustRestore(capsules, intent, chosen, output) {
    const args = [
      '-p',
      policy,
      rust,
      '--json',
      'v3',
      'restore',
      '--capsule',
      ...capsules,
      '--intent',
      intent,
      '--output',
      output,
      '--output-directory',
    ];
    for (const key of chosen) args.push('--key-backup', key.backup, '--key-ref', key.ref);
    const child = spawn('/usr/bin/sandbox-exec', args, {
      cwd: root,
      env: { HOME: home, PATH: '/usr/bin:/bin' },
      stdio: ['ignore', 'pipe', 'pipe', 'pipe'],
    });
    let stderr = '', stdout = '';
    child.stdout.on('data', (b) => {
      stdout += b;
    });
    child.stderr.on('data', (b) => {
      stderr += b;
    });
    child.stdio[3].on('error', () => {});
    for (const key of chosen) {
      child.stdio[3].write(key.secret);
      child.stdio[3].write('\n');
    }
    child.stdio[3].end();
    const status = await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', resolve);
    });
    return { status, stderr, stdout };
  }
  const kits = [];
  for (const mode of ['owner-key', 'distinct-custodian', 'transparent']) {
    // Distinct custodians each receive a directory of their own.
    const capsuleDirectories = mode === 'distinct-custodian' ? [0, 1, 2].map((i) => dir(`caps-${mode}-${i}`)) : [dir('caps-' + mode)],
      pinOutputs = [0, 1].map((i) => path.join(dir('pin-' + mode + i), 'pin'));
    const opts = mode === 'owner-key'
      ? { keyBackup: keys[0].backup, keyRef: keys[0].ref, keyBackupOutput: path.join(dir('owner-copy'), 'key.p8') }
      : mode === 'distinct-custodian'
      ? { publicKeys: keys.map((key) => key.publicKey) }
      : {};
    const args = ['create', '--profile', profile, '--custody', mode],
      request = { sources, ...(mode === 'distinct-custodian' ? { capsuleDirectories } : { capsuleDirectory: capsuleDirectories[0] }),
        pinOutputs, acknowledgeIndependentRetention: true, ...opts };
    const secret = mode === 'owner-key' ? keys[0].secret : Buffer.alloc(0);
    const badSources = [sources[0], { ...sources[1], logicalName: sources[0].logicalName }];
    for (
      const invalid of [{ sources: badSources }, {
        sources: [sources[0], { ...sources[1], source: sources[0].source }],
      }, { sources: [sources[0]] }]
    ) {
      const bad = await command(args, { ...request, ...invalid }, { secret });
      assert.equal(bad.code, 1);
      assert.deepEqual(capsuleDirectories.flatMap((directory) => fs.readdirSync(directory)), []);
    }
    const created = await command(args, request, { secret });
    assert.equal(created.code, 0, JSON.stringify(created));
    assert.equal(created.result.kitDelivered ?? created.result.kitComplete, true);
    assert.equal(JSON.parse(fs.readFileSync(pinOutputs[0])).expectedArchiveStateProfileId, profile);
    const capsules = created.result.outputs.filter((file) => file.kind === 'capsule').map((file) => file.outputPath);
    for (const file of capsules) {
      for (const name of sourceNames) assert.equal(fs.readFileSync(file).includes(Buffer.from(name)), false);
    }
    if (mode === 'owner-key') {
      const legacyPin = path.join(home, 'legacy.json');
      const { expectedCohortRef } = JSON.parse(fs.readFileSync(pinOutputs[0]));
      fs.writeFileSync(legacyPin, canonical({ expectedCohortRef }));
      const output = path.join(dest,'refused-rotation');
      const rotated = await command('rotate', { capsule: capsules[0], intent: legacyPin,
        keyBackup: keys[0].backup, keyRef: keys[0].ref, newPublicKey: keys[1].publicKey, output }, { secret: keys[0].secret });
      assert.equal(rotated.code,1);
      assert.equal(fs.existsSync(output),false);
    }
    kits.push({ mode, capsules, pin: pinOutputs[0] });
  }
  fs.rmSync(creator, { recursive: true });
  function inspect(output) {
    for (let i = 0; i < sourceNames.length; i++) {
      const item = path.join(output, sourceNames[i]);
      assert.equal(digest(fs.readFileSync(item)), expected[i]);
      assert.equal(fs.statSync(item).mode & 0o777, 0o600);
    }
    assert.deepEqual(fs.readdirSync(output).sort(), ['empty.bin', 'private']);
  }
  for (const { mode, capsules, pin } of kits) {
    for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
      const chosen = mode === 'owner-key' ? [keys[0]] : mode === 'transparent' ? [] : [keys[a], keys[b]];
      const secret = Buffer.from(chosen.map((key) => key.secret.toString('ascii')).join('\n'));
      const inputs = [capsules[a], capsules[b]], output = path.join(dest, `js-${mode}-${a}${b}`);
      const request = {
        capsules: inputs,
        intent: pin,
        keyBackup: chosen.map((key) => key.backup),
        keyRef: chosen.map((key) => key.ref),
      };
      try {
        const verified = await command('verify', request, { cold: true, secret });
        assert.equal(verified.code, 0, JSON.stringify(verified));
        const recovered = await command('restore', { ...request, output, outputMode: 'directory' }, {
          cold: true,
          secret,
        });
        assert.equal(recovered.code, 0, JSON.stringify(recovered));
        inspect(output);
        const independent = path.join(dest, `rust-${mode}-${a}${b}`),
          observed = await rustRestore(inputs, pin, chosen, independent);
        assert.equal(observed.status, 0, observed.stderr + observed.stdout);
        inspect(independent);
        const duplicate = await command('restore', {
          ...request,
          capsules: [...inputs, inputs[0]],
          output: output + '-refused',
          outputMode: 'directory',
        }, { cold: true, secret });
        assert.equal(duplicate.code, 1);
        assert.equal(fs.existsSync(output + '-refused'), false);
      } finally {
        secret.fill(0);
      }
    }
  }
});
