import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from '../helpers/v3-m3-reader-cli.mjs';

// Platform suite: drives the built reader, as three custodians and an owner would.
if (process.env.QV_M3_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const reader = process.env.QV_M3_READER;
if (!reader) throw new Error('QV_M3_READER must name a freshly built offline reader');
const root = fs.mkdtempSync('/private/tmp/qv-m3-custodian-cli-');
const home = path.join(root, 'fresh-home'); fs.mkdirSync(home, { mode: 0o700 });
const creator = path.join(root, 'creator-machine'); fs.mkdirSync(creator, { mode: 0o700 });
const coldPolicy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(creator)}))`;
const cli = createReaderCli({ reader, cwd: root, home, coldPolicy });
// Public synthetic values in the required generated-secret format; never real secrets.
const secrets = ['1', '2', '3'].map((digit) => digit.repeat(64));
const source = new Uint8Array(65536).fill(0x3d);
const expectedDigest = createHash('sha3-512').update(source).digest('hex');
const writeConfig = (name, value) => { const p = path.join(root, name); fs.writeFileSync(p, canonical(value)); return p; };
const sha = (file) => createHash('sha3-512').update(fs.readFileSync(file)).digest('hex');
let custodians, kit, pin;

before(async () => {
  custodians = [];
  for (const [index, secret] of secrets.entries()) {
    const home = path.join(root, `custodian-${index}`); fs.mkdirSync(home, { mode: 0o700 });
    const backup = path.join(home, 'key.p8');
    const provisioned = await cli('provision-key', writeConfig(`provision-${index}.json`, { keyBackupOutput: backup }), { secret: Buffer.from(secret) });
    assert.equal(provisioned.code, 0, JSON.stringify(provisioned));
    assert.equal(provisioned.result.keyProvisioned, true);
    assert.deepEqual(provisioned.result.outputs.map((o) => o.kind), ['protected-key', 'public-key-reference', 'public-key']);
    custodians.push({ secret, backup, ref: `${backup}.public-ref.json`, publicKey: `${backup}.public-key.der`,
      refDigest: JSON.parse(fs.readFileSync(`${backup}.public-ref.json`, 'utf8')).digestValue });
  }
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

const layout = (name) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  for (const p of ['capsules', 'pin-a', 'pin-b', 'restore']) fs.mkdirSync(path.join(r, p), { mode: 0o700 });
  return { r, capsuleDirectory: path.join(r, 'capsules'), pinOutputs: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const keys = (...picked) => ({ keyBackup: picked.map((i) => custodians[i].backup), keyRef: picked.map((i) => custodians[i].ref) });
const secretsOf = (...picked) => Buffer.from(picked.map((i) => custodians[i].secret).join('\n'));

test('three custodians provision their own keys; the creator needs only their public keys', async () => {
  assert.equal(new Set(custodians.map((c) => c.refDigest)).size, 3);
  for (const c of custodians) assert.equal(fs.readFileSync(c.publicKey).length, 1590);
  const d = layout('kit');
  fs.writeFileSync(path.join(creator, 'source.bin'), source);
  const created = await cli('create-custodian', writeConfig('create-custodian.json', { acknowledgeIndependentRetention: true,
    capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs, publicKeys: custodians.map((c) => c.publicKey),
    source: path.join(creator, 'source.bin') }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const result = created.result;
  assert.equal(result.kitComplete, true);
  assert.deepEqual([result.custodyMode, result.openingKeyConcentration, result.creatorHoldsOpeningKey],
    ['custodian-keys', 'one-distinct-key-per-capsule', false]);
  assert.deepEqual(result.outputs.map((o) => o.kind), ['capsule', 'capsule', 'capsule', 'cohort-pin', 'cohort-pin']);
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => o.custodianKeyRef), custodians.map((c) => c.refDigest));
  assert.equal(result.reconstructionCheck.fullSet, true);
  assert.deepEqual(result.readback, { framing: 3, byteIdentical: 3, capsules: 3 });
  assert.equal(fs.readdirSync(d.capsuleDirectory).length, 3);
  kit = { ...d, capsules: result.outputs.slice(0, 3).map((o) => o.outputPath) };
  pin = d.pinOutputs[1];
  fs.rmSync(creator, { recursive: true });
});

test('any two custodians recover in a cold process with their own capsules, keys and secrets; one does not', async () => {
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    const output = path.join(kit.r, 'restore', `pair-${a}${b}`);
    const recovered = await cli('recover', writeConfig(`recover-${a}${b}.json`, { capsules: [kit.capsules[a], kit.capsules[b]],
      intent: pin, ...keys(a, b), output }), { cold: true, secret: secretsOf(a, b) });
    assert.equal(recovered.code, 0, JSON.stringify(recovered));
    assert.deepEqual(recovered.result.inputs, ['opened', 'opened']);
    assert.equal(sha(output), expectedDigest);
    assert.deepEqual(fs.readdirSync(home), []);
  }
  // With all three capsules but only two custodians present, the third reports locked and the rest recover.
  const output = path.join(kit.r, 'restore', 'all-capsules-two-keys');
  const partial = await cli('recover', writeConfig('recover-partial.json', { capsules: kit.capsules, intent: pin, ...keys(0, 2), output }),
    { cold: true, secret: secretsOf(0, 2) });
  assert.equal(partial.code, 0, JSON.stringify(partial));
  assert.deepEqual(partial.result.inputs, ['opened', 'locked-or-corrupt', 'opened']);
  // One custodian, with every capsule and the pin, is below the threshold.
  const single = path.join(kit.r, 'restore', 'one-custodian');
  const alone = await cli('recover', writeConfig('recover-one.json', { capsules: kit.capsules, intent: pin, ...keys(1), output: single }),
    { cold: true, secret: secretsOf(1) });
  assert.equal(alone.code, 1); assert.equal(alone.result.error, 'locked-or-incomplete');
  assert.deepEqual(alone.result.inputs, ['locked-or-corrupt', 'opened', 'locked-or-corrupt']);
  assert.equal(fs.existsSync(single), false);
});

test('each custodian confirms their own capsule through verify, with nothing else', async () => {
  for (const index of [0, 1, 2]) {
    const confirmed = await cli('verify', writeConfig(`verify-${index}.json`, { capsules: [kit.capsules[index]], intent: pin, ...keys(index) }),
      { cold: true, secret: secretsOf(index) });
    // A single capsule is below the threshold, so this reports not recoverable; `opened` is the confirmation.
    assert.equal(confirmed.code, 1);
    assert.deepEqual(confirmed.result.inputs, ['opened']);
    assert.equal(confirmed.result.recoverable, false);
    const other = await cli('verify', writeConfig(`verify-wrong-${index}.json`, { capsules: [kit.capsules[index]], intent: pin, ...keys((index + 1) % 3) }),
      { cold: true, secret: secretsOf((index + 1) % 3) });
    assert.deepEqual(other.result.inputs, ['locked-or-corrupt']);
  }
  const both = await cli('verify', writeConfig('verify-pair.json', { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin, ...keys(0, 2) }),
    { cold: true, secret: secretsOf(0, 2) });
  assert.equal(both.code, 0, JSON.stringify(both));
  assert.deepEqual(both.result.inputs, ['opened', 'opened']); assert.equal(both.result.recoverable, true);
});

test('secrets are matched to keys by order, and the key lists are validated before any secret is read', async () => {
  const output = path.join(kit.r, 'restore', 'swapped');
  const swapped = await cli('recover', writeConfig('recover-swapped.json', { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin,
    ...keys(0, 2), output }), { cold: true, secret: secretsOf(2, 0) });
  assert.equal(swapped.code, 1); assert.equal(swapped.result.error, 'locked-or-incomplete');
  assert.equal(fs.existsSync(output), false);
  // One secret line where two are needed, a malformed second secret, and a missing separator are secret-input faults.
  for (const secret of [secretsOf(0), Buffer.from(`${custodians[0].secret}\nnot a generated secret`), Buffer.from(`${custodians[0].secret}x${custodians[2].secret}`)]) {
    const refused = await cli('recover', writeConfig('recover-secret.json', { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin,
      ...keys(0, 2), output }), { cold: true, secret });
    assert.equal(refused.result.error, 'secret-input-invalid'); assert.equal(fs.existsSync(output), false);
  }
  const base = { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin, output };
  for (const [name, extra, expected] of [
    ['mismatched', { keyBackup: keys(0, 2).keyBackup, keyRef: keys(0).keyRef }, { error: 'invalid-configuration' }],
    ['four', { keyBackup: [0, 1, 2, 0].map((i) => custodians[i].backup), keyRef: [0, 1, 2, 0].map((i) => custodians[i].ref) }, { error: 'invalid-configuration' }],
    ['empty', { keyBackup: [], keyRef: [] }, { error: 'invalid-configuration' }],
    ['repeated', { keyBackup: keys(0, 0).keyBackup, keyRef: keys(0, 0).keyRef }, { error: 'input-unusable', input: 'keyRef' }],
  ]) {
    const refused = await cli('recover', writeConfig(`recover-${name}.json`, { ...base, ...extra }), { cold: true, secret: secretsOf(0, 2) });
    const { error, input } = refused.result;
    assert.deepEqual(input === undefined ? { error } : { error, input }, expected, name);
    assert.equal(refused.code, 1); assert.equal(fs.existsSync(output), false);
  }
});

test('a repeated, truncated or non-canonical custodian public key is refused before anything is written', async () => {
  const bytes = fs.readFileSync(custodians[0].publicKey);
  const truncated = path.join(root, 'truncated.der'); fs.writeFileSync(truncated, bytes.subarray(0, 1589));
  const noncanonical = path.join(root, 'noncanonical.der'); fs.writeFileSync(noncanonical, Buffer.concat([bytes.subarray(0, 22), Buffer.alloc(1568, 0xff)]));
  const foreignWrapper = path.join(root, 'foreign-wrapper.der'); fs.writeFileSync(foreignWrapper, Buffer.concat([Buffer.alloc(22, 1), bytes.subarray(22)]));
  const other = custodians.map((c) => c.publicKey);
  fs.mkdirSync(path.join(root, 'creator-again'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-again', 'source.bin'), source);
  for (const [name, publicKeys] of [['repeated', [other[0], other[1], other[0]]], ['truncated', [other[0], truncated, other[2]]],
    ['noncanonical', [other[0], other[1], noncanonical]], ['wrapper', [other[0], other[1], foreignWrapper]]]) {
    const d = layout(`refused-${name}`);
    const refused = await cli('create-custodian', writeConfig(`refused-${name}.json`, { acknowledgeIndependentRetention: true,
      capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs, publicKeys, source: path.join(root, 'creator-again', 'source.bin') }));
    assert.equal(refused.code, 1, name); assert.deepEqual([refused.result.error, refused.result.input], ['input-unusable', 'publicKeys'], name);
    assert.deepEqual([d.capsuleDirectory, ...d.pinOutputs.map((p) => path.dirname(p))].map((p) => fs.readdirSync(p).length), [0, 0, 0]);
  }
  // Two keys, or four, are a configuration error.
  const d = layout('refused-count');
  for (const publicKeys of [other.slice(0, 2), [...other, other[0]]]) {
    const refused = await cli('create-custodian', writeConfig('refused-count.json', { acknowledgeIndependentRetention: true,
      capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs, publicKeys, source: path.join(root, 'creator-again', 'source.bin') }));
    assert.equal(refused.result.error, 'invalid-configuration');
  }
});

}
