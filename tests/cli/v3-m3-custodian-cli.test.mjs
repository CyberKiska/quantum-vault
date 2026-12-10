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
const secrets = ['1', '2', '3', '4'].map((digit) => digit.repeat(64));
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
    assert.match(provisioned.result.fingerprint, /^([0-9a-f]{4}-){7}[0-9a-f]{4}$/u);
    assert.deepEqual(provisioned.result.outputs.map((o) => o.kind), ['protected-key', 'public-key-reference', 'public-key']);
    custodians.push({ secret, backup, ref: `${backup}.public-ref.json`, publicKey: `${backup}.public-key.der`,
      refDigest: JSON.parse(fs.readFileSync(`${backup}.public-ref.json`, 'utf8')).digestValue, fingerprint: provisioned.result.fingerprint });
  }
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

const layout = (name, count = 3) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  const capsuleDirectories = Array.from({ length: count }, (_, i) => path.join(r, `capsule-${i}`));
  for (const p of [...capsuleDirectories, ...['pin-a', 'pin-b', 'restore'].map((p) => path.join(r, p))]) fs.mkdirSync(p, { mode: 0o700 });
  return { r, capsuleDirectories, pinOutputs: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const capsuleCount = (d) => d.capsuleDirectories.reduce((sum, p) => sum + fs.readdirSync(p).length, 0);
const listing = (d) => [capsuleCount(d), ...d.pinOutputs.map((p) => fs.readdirSync(path.dirname(p)).length)];
const keys = (...picked) => ({ keyBackup: picked.map((i) => custodians[i].backup), keyRef: picked.map((i) => custodians[i].ref) });
const secretsOf = (...picked) => Buffer.from(picked.map((i) => custodians[i].secret).join('\n'));

test('large distinct-custodian creator uses only public keys and cold recovery needs the chosen pair', async () => {
  const d = layout('large-distinct'), file = path.join(creator, 'large-source');
  const input = Buffer.alloc(2_200_001, 0x63);
  fs.writeFileSync(file, input);
  const config = { acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories,
    pinOutputs: d.pinOutputs, publicKeys: custodians.slice(0, 3).map(c => c.publicKey), source: file, resourceProfile: 'large' };
  const command = ['create', '--custody', 'distinct-custodian'];
  const duplicate = await cli(command, writeConfig('large-distinct-duplicate.json', { ...config, publicKeys: [config.publicKeys[0], ...config.publicKeys.slice(0, 2)] }));
  assert.equal(duplicate.result.error, 'input-unusable'); assert.deepEqual(listing(d), [0, 0, 0]);
  const created = await cli(command, writeConfig('large-distinct.json', config));
  assert.equal(created.code, 0, JSON.stringify(created));
  const kit = created.result, capsules = kit.outputs.filter(o => o.kind === 'capsule');
  assert.deepEqual([kit.kitDelivered, kit.kitComplete, kit.creatorHoldsOpeningKey, kit.custodianConfirmation], [true, false, false, 'pending']);
  assert.deepEqual(kit.readback, { framing: 3, byteIdentical: 3, capsules: 3 });
  assert.equal(kit.reconstructionCheck.basis, 'throwaway-key-copies-of-the-same-inner-capsules');
  assert.equal(kit.reconstructionCheck.fullSet, true); assert.deepEqual(kit.reconstructionCheck.subsets.map(row => row.recovered), [true, true, true]);
  assert.deepEqual(capsules.map(c => c.custodianKeyFingerprint), custodians.slice(0, 3).map(c => c.fingerprint));
  fs.unlinkSync(file);
  const output = path.join(d.r, 'restore', 'entry'), base = { capsules: [capsules[0].outputPath, capsules[2].outputPath],
    intent: d.pinOutputs[0], resourceProfile: 'large', output };
  const refused = await cli('restore', writeConfig('large-distinct-wrong-key.json', { ...base, ...keys(0, 1) }), { cold: true, secret: secretsOf(0, 1) });
  assert.equal(refused.code, 1); assert.equal(fs.existsSync(output), false);
  const restored = await cli('restore', writeConfig('large-distinct-right-key.json', { ...base, ...keys(0, 2) }), { cold: true, secret: secretsOf(0, 2) });
  assert.equal(restored.code, 0, JSON.stringify(restored)); assert.deepEqual(fs.readFileSync(output), input);
});

for (const threshold of [2, 3]) test(`large distinct custodians recover a delivered ${threshold}-of-4 set`, async () => {
  const d = layout('large-distinct-four-' + threshold, 4), file = path.join(creator, 'four-' + threshold);
  const input = Buffer.alloc(120_001, threshold); fs.writeFileSync(file, input);
  const config = { acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, threshold,
    pinOutputs: d.pinOutputs, publicKeys: custodians.map(c => c.publicKey), source: file, resourceProfile: 'large' };
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('four-distinct-' + threshold, config));
  assert.equal(created.code, 0, JSON.stringify(created));
  const { outputs, reconstructionCheck } = created.result;
  assert.equal(reconstructionCheck.subsets.length, threshold === 2 ? 6 : 4);
  assert.ok(reconstructionCheck.subsets.every(s => s.recovered)); assert.equal(reconstructionCheck.fullSet, true);
  const picked = threshold === 2 ? [1, 3] : [1, 2, 3], output = path.join(d.r, 'restore', 'entry');
  const restored = await cli('restore', writeConfig('four-restore-' + threshold, {
    capsules: picked.map(i => outputs[i].outputPath), ...keys(...picked), intent: d.pinOutputs[0], output, resourceProfile: 'large' }),
    { cold: true, secret: secretsOf(...picked) });
  assert.equal(restored.code, 0, JSON.stringify(restored)); assert.deepEqual(fs.readFileSync(output), input);
});

test('large four-of-seven custody uses four independently protected backups only after large admission', async () => {
  const people = [...custodians], threshold = 4, d = layout('large-four-seven', 7);
  for (let i = people.length; i < 7; i++) {
    const dir = path.join(d.r, 'custodian-' + i); fs.mkdirSync(dir, { mode: 0o700 });
    const backup = path.join(dir, 'key.p8'), secret = String(i + 1).repeat(64);
    const key = await cli('provision-key', writeConfig('four-seven-provision-' + i, { keyBackupOutput: backup }), { secret: Buffer.from(secret) });
    assert.equal(key.code, 0); people.push({ backup, secret, ref: backup + '.public-ref.json', publicKey: backup + '.public-key.der' });
  }
  const input = Buffer.alloc(70_031, 0x47), file = path.join(creator, 'four-seven');
  fs.writeFileSync(file, input);
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('four-seven-create', {
    acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, threshold, pinOutputs: d.pinOutputs,
    publicKeys: people.map(c => c.publicKey), source: file, resourceProfile: 'large' }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const checks = created.result.reconstructionCheck;
  assert.equal(checks.subsets.length, 35); assert.ok(checks.subsets.every(s => s.recovered)); assert.equal(checks.fullSet, true);
  const chosen = [0, 2, 4, 6], output = path.join(d.r, 'restore', 'entry');
  const config = { capsules: chosen.map(i => created.result.outputs[i].outputPath), intent: d.pinOutputs[1], output,
    keyBackup: chosen.map(i => people[i].backup), keyRef: chosen.map(i => people[i].ref) };
  const ordinary = await cli('restore', writeConfig('four-seven-ordinary', config));
  assert.equal(ordinary.result.error, 'invalid-configuration'); assert.equal(fs.existsSync(output), false);
  const secret = Buffer.from(chosen.map(i => people[i].secret).join('\n'));
  const restored = await cli('restore', writeConfig('four-seven-large', { ...config, resourceProfile: 'large' }), { cold: true, secret });
  assert.equal(restored.code, 0, JSON.stringify(restored)); assert.deepEqual(fs.readFileSync(output), input);
});

test('three custodians provision their own keys; the creator needs only their public keys', async () => {
  assert.equal(new Set(custodians.map((c) => c.refDigest)).size, 4);
  for (const c of custodians) assert.equal(fs.readFileSync(c.publicKey).length, 1590);
  const d = layout('kit');
  fs.writeFileSync(path.join(creator, 'source.bin'), source);
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('create-custodian.json', { acknowledgeIndependentRetention: true,
    capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs, publicKeys: custodians.slice(0, 3).map((c) => c.publicKey),
    source: path.join(creator, 'source.bin') }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const result = created.result;
  assert.deepEqual([result.kitDelivered, result.kitComplete, result.custodianConfirmation], [true, false, 'pending']);
  assert.deepEqual([result.custodyMode, result.openingKeyConcentration, result.creatorHoldsOpeningKey],
    ['custodian-keys', 'one-distinct-key-per-capsule', false]);
  assert.deepEqual(result.outputs.map((o) => o.kind), ['capsule', 'capsule', 'capsule', 'cohort-pin', 'cohort-pin']);
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => o.custodianKeyRef), custodians.slice(0, 3).map((c) => c.refDigest));
  assert.ok(result.outputs.slice(0, 3).every((o) => /^([0-9a-f]{4}-){7}[0-9a-f]{4}$/u.test(o.custodianKeyFingerprint)));
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => o.custodianKeyFingerprint), custodians.slice(0, 3).map((c) => c.fingerprint));
  assert.equal(result.reconstructionCheck.fullSet, true);
  assert.deepEqual(result.readback, { framing: 3, byteIdentical: 3, capsules: 3 });
  // Each custodian's directory holds their own capsule and nothing else.
  assert.deepEqual(d.capsuleDirectories.map((p) => fs.readdirSync(p).length), [1, 1, 1]);
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => path.dirname(o.outputPath)), d.capsuleDirectories);
  kit = { ...d, capsules: result.outputs.slice(0, 3).map((o) => o.outputPath) };
  pin = d.pinOutputs[1];
  fs.rmSync(creator, { recursive: true });
});

test('any two custodians recover in a cold process with their own capsules, keys and secrets; one does not', async () => {
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    const output = path.join(kit.r, 'restore', `pair-${a}${b}`);
    const recovered = await cli('restore', writeConfig(`recover-${a}${b}.json`, { capsules: [kit.capsules[a], kit.capsules[b]],
      intent: pin, ...keys(a, b), output }), { cold: true, secret: secretsOf(a, b) });
    assert.equal(recovered.code, 0, JSON.stringify(recovered));
    assert.deepEqual(recovered.result.inputs, ['opened', 'opened']);
    assert.equal(sha(output), expectedDigest);
    assert.deepEqual(fs.readdirSync(home), []);
  }
  // With all three capsules but only two custodians present, the third reports locked and the rest recover.
  const output = path.join(kit.r, 'restore', 'all-capsules-two-keys');
  const partial = await cli('restore', writeConfig('recover-partial.json', { capsules: kit.capsules, intent: pin, ...keys(0, 2), output }),
    { cold: true, secret: secretsOf(0, 2) });
  assert.equal(partial.code, 0, JSON.stringify(partial));
  assert.deepEqual(partial.result.inputs, ['opened', 'locked-or-corrupt', 'opened']);
  // One custodian, with every capsule and the pin, is below the threshold.
  const single = path.join(kit.r, 'restore', 'one-custodian');
  const alone = await cli('restore', writeConfig('recover-one.json', { capsules: kit.capsules, intent: pin, ...keys(1), output: single }),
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
  const swapped = await cli('restore', writeConfig('recover-swapped.json', { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin,
    ...keys(0, 2), output }), { cold: true, secret: secretsOf(2, 0) });
  assert.equal(swapped.code, 1); assert.equal(swapped.result.error, 'locked-or-incomplete');
  assert.equal(fs.existsSync(output), false);
  // One secret line where two are needed, a malformed second secret, and a missing separator are secret-input faults.
  for (const secret of [secretsOf(0), Buffer.from(`${custodians[0].secret}\nnot a generated secret`), Buffer.from(`${custodians[0].secret}x${custodians[2].secret}`)]) {
    const refused = await cli('restore', writeConfig('recover-secret.json', { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin,
      ...keys(0, 2), output }), { cold: true, secret });
    assert.equal(refused.result.error, 'secret-input-invalid'); assert.equal(fs.existsSync(output), false);
  }
  const base = { capsules: [kit.capsules[0], kit.capsules[2]], intent: pin, output };
  for (const [name, extra, expected] of [
    ['mismatched', { keyBackup: keys(0, 2).keyBackup, keyRef: keys(0).keyRef }, { error: 'invalid-configuration' }],
    ['four', { keyBackup: [0, 1, 2, 0].map((i) => custodians[i].backup), keyRef: [0, 1, 2, 0].map((i) => custodians[i].ref) }, { error: 'invalid-configuration' }],
    // No keys is the transparent case: valid configuration, and sealed capsules simply stay locked.
    ['empty', { keyBackup: [], keyRef: [] }, { error: 'locked-or-incomplete' }],
    ['repeated', { keyBackup: keys(0, 0).keyBackup, keyRef: keys(0, 0).keyRef }, { error: 'input-unusable', input: 'keyRef' }],
  ]) {
    const refused = await cli('restore', writeConfig(`recover-${name}.json`, { ...base, ...extra }), { cold: true, secret: secretsOf(0, 2) });
    const { error, input } = refused.result;
    assert.deepEqual(input === undefined ? { error } : { error, input }, expected, name);
    assert.equal(refused.code, 1); assert.equal(fs.existsSync(output), false);
  }
});

test('a custodian rotates their capsule to a new key; old and new carriers both recover and count once', async () => {
  const dir = path.join(kit.r, 'rotated'); fs.mkdirSync(dir, { mode: 0o700 });
  const output = path.join(dir, 'capsule-0-new.qvcs'), oldBytes = fs.readFileSync(kit.capsules[0]);
  const rotate = (name, extra = {}, secret = secretsOf(0)) => cli('rotate', writeConfig(`rotate-${name}.json`, { capsule: kit.capsules[0],
    intent: pin, keyBackup: custodians[0].backup, keyRef: custodians[0].ref, newPublicKey: custodians[3].publicKey, output, ...extra }),
  { cold: true, secret });
  const refused = async (name, extra, expected, secret) => {
    const refusedRun = await rotate(name, { output: path.join(dir, `never-${name}`), ...extra }, secret);
    const { error, input } = refusedRun.result;
    assert.equal(refusedRun.code, 1, name); assert.deepEqual(input === undefined ? { error } : { error, input }, expected, name);
    assert.equal(fs.existsSync(path.join(dir, `never-${name}`)), false, name);
  };
  // Refusals first: nothing is written for a wrong key or secret, a wrong pin, the same key, a malformed or missing input.
  await refused('wrong-key', { keyBackup: custodians[1].backup, keyRef: custodians[1].ref }, { error: 'locked-or-incomplete' }, secretsOf(1));
  await refused('wrong-secret', {}, { error: 'locked-or-incomplete' }, secretsOf(2));
  await refused('bad-secret', {}, { error: 'secret-input-invalid' }, Buffer.from('not a generated secret'));
  const strangerPin = path.join(root, 'stranger-pin.json');
  fs.writeFileSync(strangerPin, canonical({ expectedCohortRef: { ...JSON.parse(fs.readFileSync(pin, 'utf8')).expectedCohortRef, digestValue: 'ab'.repeat(64) } }));
  await refused('wrong-pin', { intent: strangerPin }, { error: 'unanchored' });
  await refused('same-key', { newPublicKey: custodians[0].publicKey }, { error: 'input-unusable', input: 'newPublicKey' });
  await refused('missing-key', { newPublicKey: path.join(root, 'absent.der') }, { error: 'input-unusable', input: 'newPublicKey' });
  await refused('missing-capsule', { capsule: path.join(root, 'absent.qvcs') }, { error: 'input-unusable', input: 'capsule' });
  await refused('not-a-capsule', { capsule: pin }, { error: 'locked-or-incomplete' });
  assert.deepEqual(fs.readFileSync(kit.capsules[0]), oldBytes);

  const rotated = await rotate('ok');
  assert.equal(rotated.code, 0, JSON.stringify(rotated));
  assert.equal(rotated.result.rotated, true);
  assert.deepEqual(rotated.result.readback, { framing: true, byteIdentical: true, sourceUnchanged: true });
  assert.deepEqual([rotated.result.publication.visibility, rotated.result.publication.durability, rotated.result.publication.pathConfirmed],
    ['committed', 'full-sync-confirmed', true]);
  assert.equal(rotated.result.newKeyRef.digestValue, custodians[3].refDigest);
  assert.equal(rotated.result.newKeyFingerprint, custodians[3].fingerprint);
  assert.equal(JSON.stringify(rotated.result).includes(custodians[0].refDigest), false, 'the old key is not named in the result');
  assert.deepEqual(fs.readFileSync(kit.capsules[0]), oldBytes, 'the old carrier is only read');
  assert.notDeepEqual(fs.readFileSync(output), oldBytes);
  // An existing output is never replaced, and the failed retry leaves the first rotation intact.
  const newBytes = fs.readFileSync(output);
  const again = await rotate('again');
  assert.equal(again.code, 1); assert.equal(again.result.rotated, false); assert.equal(again.result.publication.visibility, 'not-committed');
  assert.deepEqual(fs.readFileSync(output), newBytes);

  const recoverWith = async (name, capsuleFiles, picked) => {
    const restored = path.join(kit.r, 'restore', `rotated-${name}`);
    const run = await cli('restore', writeConfig(`recover-rotated-${name}.json`, { capsules: capsuleFiles, intent: pin,
      keyBackup: picked.map((i) => custodians[i].backup), keyRef: picked.map((i) => custodians[i].ref), output: restored }),
    { cold: true, secret: secretsOf(...picked) });
    return { run, restored };
  };
  // The new carrier with the other custodian, the old carrier with its old key, and both together: one capsule.
  for (const [name, files, picked, statuses] of [
    ['new-and-other', [output, kit.capsules[1]], [3, 1], ['opened', 'opened']],
    ['old-and-other', [kit.capsules[0], kit.capsules[1]], [0, 1], ['opened', 'opened']],
    ['both-and-other', [kit.capsules[0], output, kit.capsules[2]], [0, 3, 2], ['opened', 'duplicate', 'opened']],
    ['both-alone', [kit.capsules[0], output], [0, 3], ['opened', 'duplicate']],
  ]) {
    const { run, restored } = await recoverWith(name, files, picked);
    assert.deepEqual(run.result.inputs, statuses, name);
    if (name === 'both-alone') { assert.equal(run.code, 1); assert.equal(fs.existsSync(restored), false); continue; }
    assert.equal(run.code, 0, JSON.stringify(run)); assert.equal(sha(restored), expectedDigest, name);
  }
  // Each carrier opens only with its own key; the new custodian confirms theirs through verify.
  for (const [file, picked, status] of [[output, 3, 'opened'], [output, 0, 'locked-or-corrupt'], [kit.capsules[0], 3, 'locked-or-corrupt']]) {
    const verified = await cli('verify', writeConfig(`verify-rotated-${picked}.json`, { capsules: [file], intent: pin, ...keys(picked) }),
      { cold: true, secret: secretsOf(picked) });
    assert.deepEqual(verified.result.inputs, [status]);
  }
});

test('hand-over by reseal: two custodians reseal to a fresh key and its holder recovers alone', async () => {
  // The person recovering provisions a fresh key and gives only its public key to the custodians.
  const home = path.join(root, 'recoverer'); fs.mkdirSync(home, { mode: 0o700 });
  const recoverer = { backup: path.join(home, 'key.p8'), secret: '0123456789abcdef'.repeat(4) };
  recoverer.ref = `${recoverer.backup}.public-ref.json`; recoverer.publicKey = `${recoverer.backup}.public-key.der`;
  const provisioned = await cli('provision-key', writeConfig('handover-provision.json', { keyBackupOutput: recoverer.backup }),
    { secret: Buffer.from(recoverer.secret) });
  assert.equal(provisioned.code, 0, JSON.stringify(provisioned)); assert.equal(provisioned.result.keyProvisioned, true);
  const dir = path.join(kit.r, 'handover'); fs.mkdirSync(dir, { mode: 0o700 });
  const resealed = [];
  for (const index of [0, 1]) {
    const output = path.join(dir, `capsule-${index}-resealed.qvcs`);
    const rotated = await cli('rotate', writeConfig(`handover-rotate-${index}.json`, { capsule: kit.capsules[index], intent: pin,
      keyBackup: custodians[index].backup, keyRef: custodians[index].ref, newPublicKey: recoverer.publicKey, output }),
    { cold: true, secret: secretsOf(index) });
    assert.equal(rotated.code, 0, JSON.stringify(rotated)); assert.equal(rotated.result.rotated, true);
    assert.equal(rotated.result.newKeyFingerprint, provisioned.result.fingerprint);
    resealed.push(output);
  }
  const recoverAlone = (name, capsules) => {
    const output = path.join(kit.r, 'restore', `handover-${name}`);
    return cli('restore', writeConfig(`handover-recover-${name}.json`, { capsules, intent: pin, keyBackup: recoverer.backup,
      keyRef: recoverer.ref, output }), { cold: true, secret: Buffer.from(recoverer.secret) }).then((run) => ({ run, output }));
  };
  // Two resealed capsules and one key recover; no custodian key or secret is involved.
  const both = await recoverAlone('both', resealed);
  assert.equal(both.run.code, 0, JSON.stringify(both.run));
  assert.deepEqual(both.run.result.inputs, ['opened', 'opened']);
  assert.equal(sha(both.output), expectedDigest);
  // One resealed capsule and a third custodian's original capsule: the original does not open, so it is below the threshold.
  const mixed = await recoverAlone('mixed', [resealed[0], kit.capsules[2]]);
  assert.equal(mixed.run.code, 1); assert.equal(mixed.run.result.error, 'locked-or-incomplete');
  assert.deepEqual(mixed.run.result.inputs, ['opened', 'locked-or-corrupt']);
  assert.equal(fs.existsSync(mixed.output), false);
});

test('private entry metadata is an explicit pair: chosen, validated before any work, never reported', async () => {
  fs.mkdirSync(path.join(root, 'creator-meta'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-meta', 'source.bin'), source);
  const base = (d) => ({ acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs,
    publicKeys: custodians.slice(0, 3).map((c) => c.publicKey), source: path.join(root, 'creator-meta', 'source.bin') });
  // One member alone, a bad name or a bad media type is an invalid configuration, before any file or key is read.
  for (const [name, extra] of [['name-only', { logicalName: 'report.pdf' }], ['media-only', { mediaType: 'application/pdf' }],
    ['dotfile', { logicalName: '.hidden', mediaType: null }], ['space', { logicalName: 'a b', mediaType: null }],
    ['upper-media', { logicalName: 'ok', mediaType: 'Application/Pdf' }], ['number', { logicalName: 'ok', mediaType: 3 }]]) {
    const d = layout(`meta-${name}`);
    const refused = await cli(['create', '--custody', 'distinct-custodian'], writeConfig(`meta-${name}.json`, { ...base(d), ...extra }));
    assert.equal(refused.code, 1, name); assert.equal(refused.result.error, 'invalid-configuration', name);
    assert.deepEqual(listing(d), [0, 0, 0], name);
  }
  // Recovery commands take no metadata members.
  const recoverWithMeta = await cli('verify', writeConfig('meta-verify.json', { capsules: kit.capsules, intent: pin, ...keys(0), logicalName: 'x', mediaType: null }));
  assert.equal(recoverWithMeta.result.error, 'invalid-configuration');
  // The chosen pair, with an explicit absent media type, creates a complete kit that still recovers to the explicit output.
  const d = layout('meta-chosen');
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('meta-chosen.json', { ...base(d), logicalName: 'tax/2025/return.pdf', mediaType: null }));
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.deepEqual([created.result.kitDelivered, created.result.kitComplete, created.result.custodianConfirmation], [true, false, 'pending']);
  assert.equal(created.result.privateMetadata, 'operator-chosen');
  assert.equal(JSON.stringify(created.result).includes('return.pdf'), false, 'the chosen name is never reported');
  const files = created.result.outputs.slice(0, 3).map((o) => o.outputPath);
  const output = path.join(d.r, 'restore', 'chosen');
  const recovered = await cli('restore', writeConfig('meta-recover.json', { capsules: [files[0], files[1]], intent: d.pinOutputs[0],
    ...keys(0, 1), output }), { cold: true, secret: secretsOf(0, 1) });
  assert.equal(recovered.code, 0, JSON.stringify(recovered)); assert.equal(sha(output), expectedDigest);
  assert.equal(JSON.stringify(recovered.result).includes('return.pdf'), false, 'recovery never reports the private name');
  // Without a choice the kit reports the minimal default.
  const plain = layout('meta-default');
  const defaulted = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('meta-default.json', base(plain)));
  assert.equal(defaulted.result.privateMetadata, 'minimal-default');
});

test('a padding floor is an optional class the kit can read, checked before any work', async () => {
  fs.mkdirSync(path.join(root, 'creator-floor'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-floor', 'source.bin'), source);
  const base = (d) => ({ acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs,
    publicKeys: custodians.slice(0, 3).map((c) => c.publicKey), source: path.join(root, 'creator-floor', 'source.bin') });
  // Class 4 and above would make capsules larger than the kit reads back.
  for (const [name, paddingFloorClassId] of [['zero', 0], ['above-kit', 4], ['text', '3'], ['fraction', 2.5], ['absent', null]]) {
    const d = layout(`floor-${name}`);
    const refused = await cli(['create', '--custody', 'distinct-custodian'], writeConfig(`floor-${name}.json`, { ...base(d), paddingFloorClassId }));
    assert.equal(refused.code, 1, name); assert.equal(refused.result.error, 'invalid-configuration', name);
    assert.deepEqual(listing(d), [0, 0, 0], name);
  }
  const d = layout('floor-chosen');
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('floor-chosen.json', { ...base(d), paddingFloorClassId: 3 }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const files = created.result.outputs.slice(0, 3).map((o) => o.outputPath);
  assert.deepEqual(files.map((file) => fs.statSync(file).size), [1_050_268, 1_050_268, 1_050_268]);
  const both = await cli('verify', writeConfig('floor-verify.json', { capsules: [files[0], files[2]], intent: d.pinOutputs[0], ...keys(0, 2) }),
    { cold: true, secret: secretsOf(0, 2) });
  assert.equal(both.code, 0, JSON.stringify(both)); assert.equal(both.result.recoverable, true);
});

test('a 3-of-4 custodian kit names its threshold, recovers cold from three custodians and not from two', async () => {
  fs.mkdirSync(path.join(root, 'creator-wide'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-wide', 'source.bin'), source);
  const d = layout('wide', 4);
  const request = { acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs,
    publicKeys: custodians.map((c) => c.publicKey), source: path.join(root, 'creator-wide', 'source.bin'), threshold: 3 };
  const { threshold: _absent, ...withoutThreshold } = request;
  // Four keys without a threshold are not the default kit; the owner-key count field does not belong here.
  for (const [name, invalid] of [['absent', withoutThreshold], ['all', { ...request, threshold: 4 }], ['one', { ...request, threshold: 1 }],
    ['text', { ...request, threshold: '3' }], ['short', { ...request, capsuleDirectories: d.capsuleDirectories.slice(0, 3) }],
    ['count', { ...request, capsuleCount: 4 }]]) {
    const refused = await cli(['create', '--custody', 'distinct-custodian'], writeConfig(`wide-${name}.json`, invalid));
    assert.deepEqual([refused.code, refused.result.error], [1, 'invalid-configuration'], name);
    assert.deepEqual(listing(d), [0, 0, 0], name);
  }
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('wide.json', request));
  assert.equal(created.code, 0, JSON.stringify(created));
  const check = created.result.reconstructionCheck;
  assert.deepEqual([check.subsetSize, check.cover, check.planned, check.fullSet], [3, 'exhaustive', 4, true]);
  assert.deepEqual(created.result.readback, { framing: 4, byteIdentical: 4, capsules: 4 });
  assert.deepEqual(d.capsuleDirectories.map((p) => fs.readdirSync(p).length), [1, 1, 1, 1]);
  const files = created.result.outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
  const output = path.join(d.r, 'restore', 'three-custodians');
  const three = await cli('restore', writeConfig('wide-restore.json', { capsules: [0, 1, 3].map((i) => files[i]),
    intent: d.pinOutputs[0], ...keys(0, 1, 3), output }), { cold: true, secret: secretsOf(0, 1, 3) });
  assert.equal(three.code, 0, JSON.stringify(three));
  assert.equal(sha(output), expectedDigest);
  const two = await cli('verify', writeConfig('wide-two.json', { capsules: [files[0], files[2]], intent: d.pinOutputs[0], ...keys(0, 2) }),
    { cold: true, secret: secretsOf(0, 2) });
  assert.deepEqual([two.code, two.result.recoverable, two.result.inputs], [1, false, ['opened', 'opened']]);
});

test('sealed creation at exactly the lane cap recovers cold from two custodians, and one byte over is refused', async () => {
  const cap = 2_000_000;
  const big = Uint8Array.from({ length: cap }, (_, i) => (i * 131 + (i >> 8) * 7 + 3) & 0xff);
  fs.mkdirSync(path.join(root, 'creator-cap'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-cap', 'source.bin'), big);
  fs.writeFileSync(path.join(root, 'creator-cap', 'over.bin'), Buffer.concat([Buffer.from(big), Buffer.from([1])]));
  const d = layout('cap');
  const config = (file, extra = {}) => ({ acknowledgeIndependentRetention: true, capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs,
    publicKeys: custodians.slice(0, 3).map((c) => c.publicKey), source: path.join(root, 'creator-cap', file), ...extra });
  const over = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('cap-over.json', config('over.bin')));
  assert.equal(over.code, 1); assert.deepEqual([over.result.error, over.result.input], ['input-unusable', 'source']);
  assert.deepEqual(listing(d), [0, 0, 0]);
  const created = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('cap.json', config('source.bin')));
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.deepEqual([created.result.kitDelivered, created.result.kitComplete, created.result.custodianConfirmation], [true, false, 'pending']);
  const files = created.result.outputs.slice(0, 3).map((o) => o.outputPath);
  assert.deepEqual(files.map((f) => fs.statSync(f).size), [1_050_268, 1_050_268, 1_050_268]);
  const output = path.join(d.r, 'restore', 'cap');
  const recovered = await cli('restore', writeConfig('cap-recover.json', { capsules: [files[0], files[2]], intent: d.pinOutputs[1],
    ...keys(0, 2), output }), { cold: true, secret: secretsOf(0, 2) });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(sha(output), createHash('sha3-512').update(big).digest('hex'));
});

test('a repeated, truncated or non-canonical custodian public key is refused before anything is written', async () => {
  const bytes = fs.readFileSync(custodians[0].publicKey);
  const truncated = path.join(root, 'truncated.der'); fs.writeFileSync(truncated, bytes.subarray(0, 1589));
  const noncanonical = path.join(root, 'noncanonical.der'); fs.writeFileSync(noncanonical, Buffer.concat([bytes.subarray(0, 22), Buffer.alloc(1568, 0xff)]));
  const foreignWrapper = path.join(root, 'foreign-wrapper.der'); fs.writeFileSync(foreignWrapper, Buffer.concat([Buffer.alloc(22, 1), bytes.subarray(22)]));
  const other = custodians.slice(0, 3).map((c) => c.publicKey);
  fs.mkdirSync(path.join(root, 'creator-again'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-again', 'source.bin'), source);
  for (const [name, publicKeys] of [['repeated', [other[0], other[1], other[0]]], ['truncated', [other[0], truncated, other[2]]],
    ['noncanonical', [other[0], other[1], noncanonical]], ['wrapper', [other[0], other[1], foreignWrapper]]]) {
    const d = layout(`refused-${name}`);
    const refused = await cli(['create', '--custody', 'distinct-custodian'], writeConfig(`refused-${name}.json`, { acknowledgeIndependentRetention: true,
      capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs, publicKeys, source: path.join(root, 'creator-again', 'source.bin') }));
    assert.equal(refused.code, 1, name); assert.deepEqual([refused.result.error, refused.result.input], ['input-unusable', 'publicKeys'], name);
    assert.deepEqual(listing(d), [0, 0, 0]);
  }
  // Two keys, or four, are a configuration error.
  const d = layout('refused-count');
  for (const publicKeys of [other.slice(0, 2), [...other, other[0]]]) {
    const refused = await cli(['create', '--custody', 'distinct-custodian'], writeConfig('refused-count.json', { acknowledgeIndependentRetention: true,
      capsuleDirectories: d.capsuleDirectories, pinOutputs: d.pinOutputs, publicKeys, source: path.join(root, 'creator-again', 'source.bin') }));
    assert.equal(refused.result.error, 'invalid-configuration');
  }
});

}
