import { openCreatorSourceFile, captureKitCreationSource } from '../../src/core/cli/lib/node-creator-source.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createNodeRecoveryProvider } from '../../src/core/cli/lib/node-recovery-provider.js';
import { createArchiveKit, createCustodianKit,
  createTransparentKit } from '../../src/core/cli/lib/node-kit-transaction.js';
import { createSelfCheckPublication, recoverKit }
  from '../../src/core/cli/lib/node-kit-recovery.js';
import { importRecoveryIntent } from '../../src/core/crypto/recovery-intent.js';
import { checkPreservedReader } from '../../src/core/cli/lib/offline-reader.js';
import { loadPosixAdapter } from '../../src/core/cli/lib/node-file-transaction.js';
import { createStreamedTransparentKit } from '../../src/core/cli/lib/node-streamed-transparent-kit.js';
import { PERSONAL_INVENTORY_PROFILE_ID } from '../../src/core/crypto/archive-objects/archive-state.js';
import { createReaderCli } from '../helpers/reader-cli.mjs';

// Platform suite: transparent mode needs no recipient opening key input. It still creates archive secrets.
if (process.env.QV_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const reader = process.env.QV_READER;
if (!reader) throw new Error('QV_READER must name a freshly built offline reader');
const root = fs.mkdtempSync('/private/tmp/qv-m3-transparent-');
const home = path.join(root, 'fresh-home'); fs.mkdirSync(home, { mode: 0o700 });
const creator = path.join(root, 'creator-machine'); fs.mkdirSync(creator, { mode: 0o700 });
const coldPolicy = `(version 1)(allow default)(deny network*)(deny file-read* (subpath "/Users") (subpath "/opt") (subpath ${JSON.stringify(creator)}))`;
const cli = createReaderCli({ reader, cwd: root, home, coldPolicy });
const source = new Uint8Array(65536).fill(0x6e);
const expectedDigest = createHash('sha3-512').update(source).digest('hex');
const writeConfig = (name, value) => { const p = path.join(root, name); fs.writeFileSync(p, canonical(value)); return p; };
const sha = (file) => createHash('sha3-512').update(fs.readFileSync(file)).digest('hex');
const layout = (name) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  for (const p of ['capsules', 'pin-a', 'pin-b', 'restore']) fs.mkdirSync(path.join(r, p), { mode: 0o700 });
  return { r, capsuleDirectory: path.join(r, 'capsules'), pinOutputs: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const state = (d) => [d.capsuleDirectory, ...d.pinOutputs.map((p) => path.dirname(p))].map((p) => fs.readdirSync(p).length);
let provider, adapter, preservedReader, kit, pin;
const options = (d, extra = {}) => ({ sourceBytes: source, provider, adapter, capsuleDirectory: d.capsuleDirectory, pinPaths: d.pinOutputs,
  acknowledgeIndependentRetention: true, preservedReader, ...extra });

before(async () => {
  provider = await createNodeRecoveryProvider({ profile: 'transparent' });
  assert.deepEqual(Object.keys(provider.carrierOperations), ['randomBytes']);
  adapter = loadPosixAdapter(path.join(reader, 'posix.node'));
  preservedReader = await checkPreservedReader(reader, { profile: 'transparent' });
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

for (const threshold of [2, 3]) test(`large transparent inventory reopens all ${threshold}-of-4 subsets`, async () => {
  const d = layout('large-four-' + threshold), file = path.join(d.r, 'source');
  const input = Buffer.alloc(120_001, threshold); fs.writeFileSync(file, input);
  const capsuleDirectories = Array.from({ length: 4 }, (_, i) => path.join(d.r, 'capsule-' + i));
  for (const directory of capsuleDirectories) fs.mkdirSync(directory, { mode: 0o700 });
  const config = { acknowledgeIndependentRetention: true, capsuleDirectories, threshold, pinOutputs: d.pinOutputs,
    resourceProfile: 'large', source: file };
  const created = await cli(['create', '--profile', PERSONAL_INVENTORY_PROFILE_ID], writeConfig('four-inventory-' + threshold, config));
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.equal(created.result.deliveryCheck.subsets.length, threshold === 2 ? 6 : 4);
  assert.ok(created.result.deliveryCheck.subsets.every(s => s.recovered)); assert.equal(created.result.deliveryCheck.fullSet, true);
  const capsules = created.result.outputs.filter(o => o.kind === 'capsule').slice(4 - threshold).map(o => o.outputPath);
  const output = path.join(d.r, 'restore', 'entry');
  const opened = await cli('restore', writeConfig('four-inventory-restore-' + threshold, { capsules, output, intent: d.pinOutputs[0],
    keyBackup: [], keyRef: [], resourceProfile: 'large' }));
  assert.equal(opened.code, 0, JSON.stringify(opened)); assert.deepEqual(fs.readFileSync(output), input);
});

test('large eight-of-sixteen transparent inventory checks cyclic quorums and independently restores its parity half', async () => {
  const d = layout('large-eight-sixteen'), file = path.join(d.r, 'source'), input = Buffer.alloc(80_193, 0x86);
  fs.writeFileSync(file, input);
  const capsuleDirectories = Array.from({ length: 16 }, (_, i) => path.join(d.r, 'capsule-' + i));
  for (const dir of capsuleDirectories) fs.mkdirSync(dir, { mode: 0o700 });
  const created = await cli(['create', '--profile', PERSONAL_INVENTORY_PROFILE_ID], writeConfig('eight-sixteen-create', {
    acknowledgeIndependentRetention: true, capsuleDirectories, threshold: 8, pinOutputs: d.pinOutputs, source: file, resourceProfile: 'large' }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const checks = created.result.deliveryCheck;
  assert.equal(checks.cover, 'cyclic-windows'); assert.equal(checks.subsets.length, 16);
  assert.ok(checks.subsets.every(s => s.recovered)); assert.equal(checks.fullSet, true);
  const output = path.join(d.r, 'restore', 'entry');
  const restored = await cli('restore', writeConfig('eight-sixteen-parity', { capsules: created.result.outputs.slice(8, 16).map(o => o.outputPath),
    keyBackup: [], keyRef: [], intent: d.pinOutputs[0], resourceProfile: 'large', output }));
  assert.equal(restored.code, 0, JSON.stringify(restored)); assert.deepEqual(fs.readFileSync(output), input);
});

test('large transparent creation publishes all checked carriers and preserves both independent pins', async () => {
  const d = layout('streamed'), sourcePath = path.join(d.r, 'entry.bin');
  const entry = Buffer.alloc(2_000_001, 0x52);
  fs.writeFileSync(sourcePath, entry);
  const request = { acknowledgeIndependentRetention: true, capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs,
    source: sourcePath, resourceProfile: 'large' };
  const created = await cli(['create', '--custody', 'transparent'], writeConfig('large-create.json', request));
  assert.equal(created.code, 0, JSON.stringify(created));
  assert.equal(created.result.kitComplete, true);
  assert.deepEqual(created.result.deliveryCheck.subsets.map(s => s.recovered), [true,true,true]);
  assert.equal(created.result.deliveryCheck.fullSet, true);
  assert.deepEqual(created.result.readback, { capsules: 3, framing: 3, byteIdentical: 3 });
  assert.deepEqual(state(d), [3,1,1]);
  assert.ok(fs.readFileSync(d.pinOutputs[0]).equals(fs.readFileSync(d.pinOutputs[1])));
  const capsules = created.result.outputs.filter(o => o.kind === 'capsule').map(o => o.outputPath);
  const output = path.join(d.r, 'restore', 'entry');
  const restored = await cli('restore', writeConfig('large-created-restore.json', { capsules: [capsules[0],capsules[2]],
    intent: d.pinOutputs[1], keyBackup: [], keyRef: [], output, resourceProfile: 'large' }));
  assert.equal(restored.code, 0, JSON.stringify(restored));
  assert.ok(fs.readFileSync(output).equals(entry));

  const refused = layout('large-refusals');
  const bad = { ...request, capsuleDirectory: refused.capsuleDirectory, pinOutputs: refused.pinOutputs };
  fs.truncateSync(sourcePath, 1_000_000_001);
  const over = await cli(['create', '--custody', 'transparent'], writeConfig('large-over.json', bad));
  assert.equal(over.code, 1);
  assert.equal(over.result.error, 'input-unusable');
  assert.deepEqual(state(refused), [0,0,0]);
  const unsupported = await cli(['create', '--profile', PERSONAL_INVENTORY_PROFILE_ID], writeConfig('large-geometry.json',
    { acknowledgeIndependentRetention: true, threshold: 3, capsuleDirectories: Array(17).fill(refused.capsuleDirectory),
      source: sourcePath, resourceProfile: 'large', pinOutputs: refused.pinOutputs }));
  assert.equal(unsupported.code, 1);
  assert.equal(unsupported.result.error, 'invalid-configuration');
  assert.deepEqual(state(refused), [0,0,0]);
});

test('large creation refuses insufficient disk before provider setup and any tentative store', async () => {
  const d = layout('streamed-disk'), sourcePath = path.join(d.r, 'entry.bin');
  fs.writeFileSync(sourcePath, 'bounded');
  const held = openCreatorSourceFile({ adapter, filePath: sourcePath, maximum: 1_000_000_000 });
  let calls = 0;
  try {
    await assert.rejects(createStreamedTransparentKit({ ...options(d), heldSource: held,
      adapter: { ...adapter, availableDiskBytes: () => 0n }, makeProvider() { calls++; return provider; } }),
      { code: 'resource-limit', reader: { error: 'resource-limit' } });
  } finally { held.close(); }
  assert.equal(calls, 0);
  assert.deepEqual(state(d), [0,0,0]);
});

test('source replacement after self-check prevents the first transparent kit output', async () => {
  const d = layout('source-changed');
  const filePath = path.join(d.r, 'entry.bin');
  fs.writeFileSync(filePath, source);
  const capture = await captureKitCreationSource({ adapter, filePath });
  try {
    const result = await createTransparentKit({ ...options(d), sourceBytes: capture.bytes,
      revalidateSource: capture.revalidate, testOnlyFault(at) {
        if (at === 'self-checked') {
          fs.renameSync(filePath, filePath + '.initial');
          fs.writeFileSync(filePath, source);
        }
      } });
    assert.equal(result.errorCode, 'kit-incomplete');
    assert.deepEqual(result.outputs, []);
    assert.deepEqual(fs.readdirSync(d.capsuleDirectory), []);
  } finally { capture.close(); }
});

test('transparent creation needs no recipient key input, reports share disclosure, and every pair is recovered', async () => {
  const d = layout('created'), events = [];
  fs.writeFileSync(path.join(creator, 'source.bin'), source);
  const created = await cli(['create', '--custody', 'transparent'], writeConfig('create-transparent.json', { acknowledgeIndependentRetention: true,
    capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs, source: path.join(creator, 'source.bin') }));
  assert.equal(created.code, 0, JSON.stringify(created));
  const result = created.result;
  assert.equal(result.kitComplete, true);
  assert.deepEqual([result.custodyMode, result.disclosure, result.openingKeyConcentration,
    result.thresholdShareDisclosure, result.privateMetadata],
  ['transparent', 'complete-inner-capsule-public', 'none-no-recipient-private-key',
    'one-unsealed-share-per-capsule-threshold-custody-required', 'minimal-default']);
  assert.deepEqual(result.outputs.map((o) => o.kind), ['capsule', 'capsule', 'capsule', 'cohort-pin', 'cohort-pin']);
  assert.ok(result.outputs.every((o) => o.visibility === 'committed' && o.durability === 'full-sync-confirmed'));
  assert.ok(result.outputs.slice(0, 3).every((o) => o.outputPath.endsWith('.qvct')));
  assert.deepEqual(result.deliveryCheck, { subsetSize: 2, cap: 35, cover: 'exhaustive', planned: 3, fullSet: true,
    subsets: [[0, 1], [0, 2], [1, 2]].map((capsules) => ({ capsules, recovered: true })) });
  assert.deepEqual(result.readback, { framing: 3, byteIdentical: 3, capsules: 3 });
  assert.deepEqual(state(d), [3, 1, 1]);
  assert.doesNotMatch(JSON.stringify(result), /custodianKeyRef|privateKey|secret/iu);
  kit = { ...d, capsules: result.outputs.slice(0, 3).map((o) => o.outputPath) };
  pin = d.pinOutputs[1];
  fs.rmSync(creator, { recursive: true });
  // The in-process entry takes the same preconditions and reports the same events.
  const again = layout('created-in-process');
  const second = await createTransparentKit({ ...options(again), testOnlyFault: (at) => {
    if (at.startsWith('delivery-subset-recovered:')) events.push(at.split(':')[1]);
  } });
  assert.equal(second.kitComplete, true); assert.deepEqual(events, ['0-1', '0-2', '1-2']);
});

test('creator requires matching provider and preserved-reader profiles before publishing', async () => {
  const d = layout('profile-mismatch');
  await assert.rejects(createArchiveKit({ provider: { profile: 'sealed' }, preservedReader }),
    /sealed provider and reader profiles/u);
  await assert.rejects(createCustodianKit({ provider: { profile: 'sealed' }, preservedReader }),
    /sealed provider and reader profiles/u);
  await assert.rejects(createTransparentKit({ ...options(d), provider: { profile: 'sealed' } }),
    /transparent provider and reader profiles/u);
  const sealedReader = await checkPreservedReader(reader);
  await assert.rejects(createTransparentKit({ ...options(d), preservedReader: sealedReader }),
    /transparent provider and reader profiles/u);
  assert.deepEqual(state(d), [0, 0, 0]);
});

test('fresh full transparent kit restores its own delivered capsules', async () => {
  const d = layout('fresh-full-kit');
  const created = await createTransparentKit(options(d));
  assert.equal(created.kitComplete, true);
  assert.deepEqual(created.outputs.map(({ kind }) => kind),
    ['capsule', 'capsule', 'capsule', 'cohort-pin', 'cohort-pin']);
  const capsules = created.outputs.filter(({ kind }) => kind === 'capsule')
    .slice(0, 2).map(({ outputPath }) => Uint8Array.from(fs.readFileSync(outputPath)));
  const pin = importRecoveryIntent(Uint8Array.from(fs.readFileSync(d.pinOutputs[0])));
  const publication = createSelfCheckPublication(source);
  try {
    await recoverKit({ provider, candidates: [], capsules, recoveryIntent: pin,
      publication: publication.operations });
    assert.equal(publication.complete, true);
  } finally { capsules.forEach((bytes) => bytes.fill(0)); }
});

test('any two transparent capsules recover cold without a recipient key; one does not', async () => {
  const empty = { keyBackup: [], keyRef: [] };
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    const output = path.join(kit.r, 'restore', `pair-${a}${b}`);
    const recovered = await cli('restore', writeConfig(`recover-${a}${b}.json`, { capsules: [kit.capsules[a], kit.capsules[b]], intent: pin, ...empty, output }), { cold: true });
    assert.equal(recovered.code, 0, JSON.stringify(recovered));
    assert.deepEqual(recovered.result.inputs, ['opened', 'opened']); assert.equal(sha(output), expectedDigest);
    assert.deepEqual(fs.readdirSync(home), []);
  }
  const all = path.join(kit.r, 'restore', 'all-three');
  const everything = await cli('restore', writeConfig('recover-all.json', { capsules: kit.capsules, intent: pin, ...empty, output: all }), { cold: true });
  assert.equal(everything.code, 0); assert.deepEqual(everything.result.inputs, ['opened', 'opened', 'opened']); assert.equal(sha(all), expectedDigest);
  const copy = path.join(kit.r, 'copy.qvct'); fs.copyFileSync(kit.capsules[0], copy);
  const dup = await cli('verify', writeConfig('verify-dup.json', { capsules: [kit.capsules[0], copy, kit.capsules[1]], intent: pin, ...empty }), { cold: true });
  assert.equal(dup.code, 0); assert.deepEqual(dup.result.inputs, ['opened', 'duplicate', 'opened']);
  const alone = await cli('verify', writeConfig('verify-one.json', { capsules: [kit.capsules[2]], intent: pin, ...empty }), { cold: true });
  assert.equal(alone.code, 1); assert.deepEqual(alone.result.inputs, ['opened']); assert.equal(alone.result.recoverable, false);
  const single = path.join(kit.r, 'restore', 'single');
  const refused = await cli('restore', writeConfig('recover-two-copies.json', { capsules: [kit.capsules[0], copy], intent: pin, ...empty, output: single }), { cold: true });
  assert.equal(refused.code, 1); assert.deepEqual(refused.result.inputs, ['opened', 'duplicate']); assert.equal(fs.existsSync(single), false);
});

test('a foreign pin cannot anchor and only a direct header refusal can exclude a damaged transparent spare', async () => {
  const strangerPin = path.join(root, 'stranger-pin.json');
  fs.writeFileSync(strangerPin, canonical({ expectedCohortRef: { ...JSON.parse(fs.readFileSync(pin, 'utf8')).expectedCohortRef, digestValue: 'cd'.repeat(64) } }));
  const unanchored = await cli('verify', writeConfig('verify-stranger.json', { capsules: [kit.capsules[0], kit.capsules[1]], intent: strangerPin, keyBackup: [], keyRef: [] }), { cold: true });
  assert.equal(unanchored.code, 1); assert.equal(unanchored.result.error, 'unanchored');
  const damaged = path.join(kit.r, 'damaged.qvct'), bytes = fs.readFileSync(kit.capsules[2]);
  bytes[bytes.length - 1] ^= 1; fs.writeFileSync(damaged, bytes);
  const spare = await cli('verify', writeConfig('verify-damaged.json', { capsules: [kit.capsules[0], damaged, kit.capsules[1]], intent: pin, keyBackup: [], keyRef: [] }), { cold: true });
  assert.equal(spare.code, 1, JSON.stringify(spare));
  assert.equal(spare.result.recoverable, false);
  assert.deepEqual(spare.result.inputs, ['opened', 'not-evaluated', 'not-evaluated']);
  const malformed = fs.readFileSync(kit.capsules[2]);
  malformed[16] ^= 1;
  fs.writeFileSync(damaged, malformed);
  const excluded = await cli('verify', writeConfig('verify-header.json', { capsules: [kit.capsules[0], damaged, kit.capsules[1]],
    intent: pin, keyBackup: [], keyRef: [] }), { cold: true });
  assert.equal(excluded.code, 0, JSON.stringify(excluded));
  assert.deepEqual(excluded.result.inputs, ['opened', 'format-invalid', 'opened']);
  const inspected = await cli('inspect', writeConfig('inspect-transparent.json', { artifacts: [kit.capsules[0], pin] }), { cold: true });
  assert.equal(inspected.code, 0);
  assert.deepEqual(inspected.result.artifacts[0], { byteLength: fs.statSync(kit.capsules[0]).size, carrier: 'qvct', formatGeneration: 3,
    innerCapsuleLength: fs.statSync(kit.capsules[0]).size - 16, innerMetadata: 'public', kind: 'transparent-capsule' });
});

test('a sealed and a transparent capsule are refused together, and sealed capsules never open without a key', async () => {
  // Real sealed capsules and their pin from the committed vectors, copied out of the sandbox's denied paths.
  const vectors = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2');
  const sealed = [0, 1].map((i) => { const target = path.join(root, `sealed-${i}.qvcs`); fs.copyFileSync(path.join(vectors, `sealed-recovery/capsule-${i}.qvcs`), target); return target; });
  const sealedPin = path.join(root, 'sealed-pin.json'); fs.copyFileSync(path.join(vectors, 'recovery-intent/original-pin.json'), sealedPin);
  const mixed = await cli('verify', writeConfig('verify-mixed.json', { capsules: [kit.capsules[0], sealed[0]], intent: pin, keyBackup: [], keyRef: [] }), { cold: true });
  assert.equal(mixed.code, 1); assert.deepEqual([mixed.result.error, mixed.result.input], ['input-unusable', 'capsules']);
  // With no key, sealed capsules are simply locked: nothing is guessed, discovered or recovered.
  const locked = await cli('verify', writeConfig('verify-sealed-no-key.json', { capsules: sealed, intent: sealedPin, keyBackup: [], keyRef: [] }), { cold: true });
  assert.equal(locked.code, 1); assert.equal(locked.result.error, 'locked-or-incomplete');
  assert.deepEqual(locked.result.inputs, ['locked-or-corrupt', 'locked-or-corrupt']);
});

test('the private metadata pair, validation and precondition refusals apply to transparent creation too', async () => {
  fs.mkdirSync(path.join(root, 'creator-again'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-again', 'source.bin'), source);
  const base = (d) => ({ acknowledgeIndependentRetention: true, capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs,
    source: path.join(root, 'creator-again', 'source.bin') });
  const bad = layout('transparent-bad');
  for (const extra of [{ logicalName: 'only-name.txt' }, { logicalName: '../x', mediaType: null }]) {
    const refused = await cli(['create', '--custody', 'transparent'], writeConfig('transparent-bad.json', { ...base(bad), ...extra }));
    assert.equal(refused.result.error, 'invalid-configuration'); assert.deepEqual(state(bad), [0, 0, 0]);
  }
  const chosen = layout('transparent-chosen');
  const created = await cli(['create', '--custody', 'transparent'], writeConfig('transparent-chosen.json', { ...base(chosen), logicalName: 'plain/readme.txt', mediaType: 'text/plain' }));
  assert.equal(created.code, 0, JSON.stringify(created)); assert.equal(created.result.privateMetadata, 'operator-chosen');
  assert.equal(JSON.stringify(created.result).includes('readme.txt'), false);
  const d = layout('transparent-preconditions');
  await assert.rejects(createTransparentKit({ ...options(d), adapter: { ...adapter, osBuild: '' } }), /unsupported file adapter tuple/u);
  await assert.rejects(createTransparentKit({ ...options(d), acknowledgeIndependentRetention: false }), /retention required/u);
  await assert.rejects(createTransparentKit({ ...options(d), pinPaths: [d.pinOutputs[0]] }), /retention required/u);
  assert.deepEqual(state(d), [0, 0, 0]);
});

test('creation at exactly the lane cap with the longest metadata recovers cold, and one byte over is refused', async () => {
  const cap = 2_000_000;
  const big = Uint8Array.from({ length: cap }, (_, i) => (i * 131 + (i >> 8) * 7 + 3) & 0xff);
  const longest = { logicalName: Array.from({ length: 8 }, () => 'a'.repeat(127)).join('/'), mediaType: `a/${'b'.repeat(125)}` };
  fs.mkdirSync(path.join(root, 'creator-big'), { mode: 0o700 });
  fs.writeFileSync(path.join(root, 'creator-big', 'source.bin'), big);
  fs.writeFileSync(path.join(root, 'creator-big', 'over.bin'), Buffer.concat([Buffer.from(big), Buffer.from([1])]));
  const d = layout('transparent-cap');
  const base = (file) => ({ acknowledgeIndependentRetention: true, capsuleDirectory: d.capsuleDirectory, pinOutputs: d.pinOutputs,
    source: path.join(root, 'creator-big', file) });
  const over = await cli(['create', '--custody', 'transparent'], writeConfig('cap-over.json', base('over.bin')));
  assert.equal(over.code, 1); assert.deepEqual([over.result.error, over.result.input], ['input-unusable', 'source']);
  assert.deepEqual(state(d), [0, 0, 0]);
  const created = await cli(['create', '--custody', 'transparent'], writeConfig('cap.json', { ...base('source.bin'), ...longest }));
  assert.equal(created.code, 0, JSON.stringify(created)); assert.equal(created.result.kitComplete, true);
  const files = created.result.outputs.slice(0, 3).map((o) => o.outputPath);
  assert.ok(files.every((f) => fs.statSync(f).size <= 1_050_268));
  const output = path.join(d.r, 'restore', 'cap');
  const recovered = await cli('restore', writeConfig('cap-recover.json', { capsules: [files[1], files[2]], intent: d.pinOutputs[0], keyBackup: [], keyRef: [], output }), { cold: true });
  assert.equal(recovered.code, 0, JSON.stringify(recovered));
  assert.equal(sha(output), createHash('sha3-512').update(big).digest('hex'));
});

test('a creator self-check that cannot reconstruct publishes nothing', async () => {
  const d = layout('transparent-no-reconstruction');
  const faulty = { ...provider, slotOperations: { ...provider.slotOperations, unwrapDek: async () => { throw new Error('injected'); } } };
  const result = await createTransparentKit({ ...options(d), provider: faulty });
  assert.equal(result.kitComplete, false); assert.equal(result.errorCode, 'kit-incomplete'); assert.equal(result.outputs.length, 0);
  assert.deepEqual(state(d), [0, 0, 0]);
});

test('pins commit independently after delivery, with immediate readback and final reader validation', async () => {
  for (const [event, expected] of [['before-cohort-pin', 0], ['after-cohort-pin', 1], ['complete', 2]]) {
    const d = layout('pins-' + event);
    let count = 0;
    const result = await createTransparentKit({ ...options(d), testOnlyFault: (at, outcome) => {
      if (at.startsWith('delivery-subset-recovered:')) {
        assert.deepEqual(state(d), [3, 0, 0]);
        count++;
      }
      if (at !== event) return;
      if (at === 'after-cohort-pin') fs.writeFileSync(outcome.outputPath, '{}');
      else throw new Error('interrupted');
    } });
    assert.equal(count, 3);
    assert.equal(result.deliveryCheck.fullSet, true);
    assert.equal(result.kitComplete, false);
    const pins = result.outputs.filter(o => o.kind === 'cohort-pin');
    assert.equal(pins.length, expected);
    assert.ok(pins.every(o => o.visibility === 'committed' && o.pathConfirmed
      && o.cleanup === 'complete' && o.durability === 'full-sync-confirmed'));
    assert.deepEqual(state(d), [3, Number(expected > 0), Number(expected === 2)]);
  }
});

test('a failure or cancellation before publication writes nothing; a failed readback leaves the files visible and incomplete', async () => {
  const early = layout('transparent-early'), controller = new AbortController();
  const stopped = await createTransparentKit({ ...options(early), signal: controller.signal,
    testOnlyFault: (at) => { if (at === 'self-checked') controller.abort(); } });
  assert.equal(stopped.kitComplete, false); assert.equal(stopped.errorCode, 'cancelled'); assert.equal(stopped.outputs.length, 0);
  assert.deepEqual(state(early), [0, 0, 0]);
  const damaged = layout('transparent-damaged');
  const mismatch = await createTransparentKit({ ...options(damaged), testOnlyFault: (at, outcome) => {
    if (at !== 'after-capsule') return;
    const bytes = fs.readFileSync(outcome.outputPath); bytes[bytes.length - 1] ^= 1; fs.writeFileSync(outcome.outputPath, bytes);
  } });
  assert.equal(mismatch.kitComplete, false); assert.equal(mismatch.errorCode, 'kit-incomplete');
  assert.equal(mismatch.outputs.length, 1); assert.equal(mismatch.outputs[0].visibility, 'committed'); assert.deepEqual(state(damaged), [1, 0, 0]);
  // A capsule corrupted after the readback is caught by the delivered-pair checks.
  const late = layout('transparent-late'), paths = [];
  let corrupted = false;
  const incomplete = await createTransparentKit({ ...options(late), testOnlyFault: (at, outcome) => {
    if (at === 'after-capsule') paths.push(outcome.outputPath);
    if (at === 'delivery-subset-recovered:0-1' && !corrupted) {
      corrupted = true;
      const bytes = fs.readFileSync(paths[1]); bytes[bytes.length - 1] ^= 1; fs.writeFileSync(paths[1], bytes);
    }
  } });
  assert.equal(incomplete.kitComplete, false); assert.equal(incomplete.errorCode, 'kit-incomplete');
  assert.deepEqual(state(late), [3, 0, 0]);
  assert.equal(incomplete.outputs.length, 3); assert.ok(incomplete.outputs.every((o) => o.visibility === 'committed'));
  assert.deepEqual(incomplete.deliveryCheck.subsets.map((r) => r.recovered), [true, true, false]);
  assert.equal(incomplete.deliveryCheck.fullSet, false);
});

}
