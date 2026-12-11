import { captureV3KitCreationSource } from '../../src/core/cli/lib/v3-node-creator-source.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3CustodianKit } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { checkExploratoryV3PreservedReader } from '../../src/core/cli/lib/v3-offline-reader.js';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { deriveExploratoryV3RecipientPublicKeyReference, encodeExploratoryV3RecipientSeedKey,
  withExploratoryV3ValidatedRecipientCandidates } from '../../src/core/crypto/v3/m2/qvcs.js';
import { importExploratoryV3RecoveryIntent } from '../../src/core/crypto/v3/m2/recovery-intent.js';
import { fingerprintExploratoryV3PublicKeyReference } from '../../src/core/cli/lib/v3-key-fingerprint.js';

// Platform suite: needs a freshly built reader for its file adapter, like the other kit tests.
if (process.env.QV_M3_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const reader = process.env.QV_M3_READER;
if (!reader) throw new Error('QV_M3_READER must name a freshly built offline reader');
const root = fs.mkdtempSync('/private/tmp/qv-m3-custodian-');
const source = new Uint8Array(65536).fill(0x5c);
const expectedDigest = createHash('sha3-512').update(source).digest('hex');
let provider, adapter, preservedReader, custodians;

const dirs = (name) => {
  const r = path.join(root, name); fs.mkdirSync(r, { mode: 0o700 });
  for (const p of ['capsule-0', 'capsule-1', 'capsule-2', 'pin-a', 'pin-b']) fs.mkdirSync(path.join(r, p), { mode: 0o700 });
  return { r, capsuleDirectories: [0, 1, 2].map((i) => path.join(r, `capsule-${i}`)), pinPaths: [path.join(r, 'pin-a', 'intent.json'), path.join(r, 'pin-b', 'intent.json')] };
};
const options = (d, extra = {}) => ({ sourceBytes: source, provider, adapter, recipients: custodians.map(({ publicKey, publicKeyRef }) =>
  ({ publicKey: Uint8Array.from(publicKey), publicKeyRef })), acknowledgeIndependentRetention: true, preservedReader, ...d, ...extra });
const capsuleCount = (d) => d.capsuleDirectories.reduce((sum, p) => sum + fs.readdirSync(p).length, 0);
const listing = (d) => [capsuleCount(d), ...d.pinPaths.map((p) => fs.readdirSync(path.dirname(p)).length)];

// Three distinct synthetic custodian keys (public test data, never a real key).
async function custodianKey(seedByte) {
  const seed = Uint8Array.from({ length: 64 }, (_, i) => (i * 7 + seedByte) & 0xff);
  const keys = await provider.carrierOperations.seedExpand({ seed });
  const publicKey = Uint8Array.from(keys.publicKey);
  const publicKeyRef = deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider });
  const candidate = () => ({ claimedPublicKeyRef: publicKeyRef, keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    kemSuiteId: 'ML-KEM-1024-FIPS203-v1', privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1',
    privateKeyDer: encodeExploratoryV3RecipientSeedKey(seed) });
  return { publicKey, publicKeyRef, candidate };
}

// Recovers the way two custodians would: their capsule files and their own keys, nothing else.
async function recover(files, keys, intentPath) {
  const sink = createExploratoryV3SelfCheckPublication(source), report = {};
  let error = null;
  try {
    await withExploratoryV3ValidatedRecipientCandidates({ candidates: keys.map((key) => key.candidate()),
      digestProvider: provider.digestProvider, operations: provider.carrierOperations,
      consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: files.map((f) => Uint8Array.from(fs.readFileSync(f))),
        recoveryIntent: importExploratoryV3RecoveryIntent(fs.readFileSync(intentPath)), publication: sink.operations,
        excludeUnopened: true, report }) });
  } catch (caught) { error = caught.code ?? caught.message; }
  return { recovered: sink.complete, inputs: report.inputs, error };
}

before(async () => {
  provider = await createExploratoryV3NodeRecoveryProvider();
  adapter = loadExploratoryV3PosixAdapter(path.join(reader, 'v3-posix.node'));
  preservedReader = await checkExploratoryV3PreservedReader(reader);
  custodians = [await custodianKey(1), await custodianKey(2), await custodianKey(3)];
});
after(() => fs.rmSync(root, { recursive: true, force: true }));

test('source replacement after self-check prevents the first custodian kit output', async () => {
  const d = dirs('source-changed');
  const filePath = path.join(d.r, 'entry.bin');
  fs.writeFileSync(filePath, source);
  const capture = await captureV3KitCreationSource({ adapter, filePath });
  try {
    const result = await createExploratoryV3CustodianKit({ ...options(d), sourceBytes: capture.bytes,
      revalidateSource: capture.revalidate, testOnlyFault(at) {
        if (at === 'self-checked') {
          fs.renameSync(filePath, filePath + '.initial');
          fs.writeFileSync(filePath, source);
        }
      } });
    assert.equal(result.errorCode, 'kit-incomplete');
    assert.deepEqual(result.outputs, []);
    assert.equal(capsuleCount(d), 0);
  } finally { capture.close(); }
});

test('three custodian keys: each capsule is sealed to its own key, the creator holds none, and the kit reports it', async () => {
  const d = dirs('created'), events = [];
  const result = await createExploratoryV3CustodianKit({ ...options(d), testOnlyFault: (at) => {
    if (at.startsWith('creator-subset-recovered:')) events.push(at.split(':')[1]);
  } });
  assert.equal(result.kitDelivered, true, JSON.stringify(result));
  assert.equal(result.kitComplete, false);
  assert.equal(result.custodianConfirmation, 'pending');
  assert.equal(result.custodyMode, 'custodian-keys');
  assert.equal(result.openingKeyConcentration, 'one-distinct-key-per-capsule');
  assert.equal(result.creatorHoldsOpeningKey, false);
  assert.deepEqual(result.outputs.map((o) => o.kind), ['capsule', 'capsule', 'capsule', 'cohort-pin', 'cohort-pin']);
  assert.ok(result.outputs.every((o) => o.visibility === 'committed' && o.durability === 'full-sync-confirmed'));
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => o.custodianKeyRef), custodians.map((c) => c.publicKeyRef.digestValue));
  assert.ok(result.outputs.slice(0, 3).every((o) => /^([0-9a-f]{4}-){7}[0-9a-f]{4}$/u.test(o.custodianKeyFingerprint)));
  assert.deepEqual(result.outputs.slice(0, 3).map((o) => o.custodianKeyFingerprint),
    custodians.map((c) => fingerprintExploratoryV3PublicKeyReference(c.publicKeyRef)));
  assert.deepEqual(events, ['0-1', '0-2', '1-2']);
  assert.deepEqual(result.reconstructionCheck, { basis: 'throwaway-key-copies-of-the-same-inner-capsules', subsetSize: 2,
    cap: 35, cover: 'exhaustive', planned: 3, fullSet: true,
    subsets: [[0, 1], [0, 2], [1, 2]].map((capsules) => ({ capsules, recovered: true })) });
  assert.deepEqual(result.readback, { framing: 3, byteIdentical: 3, capsules: 3 });
  // Nothing but three capsules and two pins is written: no key backup, secret or reference.
  assert.deepEqual(listing(d), [3, 1, 1]);
  assert.doesNotMatch(JSON.stringify(result), /privateKey|seed|secret/iu);

  const files = result.outputs.slice(0, 3).map((o) => o.outputPath);
  // Any two custodians, each with only their own capsule and key, recover the entry.
  for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
    assert.deepEqual(await recover([files[a], files[b]], [custodians[a], custodians[b]], d.pinPaths[0]),
      { recovered: true, inputs: ['opened', 'opened'], error: null }, `${a}${b}`);
  }
  assert.equal(createHash('sha3-512').update(source).digest('hex'), expectedDigest);
  // One custodian does not reach the threshold, with or without the other capsules or the pin.
  for (const keyed of [0, 1, 2]) {
    const inputs = [0, 1, 2].map((i) => (i === keyed ? 'opened' : 'locked-or-corrupt'));
    assert.deepEqual(await recover(files, [custodians[keyed]], d.pinPaths[1]),
      { recovered: false, inputs, error: 'locked-or-corrupt' }, `${keyed}`);
  }
  // A key that is not one of the three opens nothing.
  const stranger = await custodianKey(9);
  assert.deepEqual(await recover(files, [stranger], d.pinPaths[0]),
    { recovered: false, inputs: ['locked-or-corrupt', 'locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
});

test('each custodian needs a directory of their own, apart from the pins, before anything is written', async () => {
  const refused = async (shape) => {
    const d = dirs(`directories-${Math.random().toString(16).slice(2)}`);
    await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), ...shape(d) }),
      /one capsule directory per custodian|retention directories/u);
    assert.deepEqual(listing(d), [0, 0, 0]);
  };
  await refused((d) => ({ capsuleDirectories: d.capsuleDirectories.slice(0, 2) }));
  await refused((d) => ({ capsuleDirectories: [...d.capsuleDirectories, path.join(d.r, 'pin-a')] }));
  await refused((d) => ({ capsuleDirectories: [d.capsuleDirectories[0], d.capsuleDirectories[0], d.capsuleDirectories[2]] }));
  await refused((d) => ({ capsuleDirectories: [d.capsuleDirectories[0], d.capsuleDirectories[1], path.join(d.r, 'pin-b')] }));
  await refused((d) => ({ capsuleDirectories: undefined, capsuleDirectory: d.capsuleDirectories[0] }));
});

test('a repeated, mismatched or miscounted custodian key is refused before anything is written', async () => {
  const [k0, k1, k2] = custodians;
  const as = (...list) => list.map(({ publicKey, publicKeyRef }) => ({ publicKey: Uint8Array.from(publicKey), publicKeyRef }));
  const refused = async (recipients, pattern) => {
    const d = dirs(`refused-${Math.random().toString(16).slice(2)}`);
    await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), recipients }), pattern);
    assert.deepEqual(listing(d), [0, 0, 0]);
  };
  await refused(as(k0, k1, k0), /repeated custodian key/u);
  await refused(as(k0, k0, k0), /repeated custodian key/u);
  await refused(as(k0, k1, { publicKey: k2.publicKey, publicKeyRef: k1.publicKeyRef }), /key reference mismatch/u);
  await refused(as(k0, k1), /one custodian key per capsule/u);
  await refused([...as(k0, k1, k2), as(k0)[0]], /one custodian key per capsule/u);
  await refused([...as(k0, k1), { publicKey: new Uint8Array(1_568), publicKeyRef: k2.publicKeyRef }], /./u);
  await refused([...as(k0, k1), { publicKey: new Uint8Array(1_567), publicKeyRef: k2.publicKeyRef }], /./u);
  await refused([...as(k0, k1), { publicKey: k2.publicKey, publicKeyRef: { ...k2.publicKeyRef, objectType: 'custody-cohort' } }], /./u);
});

test('a failure or cancellation before publication writes nothing; a failed readback leaves the files visible and incomplete', async () => {
  const early = dirs('early'), controller = new AbortController();
  const stopped = await createExploratoryV3CustodianKit({ ...options(early), signal: controller.signal,
    testOnlyFault: (at) => { if (at === 'creator-subset-recovered:0-1') controller.abort(); } });
  assert.equal(stopped.kitComplete, false); assert.equal(stopped.errorCode, 'cancelled');
  assert.equal(stopped.kitDelivered, false); assert.equal(stopped.custodianConfirmation, 'not-applicable');
  assert.equal(stopped.outputs.length, 0); assert.equal(stopped.reconstructionCheck.subsets.length, 1);
  assert.equal(stopped.reconstructionCheck.fullSet, null);
  assert.deepEqual(listing(early), [0, 0, 0]);

  const faulted = dirs('faulted');
  const failed = await createExploratoryV3CustodianKit({ ...options(faulted),
    testOnlyFault: (at) => { if (at === 'self-checked') throw new Error('stop before publication'); } });
  assert.equal(failed.kitComplete, false); assert.equal(failed.errorCode, 'kit-incomplete');
  assert.deepEqual(listing(faulted), [0, 0, 0]);

  const damaged = dirs('damaged');
  const mismatch = await createExploratoryV3CustodianKit({ ...options(damaged), testOnlyFault: (at, outcome) => {
    if (at !== 'after-capsule') return;
    const bytes = fs.readFileSync(outcome.outputPath); bytes[bytes.length - 1] ^= 1; fs.writeFileSync(outcome.outputPath, bytes);
  } });
  assert.equal(mismatch.kitComplete, false); assert.equal(mismatch.errorCode, 'kit-incomplete');
  assert.equal(mismatch.outputs.length, 1); assert.equal(mismatch.outputs[0].visibility, 'committed');
  assert.deepEqual(listing(damaged), [1, 0, 0]);
  assert.deepEqual(mismatch.readback, { framing: 1, byteIdentical: 0, capsules: 3 });
});

test('a creator self-check that cannot reconstruct publishes nothing and names every failed check', async () => {
  const d = dirs('no-reconstruction');
  // Recovery-only provider fault: creation still seals, but nothing can be unwrapped back.
  const faulty = { ...provider, slotOperations: { ...provider.slotOperations, unwrapDek: async () => { throw new Error('injected'); } } };
  const result = await createExploratoryV3CustodianKit({ ...options(d), provider: faulty });
  assert.equal(result.kitComplete, false); assert.equal(result.errorCode, 'kit-incomplete');
  assert.equal(result.outputs.length, 0);
  assert.deepEqual(result.reconstructionCheck.subsets.map((r) => r.recovered), [false, false, false]);
  assert.equal(result.reconstructionCheck.fullSet, false);
  assert.deepEqual(listing(d), [0, 0, 0]);
});

test('creation refuses an unsupported adapter and missing retention acknowledgements before any key work', async () => {
  const d = dirs('preconditions');
  await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), adapter: { ...adapter, osBuild: '' } }), /unsupported file adapter tuple/u);
  await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), acknowledgeIndependentRetention: false }), /retention required/u);
  await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), pinPaths: [d.pinPaths[0]] }), /retention required/u);
  await assert.rejects(createExploratoryV3CustodianKit({ ...options(d), pinPaths: [d.pinPaths[0], path.join(d.r, 'pin-a', 'second.json')] }),
    /separate explicit retention directories/u);
  assert.deepEqual(listing(d), [0, 0, 0]);
});

}
