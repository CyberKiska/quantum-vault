import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3DiscardPublication, createExploratoryV3SelfCheckPublication,
  recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { createExploratoryV3Qvcs, createExploratoryV3QvcsCreationTransaction,
  withExploratoryV3ValidatedRecipientCandidates } from '../../src/core/crypto/v3/m2/qvcs.js';

// Public committed sealed-recovery vectors and their synthetic key: no platform
// adapter, external tool or qualification reader is involved in these cases.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('kit recovery needs the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
const capsules = await Promise.all(index.vectors[0].capsules.map(async ({ file }) =>
  Uint8Array.from(await readFile(`${root}/${file}`))));
const expected = Uint8Array.from(Buffer.from(index.expectedEntryHex, 'hex'));
const { privateKeyDerHex, ...identity } = index.candidate;
const recoveryIntent = { expectedCohortRef: index.expectedCohortRef };
const provider = await createExploratoryV3NodeRecoveryProvider();
const flip = (bytes, at) => { const copy = Uint8Array.from(bytes); copy[at] ^= 1; return copy; };

// Inner capsules of the same cohort as the sealed vectors, resealed under the vectors' key: a second
// carrier of one authenticated capsule, as a rotation or a retained old copy produces.
const pipeline = 'docs/schema/corpus/v3/m2/recovery-pipeline';
const readInner = async (name) => Uint8Array.from(await readFile(`${pipeline}/${name}.qvic`));
const seed = Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')).slice(-64);
const recipient = await provider.carrierOperations.seedExpand({ seed });
const reseal = async (innerCapsuleBytes) => (await createExploratoryV3Qvcs({ authorizeCreation: async () => true,
  creationTransaction: createExploratoryV3QvcsCreationTransaction(), digestProvider: provider.digestProvider,
  innerCapsuleBytes: Uint8Array.from(innerCapsuleBytes), operations: provider.carrierOperations,
  participantBindingKind: 0, participantId: new Uint8Array(32), participantSetReferenceDigest: new Uint8Array(64),
  recipientPublicKey: recipient.publicKey, recipientPublicKeyRef: identity.claimedPublicKeyRef })).bytes;

async function attempt(inputs, { excludeUnopened = true, intent = recoveryIntent } = {}) {
  const publication = createExploratoryV3SelfCheckPublication(expected), report = {};
  let error = null;
  try {
    await withExploratoryV3ValidatedRecipientCandidates({
      candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }],
      digestProvider: provider.digestProvider, operations: provider.carrierOperations,
      consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: inputs,
        recoveryIntent: intent, publication: publication.operations, excludeUnopened, report }) });
  } catch (caught) { error = caught.code ?? caught.message; }
  return { recovered: publication.complete, inputs: report.inputs, error };
}

test('a damaged, truncated or foreign extra input no longer blocks a sufficient intact set', async () => {
  const [a, b, c] = capsules;
  assert.deepEqual(await attempt([a, b, c]),
    { recovered: true, inputs: ['opened', 'opened', 'opened'], error: null });
  for (const [damaged, status] of [
    [flip(c, c.length >> 1), 'locked-or-corrupt'],
    [flip(c, c.length - 1), 'locked-or-corrupt'],
    [flip(c, 40), 'locked-or-corrupt'],
    [c.subarray(0, c.length - 1), 'format-invalid'],
    [new TextEncoder().encode('QVv1-5-0 predecessor container'), 'unsupported'],
  ]) {
    assert.deepEqual(await attempt([a, Uint8Array.from(damaged), b]),
      { recovered: true, inputs: ['opened', status, 'opened'], error: null });
  }
  assert.deepEqual(await attempt([a, a, c]),
    { recovered: true, inputs: ['opened', 'duplicate', 'opened'], error: null });
});

test('exclusion never lowers the threshold or replaces authentication', async () => {
  const [a, b, c] = capsules;
  // Below threshold the sealed lane keeps its existing coarse public class.
  assert.deepEqual(await attempt([a, flip(b, 5000), flip(c, 5000)]), { recovered: false,
    inputs: ['opened', 'locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([a, a]),
    { recovered: false, inputs: ['opened', 'duplicate'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([flip(a, 5000), flip(b, 5000)]), { recovered: false,
    inputs: ['locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
  // A wrong independent pin is still refused after every input opened.
  const wrongPin = { expectedCohortRef: { ...index.expectedCohortRef, digestValue: 'ab'.repeat(64) } };
  assert.deepEqual(await attempt([a, b, c], { intent: wrongPin }),
    { recovered: false, inputs: ['opened', 'opened', 'opened'], error: 'unanchored' });
});

test('a resealed copy of a capsule is one input: reported duplicate, never counted twice', async () => {
  const [a, b, c] = capsules, [innerA, innerB] = [await readInner('positive-capsule-0'), await readInner('positive-capsule-1')];
  const a2 = await reseal(innerA), b2 = await reseal(innerB);
  assert.notDeepEqual(a2, a);
  const recovered = { recovered: true, error: null };
  assert.deepEqual(await attempt([a, a2, b]), { ...recovered, inputs: ['opened', 'duplicate', 'opened'] });
  assert.deepEqual(await attempt([a2, a, b]), { ...recovered, inputs: ['opened', 'duplicate', 'opened'] });
  assert.deepEqual(await attempt([a, a2, c]), { ...recovered, inputs: ['opened', 'duplicate', 'opened'] });
  // Two carriers of one capsule never reach the threshold of two.
  assert.deepEqual(await attempt([a, a2]), { recovered: false, inputs: ['opened', 'duplicate'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([a, a2, a]), { recovered: false, inputs: ['opened', 'duplicate', 'duplicate'], error: 'locked-or-corrupt' });
  // Rotation of two capsules: old and new carriers of both, plus the third.
  assert.deepEqual(await attempt([a, a2, b, b2, c]), { ...recovered, inputs: ['opened', 'duplicate', 'opened', 'duplicate', 'opened'] });
});

test('a damaged resealed copy is reported damaged, not folded into the capsule it claims to repeat', async () => {
  const [a, b] = capsules, a2 = await reseal(await readInner('positive-capsule-0'));
  assert.deepEqual(await attempt([a, flip(a2, a2.length - 1), b]),
    { recovered: true, inputs: ['opened', 'locked-or-corrupt', 'opened'], error: null });
});

test('recovery takes one input up to the 16-capsule personal maximum and refuses one more, in either lane', async () => {
  const [a, b, c] = capsules, [innerA, innerB] = [await readInner('positive-capsule-0'), await readInner('positive-capsule-1')];
  const copies = [];
  for (let i = 0; i < 13; i += 1) copies.push(await reseal(i % 2 ? innerB : innerA));
  const sixteen = [a, b, c, ...copies];
  assert.deepEqual(await attempt(sixteen), { recovered: true, error: null,
    inputs: ['opened', 'opened', 'opened', ...Array(13).fill('duplicate')] });
  assert.equal((await attempt([...sixteen, await reseal(innerB)])).error, 'initial kit capsule bounds exceeded');
  assert.equal((await attempt([])).error, 'initial kit capsule bounds exceeded');
  assert.equal((await attempt([...sixteen, a], { excludeUnopened: false })).error, 'initial kit capsule bounds exceeded');
  assert.equal((await attempt([a], { excludeUnopened: false })).error, 'initial kit capsule bounds exceeded');
  // One input is allowed in the recovery lane so a custodian can confirm their capsule; it never recovers.
  assert.deepEqual(await attempt([a]), { recovered: false, inputs: ['opened'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([flip(a, 5000)]), { recovered: false, inputs: ['locked-or-corrupt'], error: 'locked-or-corrupt' });
});

test('a different capsule that claims the same position is never merged into it', async () => {
  const [a, b] = capsules, [innerA] = [await readInner('positive-capsule-0')];
  // Another cohort's capsule 0, sealed under the same key: it opens, differs from capsule 0 in everything
  // authenticated, and fails the whole attempt at the pin instead of being dropped as a copy.
  const foreign = await reseal(await readInner('manifest-state-capsule-0'));
  assert.deepEqual(await attempt([a, b, foreign]), { recovered: false, error: 'unanchored', inputs: ['opened', 'opened', 'opened'] });
  assert.deepEqual(await attempt([a, await reseal(innerA), foreign, b]),
    { recovered: false, error: 'unanchored', inputs: ['opened', 'duplicate', 'opened', 'opened'] });
});

test('the recovery lane opens each input once: the same work as the strict lane, plus one trial per extra carrier', async () => {
  let decapsulations = 0;
  const counting = { ...provider, carrierOperations: { ...provider.carrierOperations,
    decapsulate: async (input) => { decapsulations += 1; return provider.carrierOperations.decapsulate(input); } } };
  async function work(inputs, excludeUnopened) {
    decapsulations = 0;
    const sink = createExploratoryV3SelfCheckPublication(expected);
    await withExploratoryV3ValidatedRecipientCandidates({
      candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }],
      digestProvider: counting.digestProvider, operations: counting.carrierOperations,
      consume: (candidates) => recoverExploratoryV3Kit({ provider: counting, candidates, capsules: inputs, recoveryIntent,
        publication: sink.operations, excludeUnopened, report: {} }) });
    assert.equal(sink.complete, true);
    return decapsulations;
  }
  const [a, b, c] = capsules;
  const strict = await work([a, b, c], false);
  assert.equal(await work([a, b, c], true), strict, 'three inputs cost what the strict lane costs');
  const pair = await work([a, b], false);
  assert.equal(await work([a, b], true), pair);
  // A damaged spare and a second carrier of capsule 0 each cost one trial, not two.
  const a2 = await reseal(await readInner('positive-capsule-0'));
  assert.equal(await work([a, flip(c, 5000), b], true), pair + 1);
  assert.equal(await work([a, a2, b], true), pair + 1);
});

test('creation self-check path stays all-or-nothing and reports no per-input status', async () => {
  const [a, b, c] = capsules;
  assert.deepEqual(await attempt([a, b, c], { excludeUnopened: false }),
    { recovered: true, inputs: undefined, error: null });
  assert.deepEqual(await attempt([a, b, flip(c, 5000)], { excludeUnopened: false }),
    { recovered: false, inputs: undefined, error: 'locked-or-corrupt' });
});

test('drill sink completes only after full authenticated recovery and keeps no plaintext', async () => {
  const drill = createExploratoryV3DiscardPublication();
  await withExploratoryV3ValidatedRecipientCandidates({
    candidates: [{ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) }],
    digestProvider: provider.digestProvider, operations: provider.carrierOperations,
    consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: capsules.slice(0, 2),
      recoveryIntent, publication: drill.operations, excludeUnopened: true }) });
  assert.equal(drill.complete, true);
  assert.deepEqual(Object.keys(drill), ['complete', 'operations']);
});

}
