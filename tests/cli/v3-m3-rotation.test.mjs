import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { deriveExploratoryV3RecipientPublicKeyReference, encodeExploratoryV3RecipientSeedKey, resealExploratoryV3Qvcs,
  withExploratoryV3ValidatedRecipientCandidates } from '../../src/core/crypto/v3/m2/qvcs.js';

// Public committed sealed-recovery vectors, their synthetic key, and synthetic new keys: no adapter or reader.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('rotation needs the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
const capsules = await Promise.all(index.vectors[0].capsules.map(async ({ file }) => Uint8Array.from(await readFile(`${root}/${file}`))));
const expected = Uint8Array.from(Buffer.from(index.expectedEntryHex, 'hex'));
const { privateKeyDerHex, ...identity } = index.candidate;
const pin = { expectedCohortRef: index.expectedCohortRef };
const provider = await createExploratoryV3NodeRecoveryProvider();
const owner = () => ({ ...identity, privateKeyDer: Uint8Array.from(Buffer.from(privateKeyDerHex, 'hex')) });

async function newKey(byte) {
  const seed = Uint8Array.from({ length: 64 }, (_, i) => (i * 5 + byte) & 0xff);
  const keys = await provider.carrierOperations.seedExpand({ seed });
  const publicKey = Uint8Array.from(keys.publicKey);
  const publicKeyRef = deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider });
  return { publicKey, publicKeyRef, candidate: () => ({ claimedPublicKeyRef: publicKeyRef, keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    kemSuiteId: 'ML-KEM-1024-FIPS203-v1', privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1',
    privateKeyDer: encodeExploratoryV3RecipientSeedKey(seed) }) };
}
const X = await newKey(11), Y = await newKey(23);

const reseal = (bytes, { candidates = [owner()], recipient = X, expectedCohortRef = index.expectedCohortRef, signal } = {}) =>
  withExploratoryV3ValidatedRecipientCandidates({ candidates, digestProvider: provider.digestProvider,
    operations: provider.carrierOperations, signal,
    consume: (validated) => resealExploratoryV3Qvcs({ authorizeCreation: async () => true, authorizeSecretWork: async () => true,
      bytes: Uint8Array.from(bytes), candidates: validated, digestProvider: provider.digestProvider, expectedCohortRef,
      operations: provider.carrierOperations, recipientPublicKey: Uint8Array.from(recipient.publicKey),
      recipientPublicKeyRef: recipient.publicKeyRef, signal }) });
const rotated = async (bytes, options) => Uint8Array.from((await reseal(bytes, options)).bytes);

async function attempt(inputs, keys) {
  const sink = createExploratoryV3SelfCheckPublication(expected), report = {};
  let error = null;
  try {
    await withExploratoryV3ValidatedRecipientCandidates({ candidates: keys, digestProvider: provider.digestProvider,
      operations: provider.carrierOperations,
      consume: (candidates) => recoverExploratoryV3Kit({ provider, candidates, capsules: inputs, recoveryIntent: pin,
        publication: sink.operations, excludeUnopened: true, report }) });
  } catch (caught) { error = caught.code ?? caught.message; }
  return { recovered: sink.complete, inputs: report.inputs, error };
}

test('a resealed capsule opens with the new key only, and recovers with the unrotated capsules', async () => {
  const [a, b, c] = capsules;
  const a2 = await rotated(a);
  assert.notDeepEqual(a2, a);
  assert.equal(a2.length, a.length);
  assert.deepEqual(await attempt([a2, b], [X.candidate(), owner()]), { recovered: true, inputs: ['opened', 'opened'], error: null });
  assert.deepEqual(await attempt([a2, c], [X.candidate(), owner()]), { recovered: true, inputs: ['opened', 'opened'], error: null });
  // The old key no longer opens the new carrier, and the new key does not open the old capsules.
  assert.deepEqual(await attempt([a2, b], [owner()]), { recovered: false, inputs: ['locked-or-corrupt', 'opened'], error: 'locked-or-corrupt' });
  assert.deepEqual(await attempt([a, b], [X.candidate()]), { recovered: false, inputs: ['locked-or-corrupt', 'locked-or-corrupt'], error: 'locked-or-corrupt' });
});

test('old and new carriers of one capsule count once, in either order, and rotation can be repeated', async () => {
  const [a, b, c] = capsules, a2 = await rotated(a), a3 = await rotated(a2, { candidates: [X.candidate()], recipient: Y });
  const keys = () => [owner(), X.candidate(), Y.candidate()];
  assert.deepEqual(await attempt([a, a2, b], keys()), { recovered: true, inputs: ['opened', 'duplicate', 'opened'], error: null });
  assert.deepEqual(await attempt([a2, a, b], keys()), { recovered: true, inputs: ['opened', 'duplicate', 'opened'], error: null });
  assert.deepEqual(await attempt([a, a2, a3, c], keys()), { recovered: true, inputs: ['opened', 'duplicate', 'duplicate', 'opened'], error: null });
  assert.deepEqual(await attempt([a3, b], [Y.candidate(), owner()]), { recovered: true, inputs: ['opened', 'opened'], error: null });
  assert.deepEqual(await attempt([a, a2, a3], keys()), { recovered: false, inputs: ['opened', 'duplicate', 'duplicate'], error: 'locked-or-corrupt' });
});

test('rotation is refused for a wrong key, a wrong pin, the same key, a malformed pin or a mismatched key, and never partly', async () => {
  const [a] = capsules, stranger = await newKey(41);
  const refused = (options, code) => assert.rejects(reseal(a, options), (error) => error?.code === code, code);
  await refused({ candidates: [stranger.candidate()] }, 'locked-or-corrupt');
  await refused({ candidates: [] }, 'locked-or-corrupt');
  await refused({ expectedCohortRef: { ...index.expectedCohortRef, digestValue: 'ab'.repeat(64) } }, 'unanchored');
  await refused({ expectedCohortRef: { ...index.expectedCohortRef, objectType: 'public-key' } }, 'format-invalid');
  await refused({ expectedCohortRef: null }, 'format-invalid');
  await refused({ recipient: { publicKey: X.publicKey, publicKeyRef: Y.publicKeyRef } }, 'format-invalid');
  await refused({ recipient: { publicKey: X.publicKey, publicKeyRef: { digestValue: 'zz' } } }, 'format-invalid');
  const controller = new AbortController(); controller.abort();
  await assert.rejects(reseal(a, { signal: controller.signal }), (error) => error?.code === 'cancelled');
  // Sealing to the key that opened the carrier changes nothing and is refused.
  await refused({ recipient: { publicKey: X.publicKey, publicKeyRef: identity.claimedPublicKeyRef } }, 'policy-ineligible');
});

test('the result carries the new carrier and key references, never the inner capsule or a private key', async () => {
  const result = await reseal(capsules[1]);
  assert.deepEqual(Object.keys(result).sort(), ['bytes', 'conformingBytesEnabled', 'operationallyEnabled', 'plaintextReleaseEnabled',
    'productionEligible', 'recipientPublicKeyRef', 'releaseEligible', 'resealed', 'selfChecked', 'sourcePublicKeyRef', 'status']);
  assert.deepEqual(result.recipientPublicKeyRef, X.publicKeyRef);
  assert.deepEqual(result.sourcePublicKeyRef, identity.claimedPublicKeyRef);
  assert.equal(result.resealed, true);
});

}
