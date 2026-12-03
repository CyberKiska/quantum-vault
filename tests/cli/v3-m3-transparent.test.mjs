import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3EphemeralRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { prepareExploratoryV3Archive } from '../../src/core/crypto/v3/create-archive.js';
import { classifyExploratoryV3Artifact } from '../../src/core/crypto/v3/artifact-classification.js';
import { disposeExploratoryV3VerifiedQvic, verifyExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { readExploratoryV3EnvelopeFrame } from '../../src/core/crypto/v3/qenc/framing.js';

// Transparent mode needs no recipient opening key; archive secrets are protected by threshold custody.
// Exact runtime only: no adapter or reader.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('transparent mode needs the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
const source = Uint8Array.from({ length: 5000 }, (_, i) => (i * 31 + 7) & 0xff);
const archive = await prepareExploratoryV3Archive({ sourceBytes: source, provider, disclosure: 'transparent' });
const pin = { expectedCohortRef: archive.expectedCohortRef };
const flip = (bytes, at) => { const copy = Uint8Array.from(bytes); copy[at] ^= 1; return copy; };

async function attempt(inputs, { excludeUnopened = true, intent = pin } = {}) {
  const sink = createExploratoryV3SelfCheckPublication(source), report = {};
  let error = null;
  try {
    await recoverExploratoryV3Kit({ provider, candidates: [], capsules: inputs, recoveryIntent: intent,
      publication: sink.operations, excludeUnopened, report });
  } catch (caught) { error = caught.code ?? caught.message; }
  return { recovered: sink.complete, inputs: report.inputs, error };
}

test('a transparent archive is three public carriers with no key, framed as transparent capsules', () => {
  assert.deepEqual(Object.keys(provider.carrierOperations), ['randomBytes']);
  assert.equal(provider.profile, 'transparent');
  assert.equal(archive.capsules.length, 3);
  assert.deepEqual(archive.selfCheckCapsules, []);
  assert.equal(new Set(archive.capsules.map((c) => Buffer.from(c).toString('hex'))).size, 3);
  for (const capsule of archive.capsules) {
    const facts = classifyExploratoryV3Artifact({ bytes: capsule });
    assert.equal(facts.kind, 'transparent-capsule'); assert.equal(facts.carrier, 'qvct'); assert.equal(facts.innerMetadata, 'public');
    assert.equal(Buffer.from(capsule.subarray(0, 4)).toString('ascii'), 'QVCT');
    // The disclosure is deliberate: the inner capsule's descriptor is readable in the clear.
    assert.equal(Buffer.from(capsule).includes(Buffer.from('quantum-vault-inner-capsule-descriptor/v3')), true);
  }
});

test('every transparent carrier commits an envelope with only the threshold slot', async () => {
  for (const carrier of archive.capsules) {
    const verified = await verifyExploratoryV3Qvic({ bytes: carrier.subarray(16), carrierKind: 'qvct',
      digestProvider: provider.digestProvider });
    try {
      const envelopes = verified.capsule.closureCarrier.records.filter(({ reference }) => reference.objectType === 'envelope');
      assert.equal(envelopes.length, 1);
      const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopes[0].bytes, digestProvider: provider.digestProvider });
      assert.deepEqual(envelope.document.value.manifest.slots.map(({ slotKind }) => slotKind), ['threshold-recovery']);
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
  }
});

test('the sealed choice stays opaque: the same text is not readable in a sealed carrier', async () => {
  const sealedProvider = await createExploratoryV3NodeRecoveryProvider();
  await withExploratoryV3EphemeralRecipientKey({ provider: sealedProvider, consume: async (candidates, recipient) => {
    const sealed = await prepareExploratoryV3Archive({ sourceBytes: source, provider: sealedProvider, recipients: [recipient, recipient, recipient] });
    for (const capsule of sealed.capsules) {
      assert.equal(classifyExploratoryV3Artifact({ bytes: capsule }).kind, 'sealed-capsule');
      assert.equal(Buffer.from(capsule).includes(Buffer.from('quantum-vault-inner-capsule-descriptor/v3')), false);
    }
  } });
});

test('any two transparent capsules recover with no key, and one capsule or the full set behave as the threshold says', async () => {
  const [a, b, c] = archive.capsules;
  for (const inputs of [[a, b], [a, c], [b, c], [c, a], [a, b, c]]) {
    assert.deepEqual(await attempt(inputs), { recovered: true, inputs: inputs.map(() => 'opened'), error: null });
  }
  for (const inputs of [[a, b], [a, b, c]]) {
    assert.deepEqual(await attempt(inputs, { excludeUnopened: false }), { recovered: true, inputs: undefined, error: null });
  }
  // One capsule is below the threshold and reports its status.
  const alone = await attempt([a]);
  assert.equal(alone.recovered, false); assert.deepEqual(alone.inputs, ['opened']); assert.notEqual(alone.error, null);
});

test('a copy is a duplicate, a damaged capsule names its public failure, and the intact pair still recovers', async () => {
  const [a, b, c] = archive.capsules;
  assert.deepEqual(await attempt([a, Uint8Array.from(a), b]), { recovered: true, inputs: ['opened', 'duplicate', 'opened'], error: null });
  assert.deepEqual(await attempt([a, Uint8Array.from(a)]).then((r) => [r.recovered, r.inputs]), [false, ['opened', 'duplicate']]);
  const damaged = await attempt([a, flip(c, c.length - 1), b]);
  assert.equal(damaged.recovered, true); assert.equal(damaged.inputs[0], 'opened'); assert.equal(damaged.inputs[2], 'opened');
  assert.equal(damaged.inputs[1], 'fixity-failed');
  assert.deepEqual(await attempt([a, c.subarray(0, c.length - 1), b]), { recovered: true, inputs: ['opened', 'format-invalid', 'opened'], error: null });
  assert.deepEqual(await attempt([a, new TextEncoder().encode('QVv1-5-0 predecessor container'), b]),
    { recovered: true, inputs: ['opened', 'unsupported', 'opened'], error: null });
});

test('the independent pin still anchors a transparent recovery, and a sealed and a transparent set are never mixed', async () => {
  const [a, b] = archive.capsules;
  const wrong = { expectedCohortRef: { ...archive.expectedCohortRef, digestValue: 'ab'.repeat(64) } };
  assert.deepEqual(await attempt([a, b], { intent: wrong }), { recovered: false, inputs: ['opened', 'opened'], error: 'unanchored' });
  const sealedProvider = await createExploratoryV3NodeRecoveryProvider();
  await withExploratoryV3EphemeralRecipientKey({ provider: sealedProvider, consume: async (candidates, recipient) => {
    const sealed = await prepareExploratoryV3Archive({ sourceBytes: source, provider: sealedProvider, recipients: [recipient, recipient, recipient] });
    for (const excludeUnopened of [true, false]) {
      assert.equal((await attempt([a, sealed.capsules[1]], { excludeUnopened })).error, 'mixed sealed and transparent capsules');
    }
    assert.equal((await attempt([sealed.capsules[0], sealed.capsules[1]])).error, 'locked-or-corrupt');
  } });
});

test('a sealed provider cannot open QVCT as an implicit fallback', async () => {
  const sealedProvider = await createExploratoryV3NodeRecoveryProvider();
  const sink = createExploratoryV3SelfCheckPublication(source);
  await assert.rejects(recoverExploratoryV3Kit({ provider: sealedProvider, candidates: [],
    capsules: archive.capsules.slice(0, 2), recoveryIntent: pin, publication: sink.operations }),
  (error) => error.code === 'locked-or-corrupt');
  assert.equal(sink.complete, false);
});

test('a transparent archive takes no recipient, and an unknown disclosure is refused', async () => {
  await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: source, provider, disclosure: 'transparent', recipients: [] }), /no recipient/u);
  await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: source, provider, disclosure: 'plain' }), /sealed or transparent/u);
  await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: source, provider }), /one recipient per capsule/u);
});

}
