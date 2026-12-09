import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit, V3_KIT_CAPSULE_MAXIMUM_BYTES,
  V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3EphemeralRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { prepareExploratoryV3Archive } from '../../src/core/crypto/v3/create-archive.js';
import { disposeExploratoryV3VerifiedQvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { openExploratoryV3Qvcs, readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';

// What a sealed carrier shows without its key: its padded class and nothing that names the archive, the cohort or
// the sibling it belongs to. Exact runtime only, like every lane test that creates with the Node provider.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('sealed privacy needs the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createExploratoryV3NodeRecoveryProvider();
const transparentProvider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
const source = Uint8Array.from({ length: 50_000 }, (_, i) => (i * 37 + 11) & 0xff);
const opened = (bytes, candidates) => openExploratoryV3Qvcs({ authorizeSecretWork: async () => true, bytes, candidates,
  digestProvider: provider.digestProvider, operations: provider.carrierOperations });

// Every identifier the inner capsule carries: hex strings of at least 32 bytes anywhere in the verified capsule, and
// in the JSON closure records (state, cohort with its Merkle root, route); the binary envelope is named by its reference.
function identifiers(verifiedCapsule) {
  const found = new Map();
  const walk = (value, label, depth) => {
    if (depth > 8 || value === null || value === undefined) return;
    if (typeof value === 'string') {
      // One value can sit at several places (a leaf's fragment digest is also the fragment's reference): keep every label.
      if (/^[0-9a-f]{64,}$/u.test(value)) found.set(value, [found.get(value), label].filter(Boolean).join(' '));
    } else if (Array.isArray(value)) value.forEach((item, index) => walk(item, `${label}.${index}`, depth + 1));
    else if (typeof value === 'object' && !ArrayBuffer.isView(value)) {
      for (const key of Object.keys(value)) walk(value[key], `${label}.${key}`, depth + 1);
    }
  };
  walk(verifiedCapsule.capsule, 'capsule', 0);
  for (const [index, record] of verifiedCapsule.capsule.closureCarrier.records.entries()) {
    if (record.bytes[0] === 0x7b) walk(JSON.parse(Buffer.from(record.bytes).toString('utf8')), `record.${index}`, 0);
  }
  walk(Buffer.from(verifiedCapsule.capsule.merkleProof).toString('hex'), 'merkleProof', 0);
  return found;
}

test('sealed siblings share one size and none carries an archive, cohort or sibling identifier', async () => {
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    const archive = await prepareExploratoryV3Archive({ sourceBytes: Uint8Array.from(source), provider,
      recipients: [recipient, recipient, recipient], selfCheckRecipient: recipient });
    const carriers = [...archive.capsules, ...archive.selfCheckCapsules];
    assert.equal(carriers.length, 6);
    assert.equal(new Set(carriers.map((bytes) => bytes.length)).size, 1);
    assert.equal(new Set(carriers.map((bytes) => readExploratoryV3QvcsStructure({ bytes }).paddedSizeClassId)).size, 1);
    const needles = new Map();
    for (const bytes of archive.capsules) {
      const { verifiedCapsule } = await opened(bytes, candidates);
      try {
        for (const [value, label] of identifiers(verifiedCapsule)) needles.set(value, [needles.get(value), label].filter(Boolean).join(' '));
      }
      finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule }); }
    }
    const labels = [...needles.values()].join(' ');
    for (const expected of ['archiveId', 'distributionNonce', 'cohortRef', 'stateRef', 'recoveryRouteRef', 'root',
      'fragmentDigest', 'shareDigest', 'merkleProof']) assert.match(labels, new RegExp(`\\b${expected}\\b`, 'u'), expected);
    assert.ok(archive.expectedCohortRef.digestValue && needles.has(archive.expectedCohortRef.digestValue));
    for (const carrier of carriers) {
      const wire = Buffer.from(carrier);
      for (const [value, label] of needles) {
        for (const needle of [Buffer.from(value, 'hex'), Buffer.from(value), Buffer.from(value.toUpperCase())]) {
          assert.equal(wire.indexOf(needle), -1, `${label} appears in a sealed carrier`);
        }
      }
    }
    // The same input sealed again to the same key shares nothing but the carrier's fixed framing.
    const again = await prepareExploratoryV3Archive({ sourceBytes: Uint8Array.from(source), provider,
      recipients: [recipient, recipient, recipient] });
    for (const [index, bytes] of again.capsules.entries()) {
      assert.equal(bytes.length, archive.capsules[index].length);
      assert.notDeepEqual(Buffer.from(bytes.subarray(36)), Buffer.from(archive.capsules[index].subarray(36)));
    }
  } });
});

test('a padding floor raises every sibling to that class and the kit still recovers it', async () => {
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    const archive = await prepareExploratoryV3Archive({ sourceBytes: Uint8Array.from(source), provider,
      paddingFloorClassId: V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS, recipients: [recipient, recipient, recipient],
      selfCheckRecipient: recipient });
    for (const bytes of [...archive.capsules, ...archive.selfCheckCapsules]) {
      assert.equal(bytes.length, V3_KIT_CAPSULE_MAXIMUM_BYTES);
      assert.equal(readExploratoryV3QvcsStructure({ bytes }).paddedSizeClassId, V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS);
    }
    const sink = createExploratoryV3SelfCheckPublication(source);
    await recoverExploratoryV3Kit({ provider, candidates, capsules: archive.capsules.slice(1),
      recoveryIntent: { expectedCohortRef: archive.expectedCohortRef }, publication: sink.operations, excludeUnopened: true });
    assert.equal(sink.complete, true);
    // A floor below the class the content needs changes nothing: this source needs class 2.
    const low = await prepareExploratoryV3Archive({ sourceBytes: new Uint8Array(150_000).fill(5), provider, paddingFloorClassId: 1,
      recipients: [recipient, recipient, recipient] });
    assert.deepEqual(low.capsules.map((bytes) => readExploratoryV3QvcsStructure({ bytes }).paddedSizeClassId), [2, 2, 2]);
  } });
});

test('an unusable padding floor is refused before anything is sealed', async () => {
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    for (const paddingFloorClassId of [0, -1, 1.5, '2', 6, 13, 14]) {
      await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: Uint8Array.from(source), provider, paddingFloorClassId,
        recipients: [recipient, recipient, recipient] }), /unsupported padding floor class/u);
    }
  } });
  await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: Uint8Array.from(source), provider: transparentProvider,
    disclosure: 'transparent', paddingFloorClassId: 2 }), /a transparent archive has no recipient or padding/u);
});
}
