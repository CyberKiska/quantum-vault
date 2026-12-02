import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit, V3_KIT_CAPSULE_MAXIMUM_BYTES }
  from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3EphemeralRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { prepareExploratoryV3Archive, V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../src/core/crypto/v3/create-archive.js';
import { disposeExploratoryV3Qvfr, writeExploratoryV3QvfrSet } from '../../src/core/crypto/v3/m2/qvfr.js';

// The lane's size cap against what the in-memory core can actually create: no adapter or reader. Exact runtime only.
if (process.version !== 'v26.13.0' || process.versions.openssl !== '3.5.9') {
  test('lane sizes need the exact Node 26.13.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createExploratoryV3NodeRecoveryProvider();
const transparentProvider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
const entry = (length) => Uint8Array.from({ length }, (_, i) => (i * 131 + (i >> 8) * 7 + 3) & 0xff);
// The longest private metadata the path profile permits: eight 127-byte segments and a 127-byte media type.
const longest = { logicalName: Array.from({ length: 8 }, () => 'a'.repeat(127)).join('/'), mediaType: `a/${'b'.repeat(125)}` };
const sinkFor = (bytes) => createExploratoryV3SelfCheckPublication(bytes);

test('the cap is creatable and recoverable with the longest metadata, in both disclosure modes, within the capsule bound', async () => {
  assert.equal(V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES, 2_000_000);
  const source = entry(V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES);
  const recover = async (archive, candidates, recoveryProvider = provider) => {
    const sink = sinkFor(source);
    await recoverExploratoryV3Kit({ provider: recoveryProvider, candidates, capsules: archive.capsules.slice(1), recoveryIntent: { expectedCohortRef: archive.expectedCohortRef },
      publication: sink.operations, excludeUnopened: true });
    assert.equal(sink.complete, true);
  };
  const transparent = await prepareExploratoryV3Archive({ sourceBytes: source, provider: transparentProvider,
    disclosure: 'transparent', privateMetadata: longest });
  assert.ok(transparent.capsules.every((c) => c.length <= V3_KIT_CAPSULE_MAXIMUM_BYTES));
  await recover(transparent, [], transparentProvider);
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    const sealed = await prepareExploratoryV3Archive({ sourceBytes: source, provider, privateMetadata: longest, recipients: [recipient, recipient, recipient] });
    // The bound is the sealed size in the 1 MiB padding class, and the cap leaves that class unchanged for any metadata.
    assert.deepEqual(sealed.capsules.map((c) => c.length), [V3_KIT_CAPSULE_MAXIMUM_BYTES, V3_KIT_CAPSULE_MAXIMUM_BYTES, V3_KIT_CAPSULE_MAXIMUM_BYTES]);
    await recover(sealed, candidates);
  } });
});

test('one byte over the cap is refused before anything is sealed', async () => {
  const over = entry(V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES + 1);
  await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: over, provider: transparentProvider,
    disclosure: 'transparent' }), /creation entry cap exceeded/u);
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    await assert.rejects(prepareExploratoryV3Archive({ sourceBytes: over, provider, recipients: [recipient, recipient, recipient] }), /creation entry cap exceeded/u);
  } });
});

test('the cap sits below what the in-memory core can create, and the limit above it is the single-allocation rule', async () => {
  // A QVFR fragment body is one allocation of at most 1 MiB, so a 2-of-3 payload frame is at most 255 blocks of two
  // symbols: 2,088,960 bytes. That is 2,087,618 bytes of entry with the default metadata. If this moves, the cap
  // and its comment must be revisited together.
  const frameMaximum = 255 * 2 * 4096;
  const set = (length) => writeExploratoryV3QvfrSet({ digestProvider: provider.digestProvider, fragmentCount: 3, recoveryCount: 2,
    source: new Uint8Array(length).fill(1) });
  for (const fragment of await set(frameMaximum)) disposeExploratoryV3Qvfr({ fragment });
  await assert.rejects(set(frameMaximum + 1), (error) => error?.code === 'resource-limit');
  assert.ok(V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES + 2_000 < frameMaximum, 'the cap leaves room for the largest permitted metadata');
});

}
