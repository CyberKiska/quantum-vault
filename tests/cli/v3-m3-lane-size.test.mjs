import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { createExploratoryV3SelfCheckPublication, recoverExploratoryV3Kit, V3_KIT_CAPSULE_MAXIMUM_BYTES }
  from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3EphemeralRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { prepareExploratoryV3Archive, withExploratoryV3StreamedTransparentArchive, V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../src/core/crypto/v3/create-archive.js';
import { createExploratoryV3MemoryByteSource, readExploratoryV3ByteSource } from '../../src/core/crypto/v3/m2/byte-source.js';
import { V3_PERSONAL_INVENTORY_PROFILE_ID } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { planExploratoryV3StreamedCreation, disposeExploratoryV3Qvfr, writeExploratoryV3QvfrSet } from '../../src/core/crypto/v3/m2/qvfr.js';

// The lane's size cap against what the in-memory core can actually create: no adapter or reader. Exact runtime only.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('lane sizes need the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createExploratoryV3NodeRecoveryProvider();
const transparentProvider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
const entry = (length) => Uint8Array.from({ length }, (_, i) => (i * 131 + (i >> 8) * 7 + 3) & 0xff);
// The longest private metadata the path profile permits: eight 127-byte segments and a 127-byte media type.
const longest = { logicalName: Array.from({ length: 8 }, () => 'a'.repeat(127)).join('/'), mediaType: `a/${'b'.repeat(125)}` };
const sinkFor = (bytes) => createExploratoryV3SelfCheckPublication(bytes);

test('a streamed transparent cohort recovers from non-systematic positions and removes tentative stores', async () => {
  const bytes = entry(8001), source = createExploratoryV3MemoryByteSource(bytes);
  for (const refuse of [false, true]) {
    let opened = 0, closed = 0, escaped;
    function open() {
      opened++;
      const chunks = [];
      return { write(bytes) { chunks.push(Uint8Array.from(bytes)); return true; },
        finish() { return createExploratoryV3MemoryByteSource(Buffer.concat(chunks)); },
        remove() { closed++; for (const chunk of chunks) chunk.fill(0); return true; } };
    }
    const attempt = withExploratoryV3StreamedTransparentArchive({ source, provider: transparentProvider,
      profileId: V3_PERSONAL_INVENTORY_PROFILE_ID, geometry: { threshold: 3, capsules: 5 },
      openPayloadStore: open, openTemporaryFragment: open }, async ({ capsules, recoveryIntent }) => {
      escaped = capsules[0];
      if (refuse) throw new Error('consumer stopped');
      const selected = [];
      for (const index of [0, 3, 4]) {
        selected.push(await readExploratoryV3ByteSource({ source: capsules[index], offset: 0n, length: Number(capsules[index].byteLength) }));
      }
      try {
        const sink = sinkFor(bytes);
        await recoverExploratoryV3Kit({ provider: transparentProvider, candidates: [], capsules: selected, recoveryIntent,
          publication: sink.operations });
        assert.ok(sink.complete);
      } finally { for (const capsule of selected) capsule.fill(0); }
    });
    if (refuse) await assert.rejects(attempt, /consumer stopped/);
    else await attempt;
    assert.equal(opened, 6);
    assert.equal(closed, opened);
    await assert.rejects(readExploratoryV3ByteSource({ source: escaped, offset: 0n, length: 1 }), { code: 'staging-failed' });
  }
  for (const [k, n] of [[2,3], [3,5], [2,16], [15,16]]) {
    const budget = planExploratoryV3StreamedCreation({ entryBytes: 1_000_000_000, fragmentCount: n, recoveryCount: k });
    assert.ok(budget.qvpl > 1_000_000_000 && budget.fragment < 512 * 1024 * 1024);
    assert.equal(budget.spoolBytes, budget.qvpl + n * budget.fragment);
    assert.equal(budget.maximumStores, n + 1);
    assert.throws(() => planExploratoryV3StreamedCreation({ entryBytes: 1_000_000_001, fragmentCount: n, recoveryCount: k }));
  }
});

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
