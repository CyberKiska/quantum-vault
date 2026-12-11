import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createNodeRecoveryProvider } from '../../src/core/cli/lib/node-recovery-provider.js';
import { createSelfCheckPublication, recoverKit, KIT_CAPSULE_MAXIMUM_BYTES }
  from '../../src/core/cli/lib/node-kit-recovery.js';
import { withEphemeralRecipientKey } from '../../src/core/cli/lib/pkcs8-backup.js';
import { prepareArchive, withStreamedTransparentArchive, INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../src/core/crypto/create-archive.js';
import { createMemoryByteSource, readByteSource } from '../../src/core/crypto/byte-source.js';
import { PERSONAL_INVENTORY_PROFILE_ID } from '../../src/core/crypto/archive-objects/archive-state.js';
import { planStreamedCreation, disposeQvfr, writeQvfrSet } from '../../src/core/crypto/qvfr.js';

// The lane's size cap against what the in-memory core can actually create: no adapter or reader. Exact runtime only.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('lane sizes need the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createNodeRecoveryProvider();
const transparentProvider = await createNodeRecoveryProvider({ profile: 'transparent' });
const entry = (length) => Uint8Array.from({ length }, (_, i) => (i * 131 + (i >> 8) * 7 + 3) & 0xff);
// The longest private metadata the path profile permits: eight 127-byte segments and a 127-byte media type.
const longest = { logicalName: Array.from({ length: 8 }, () => 'a'.repeat(127)).join('/'), mediaType: `a/${'b'.repeat(125)}` };
const sinkFor = (bytes) => createSelfCheckPublication(bytes);

test('a streamed transparent cohort recovers from non-systematic positions and removes tentative stores', async () => {
  const bytes = entry(8001), source = createMemoryByteSource(bytes);
  for (const refuse of [false, true]) {
    let opened = 0, closed = 0, escaped;
    function open() {
      opened++;
      const chunks = [];
      return { write(bytes) { chunks.push(Uint8Array.from(bytes)); return true; },
        finish() { return createMemoryByteSource(Buffer.concat(chunks)); },
        remove() { closed++; for (const chunk of chunks) chunk.fill(0); return true; } };
    }
    const attempt = withStreamedTransparentArchive({ source, provider: transparentProvider,
      profileId: PERSONAL_INVENTORY_PROFILE_ID, geometry: { threshold: 3, capsules: 5 },
      openPayloadStore: open, openTemporaryFragment: open }, async ({ capsules, recoveryIntent }) => {
      escaped = capsules[0];
      if (refuse) throw new Error('consumer stopped');
      const selected = [];
      for (const index of [0, 3, 4]) {
        selected.push(await readByteSource({ source: capsules[index], offset: 0n, length: Number(capsules[index].byteLength) }));
      }
      try {
        const sink = sinkFor(bytes);
        await recoverKit({ provider: transparentProvider, candidates: [], capsules: selected, recoveryIntent,
          publication: sink.operations });
        assert.ok(sink.complete);
      } finally { for (const capsule of selected) capsule.fill(0); }
    });
    if (refuse) await assert.rejects(attempt, /consumer stopped/);
    else await attempt;
    assert.equal(opened, 6);
    assert.equal(closed, opened);
    await assert.rejects(readByteSource({ source: escaped, offset: 0n, length: 1 }), { code: 'staging-failed' });
  }
  for (const [k, n] of [[2,3], [3,5], [2,16], [15,16]]) {
    const budget = planStreamedCreation({ entryBytes: 1_000_000_000, fragmentCount: n, recoveryCount: k });
    assert.ok(budget.qvpl > 1_000_000_000 && budget.fragment < 512 * 1024 * 1024);
    assert.equal(budget.spoolBytes, budget.qvpl + n * budget.fragment);
    assert.equal(budget.maximumStores, n + 1);
    assert.throws(() => planStreamedCreation({ entryBytes: 1_000_000_001, fragmentCount: n, recoveryCount: k }));
  }
});

test('the cap is creatable and recoverable with the longest metadata, in both disclosure modes, within the capsule bound', async () => {
  assert.equal(INITIAL_CREATION_MAXIMUM_ENTRY_BYTES, 2_000_000);
  const source = entry(INITIAL_CREATION_MAXIMUM_ENTRY_BYTES);
  const recover = async (archive, candidates, recoveryProvider = provider) => {
    const sink = sinkFor(source);
    await recoverKit({ provider: recoveryProvider, candidates, capsules: archive.capsules.slice(1), recoveryIntent: { expectedCohortRef: archive.expectedCohortRef },
      publication: sink.operations, excludeUnopened: true });
    assert.equal(sink.complete, true);
  };
  const transparent = await prepareArchive({ sourceBytes: source, provider: transparentProvider,
    disclosure: 'transparent', privateMetadata: longest });
  assert.ok(transparent.capsules.every((c) => c.length <= KIT_CAPSULE_MAXIMUM_BYTES));
  await recover(transparent, [], transparentProvider);
  await withEphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    const sealed = await prepareArchive({ sourceBytes: source, provider, privateMetadata: longest, recipients: [recipient, recipient, recipient] });
    // The bound is the sealed size in the 1 MiB padding class, and the cap leaves that class unchanged for any metadata.
    assert.deepEqual(sealed.capsules.map((c) => c.length), [KIT_CAPSULE_MAXIMUM_BYTES, KIT_CAPSULE_MAXIMUM_BYTES, KIT_CAPSULE_MAXIMUM_BYTES]);
    await recover(sealed, candidates);
  } });
});

test('one byte over the cap is refused before anything is sealed', async () => {
  const over = entry(INITIAL_CREATION_MAXIMUM_ENTRY_BYTES + 1);
  await assert.rejects(prepareArchive({ sourceBytes: over, provider: transparentProvider,
    disclosure: 'transparent' }), /creation entry cap exceeded/u);
  await withEphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    await assert.rejects(prepareArchive({ sourceBytes: over, provider, recipients: [recipient, recipient, recipient] }), /creation entry cap exceeded/u);
  } });
});

test('the cap sits below what the in-memory core can create, and the limit above it is the single-allocation rule', async () => {
  // A QVFR fragment body is one allocation of at most 1 MiB, so a 2-of-3 payload frame is at most 255 blocks of two
  // symbols: 2,088,960 bytes. That is 2,087,618 bytes of entry with the default metadata. If this moves, the cap
  // and its comment must be revisited together.
  const frameMaximum = 255 * 2 * 4096;
  const set = (length) => writeQvfrSet({ digestProvider: provider.digestProvider, fragmentCount: 3, recoveryCount: 2,
    source: new Uint8Array(length).fill(1) });
  for (const fragment of await set(frameMaximum)) disposeQvfr({ fragment });
  await assert.rejects(set(frameMaximum + 1), (error) => error?.code === 'resource-limit');
  assert.ok(INITIAL_CREATION_MAXIMUM_ENTRY_BYTES + 2_000 < frameMaximum, 'the cap leaves room for the largest permitted metadata');
});

}
