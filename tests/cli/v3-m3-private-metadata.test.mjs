import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { withExploratoryV3EphemeralRecipientKey } from '../../src/core/cli/lib/v3-pkcs8-backup.js';
import { prepareExploratoryV3Archive, V3_DEFAULT_PRIVATE_METADATA } from '../../src/core/crypto/v3/create-archive.js';
import { assertExploratoryV3PrivateEntryMetadata } from '../../src/core/crypto/v3/m2/qvrp.js';
import { defineExploratoryV3Stage12QvrpPublicationOperations } from '../../src/core/crypto/v3/m2/transactional-spool.js';

// The entry's private name and media type exist only inside the encrypted payload; this reads them back through
// recovery's own entry callback. Exact runtime only: no adapter or reader.
if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
  test('private metadata needs the exact Node 26.14.0 / OpenSSL 3.5.9 provider', { skip: 'unqualified runtime' }, () => {});
} else {
const provider = await createExploratoryV3NodeRecoveryProvider();
const source = new Uint8Array(4096).fill(0x42);

async function roundTrip(privateMetadata) {
  const seen = [];
  const publication = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin: () => ({}), beginEntry: (entry) => { seen.push({ logicalName: entry.logicalName, mediaType: entry.mediaType }); return {}; },
    writeEntry: () => true, finishEntry: () => true, finish: () => true, commit: () => true, rollback: () => true });
  let archive;
  await withExploratoryV3EphemeralRecipientKey({ provider, consume: async (candidates, recipient) => {
    archive = await prepareExploratoryV3Archive({ sourceBytes: source, provider, privateMetadata,
      recipients: [recipient, recipient, recipient] });
    await recoverExploratoryV3Kit({ provider, candidates, capsules: archive.capsules.slice(0, 2),
      recoveryIntent: { expectedCohortRef: archive.expectedCohortRef }, publication, signal: undefined });
  } });
  return { seen, archive };
}

test('without a choice the entry carries the fixed default and nothing about the source', async () => {
  assert.deepEqual(V3_DEFAULT_PRIVATE_METADATA, { logicalName: 'recovered.bin', mediaType: 'application/octet-stream' });
  const { seen } = await roundTrip(undefined);
  assert.deepEqual(seen, [V3_DEFAULT_PRIVATE_METADATA]);
});

test('an explicit name and media type, or an explicit absent media type, are what recovery reports', async () => {
  assert.deepEqual((await roundTrip({ logicalName: 'tax/2025/return.pdf', mediaType: 'application/pdf' })).seen,
    [{ logicalName: 'tax/2025/return.pdf', mediaType: 'application/pdf' }]);
  assert.deepEqual((await roundTrip({ logicalName: 'notes.txt', mediaType: null })).seen, [{ logicalName: 'notes.txt', mediaType: null }]);
});

test('the choice is validated as a manifest entry is, before anything is sealed', async () => {
  const bad = [
    { logicalName: '', mediaType: null }, { logicalName: '.hidden', mediaType: null }, { logicalName: '../escape', mediaType: null },
    { logicalName: 'a b', mediaType: null }, { logicalName: 'trailing.', mediaType: null }, { logicalName: '/absolute', mediaType: null },
    { logicalName: 'dir//file', mediaType: null }, { logicalName: 'CON', mediaType: null }, { logicalName: 'nul.txt', mediaType: null },
    { logicalName: 'café', mediaType: null }, { logicalName: 'a/'.repeat(33) + 'b', mediaType: null }, { logicalName: 'x'.repeat(129), mediaType: null },
    { logicalName: 'ok', mediaType: 'Application/Pdf' }, { logicalName: 'ok', mediaType: 'pdf' }, { logicalName: 'ok', mediaType: '' },
    { logicalName: 'ok', mediaType: `a/${'b'.repeat(130)}` }, { logicalName: 'ok', mediaType: 7 }, { logicalName: 'ok' },
    { mediaType: null }, { logicalName: 'ok', mediaType: null, extra: true }, null, 'recovered.bin',
  ];
  for (const metadata of bad) {
    assert.throws(() => assertExploratoryV3PrivateEntryMetadata(metadata), (error) => error?.code === 'format-invalid', JSON.stringify(metadata));
    await assert.rejects(roundTrip(metadata), (error) => error?.code === 'format-invalid', JSON.stringify(metadata));
  }
  assert.deepEqual(assertExploratoryV3PrivateEntryMetadata({ logicalName: 'a/b.c-d_e', mediaType: 'text/plain' }),
    { logicalName: 'a/b.c-d_e', mediaType: 'text/plain' });
});

test('the chosen name never appears in the sealed carriers', async () => {
  const { archive } = await roundTrip({ logicalName: 'very-recognisable-private-name.pdf', mediaType: 'application/pdf' });
  const needle = Buffer.from('very-recognisable-private-name');
  for (const capsule of archive.capsules) assert.equal(Buffer.from(capsule).includes(needle), false);
});

}
