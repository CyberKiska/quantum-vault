import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { buildV3M3RecipientFixture } from '../helpers/v3-m3-recipient-fixture.mjs';
import { selectExploratoryV3OpenSslBackupPlan, exportExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKey } from '../../src/core/cli/lib/v3-openssl-pkcs8.js';

if (process.env.QV_M3_QUALIFY !== '1') {
  test('M3 platform qualification is explicitly invoked', { skip: 'set QV_M3_QUALIFY=1 with the exact offline toolchain' }, () => {});
} else {
const executable = process.env.QV_M3_OPENSSL ?? '/opt/homebrew/Cellar/openssl@3/3.6.3/bin/openssl';
const passphrase = new TextEncoder().encode('public-synthetic-test-passphrase-2026');
test('external PKCS#8 readback reuses exact key admission and rejects loss, corruption and wrong password', async () => {
  const provider = await createExploratoryV3NodeRecoveryProvider();
  const plan = await selectExploratoryV3OpenSslBackupPlan({ executable });
  const fixture = await buildV3M3RecipientFixture(provider);
  const recipient = fixture.candidate;
  const backup = await exportExploratoryV3ExternalRecipientKey({ plan, provider, recipient, passphrase });
  let borrowed;
  const options = { plan, provider, backup, passphrase, claimedPublicKeyRef: recipient.claimedPublicKeyRef,
    consume: ([key]) => { borrowed = key.privateKeyDer; assert.deepEqual(borrowed, recipient.privateKeyDer); return true; } };
  assert.equal(await withExploratoryV3ExternalRecipientKey(options), true);
  assert.ok(borrowed.every((b) => b === 0));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options, backup: new Uint8Array() }));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options,
    passphrase: new TextEncoder().encode('wrong-synthetic-passphrase') }));
  const corrupted = backup.slice(); corrupted[150] ^= 1;
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options, backup: corrupted }));
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options,
    claimedPublicKeyRef: { ...recipient.claimedPublicKeyRef, digestValue: 'aa'.repeat(64) } }));
  await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan, provider, recipient, passphrase,
    signal: AbortSignal.abort() }));
  for (const patch of [{ kemSuiteId: 'wrong' }, { keyObjectGeneration: 'wrong' },
    { privateKeyEncodingId: 'wrong' }, { privateKeyDer: recipient.privateKeyDer.slice(1) },
    { privateKeyDer: Buffer.concat([recipient.privateKeyDer, Buffer.from([0])]) }]) {
    await assert.rejects(exportExploratoryV3ExternalRecipientKey({ plan, provider,
      recipient: { ...recipient, ...patch }, passphrase }));
  }
  const mutable = backup.slice(), mutablePass = passphrase.slice();
  const pending = withExploratoryV3ExternalRecipientKey({ ...options, backup: mutable, passphrase: mutablePass });
  mutable.fill(0); mutablePass.fill(0);
  assert.equal(await pending, true);
  await assert.rejects(withExploratoryV3ExternalRecipientKey({ ...options,
    consume: ([key]) => { borrowed = key.privateKeyDer; throw new Error('consumer failed'); } }));
  assert.ok(borrowed.every((b) => b === 0));
  const controller = new AbortController();
  const cancelled = withExploratoryV3ExternalRecipientKey({ ...options, signal: controller.signal });
  setTimeout(() => controller.abort(), 10);
  await assert.rejects(cancelled);
  fixture.dispose();
});

}
