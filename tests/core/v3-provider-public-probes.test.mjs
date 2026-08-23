import assert from 'node:assert/strict';
import test from 'node:test';
import { runWebCryptoPublicProbes } from '../../scripts/lib/v3-provider-public-probes.mjs';

test('platform Web Crypto passes public AES-GCM, AES-KW, and random-byte boundary probes', async () => {
  const probes = await runWebCryptoPublicProbes(globalThis.crypto);
  assert.deepEqual(probes.map((probe) => [probe.id, probe.result]), [
    ['aes-256-gcm-nist-public-kat', 'pass'],
    ['aes-256-kw-rfc3394-public-kat', 'pass'],
    ['random-bytes-quota-boundary', 'pass'],
  ]);
  assert.equal(probes[1].detail.wrappedBytes, 40);
  assert.equal(probes[1].detail.unwrappedBytes, 32);
});

test('platform probe reports unsupported instead of inferring capability from a partial API', async () => {
  const probes = await runWebCryptoPublicProbes({ subtle: {} });
  assert.deepEqual(probes, [{ id: 'webcrypto-presence', result: 'unsupported' }]);
});
