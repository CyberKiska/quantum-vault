import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import test from 'node:test';
import { createBrowserBundledExploratoryAdapters } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { createBrowserWebCryptoExploratoryAdapter } from '../../src/core/crypto/v3/providers/browser-webcrypto.js';
import { createNodeNativeExploratoryAdapter, decapsulateNodeNativeV3MlKemSeed, expandNodeNativeV3MlKemSeed }
  from '../../src/core/crypto/v3/providers/node-native.js';
import { V3_PROVIDER_PUBLIC_TEST_VECTORS } from '../../src/core/crypto/v3/providers/public-test-vectors.js';
import { V3_M2_RECOVERY_PROVIDER_PREFLIGHT_VECTOR_SNAPSHOT } from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';
import {
  createNodeWebCryptoExploratoryAdapter,
  nodeKmacOperationParameters,
} from '../../src/core/crypto/v3/providers/node-webcrypto.js';
import { runExploratoryCapabilityProbe } from '../../src/core/crypto/v3/providers/capability-probe.js';

async function executeEveryPublicTest(adapter) {
  return Promise.all(adapter.descriptor.operationIds.map((operationId) => adapter.executePublicTest({
    operationId,
    providerId: adapter.descriptor.id,
    signal: undefined,
  })));
}

test('bundled browser adapters run exact SHA3, KMAC, and ML-KEM public KATs while signatures stay disabled', async () => {
  const adapters = createBrowserBundledExploratoryAdapters();
  assert.equal(adapters.length, 3);
  const results = (await Promise.all(adapters.map(executeEveryPublicTest))).flat();
  const byOperation = new Map(results.map((result) => [result.operationId, result]));
  for (const operationId of [
    'kmac256-l256',
    'kmac256-l64',
    'ml-kem-1024-decapsulate',
    'ml-kem-1024-encapsulate',
    'ml-kem-1024-keygen',
    'ml-kem-1024-seed-expand',
    'sha3-512-one-shot',
    'sha3-512-stream',
  ]) assert.equal(byOperation.get(operationId)?.result, 'passed', operationId);
  for (const operationId of ['ml-dsa-sign', 'ml-dsa-verify', 'slh-dsa-sign', 'slh-dsa-verify']) {
    assert.equal(byOperation.get(operationId)?.result, 'unsupported', operationId);
  }
  assert.equal(byOperation.get('kmac256-l64').evidence.includes('wrong-unit-output-negative'), true);
  assert.equal(byOperation.get('ml-kem-1024-decapsulate').evidence.includes('fips-203-implicit-rejection-negative'), true);
  assert.equal(adapters.every((adapter) => adapter.status === 'exploratory-disabled'), true);
});

test('browser Web Crypto adapter runs AES-GCM, AES-KW, and quota boundary KATs', async () => {
  const adapter = createBrowserWebCryptoExploratoryAdapter({ runtimeCrypto: nodeCrypto.webcrypto });
  const results = await executeEveryPublicTest(adapter);
  assert.equal(results.every((result) => result.result === 'passed'), true);
  assert.equal(results.some((result) => result.evidence.includes('nist-sp-800-38d-aes-256-gcm-kat')), true);
  assert.equal(results.some((result) => result.evidence.includes('rfc-3394-aes-256-kw-kat')), true);
  const byOperation = new Map(results.map((result) => [result.operationId, result]));
  assert.equal(byOperation.get('aes-256-gcm-decrypt').evidence.includes('altered-tag-no-plaintext-negative'), true);
  assert.equal(byOperation.get('aes-256-kw-unwrap-32').evidence.includes('altered-integrity-no-key-negative'), true);
  assert.equal(byOperation.get('random-bytes').evidence.includes('one-over-limit-rejected-before-provider'), true);
});

test('Node adapters reject every operation before KAT execution outside exact Node 26.14.0', async () => {
  const poisonedCrypto = new Proxy({}, {
    get() { throw new Error('provider must not be touched'); },
  });
  const adapters = [
    createNodeNativeExploratoryAdapter({ cryptoModule: poisonedCrypto, runtimeVersion: 'v24.18.0' }),
    createNodeWebCryptoExploratoryAdapter({ runtimeCrypto: poisonedCrypto, runtimeVersion: 'v26.8.0' }),
  ];
  for (const adapter of adapters) {
    const results = await executeEveryPublicTest(adapter);
    assert.equal(results.every((result) => result.result === 'unsupported'), true);
    assert.equal(results.every((result) => result.evidence.includes('exact-node-26.14.0-required')
      || result.evidence.includes('reserved-signature-operation-disabled')
      || result.evidence.includes('exact-raw-expanded-key-output-unavailable')), true);
  }
});

test('exact Node 26.13 API-shape tests run native SHA3/ML-KEM and Web Crypto AES/KMAC/random KATs', async (t) => {
  if (process.version !== 'v26.14.0') return t.skip('exact Node v26.14.0 required');
  const native = createNodeNativeExploratoryAdapter({
    cryptoModule: nodeCrypto,
  });
  const webcrypto = createNodeWebCryptoExploratoryAdapter({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  const nativeResults = await executeEveryPublicTest(native);
  const webcryptoResults = await executeEveryPublicTest(webcrypto);
  assert.equal(nativeResults.filter((result) => !result.operationId.includes('dsa'))
    .every((result) => result.result === 'passed'), true);
  assert.equal(webcryptoResults.every((result) => result.result === 'passed'), true);
  const nativeByOperation = new Map(nativeResults.map((result) => [result.operationId, result]));
  const webcryptoByOperation = new Map(webcryptoResults.map((result) => [result.operationId, result]));
  assert.equal(nativeByOperation.get('ml-kem-1024-decapsulate').evidence.includes('fips-203-implicit-rejection-negative'), true);
  assert.equal(nativeByOperation.get('ml-kem-1024-seed-expand').evidence
    .includes('rfc-9935-seed-only-provider-key-object'), true);
  assert.equal(webcryptoByOperation.get('kmac256-l64').evidence.includes('wrong-unit-output-negative'), true);
  assert.deepEqual(nodeKmacOperationParameters('kmac256-l64', 'v26.14.0'), { outputLength: 64, outputBytes: 8 });
  assert.deepEqual(nodeKmacOperationParameters('kmac256-l256', 'v26.14.0'), { outputLength: 256, outputBytes: 32 });
  for (const runtime of ['v24.14.1', 'v24.15.0', 'v24.18.0', 'v24.19.0', 'v25.9.0', 'v26.8.0']) {
    assert.equal(nodeKmacOperationParameters('kmac256-l64', runtime), null);
  }
});

test('exact Node seed expansion is seed-only and rejects an altered public key', async (t) => {
  if (process.version !== 'v26.14.0') return t.skip('exact Node v26.14.0 required');
  // Contract 10: the provider returns only the public key, and decapsulates from the seed itself.
  const seed = Uint8Array.from(Buffer.from(V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.seedHex, 'hex'));
  const expanded = expandNodeNativeV3MlKemSeed({ cryptoModule: nodeCrypto, seed });
  assert.deepEqual(Object.keys(expanded), ['publicKey']);
  assert.equal(nodeCrypto.createHash('sha3-512').update(expanded.publicKey).digest('hex'),
    V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.publicKeySha3_512);
  const ciphertext = Uint8Array.from(Buffer.from(V3_M2_RECOVERY_PROVIDER_PREFLIGHT_VECTOR_SNAPSHOT.mlKem.ciphertextBase64, 'base64'));
  assert.equal(Buffer.from(decapsulateNodeNativeV3MlKemSeed({ cryptoModule: nodeCrypto, ciphertext, seed })).toString('hex'),
    V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.sharedSecretHex, 'the fixed public ciphertext decapsulates to its KAT secret');
  function mutatingCrypto(transform) {
    return Object.freeze({
      ...nodeCrypto,
      createPublicKey(value) {
        const key = nodeCrypto.createPublicKey(value);
        return Object.freeze({
          export(exportOptions) {
            const bytes = Buffer.from(key.export(exportOptions));
            return transform(bytes) ?? bytes;
          },
        });
      },
    });
  }
  // A broken SPKI representation is refused by the expansion itself; a well-formed but different key is caught
  // by the public-key KAT here, and in recovery by the claimed-reference comparison.
  for (const [mutate, representation] of [
    [(bytes) => { bytes[0] ^= 1; }, true],
    [(bytes) => bytes.subarray(0, 1_589), true],
    [(bytes) => { bytes[30] ^= 1; }, false],
    [(bytes) => { bytes[bytes.byteLength - 1] ^= 1; }, false],
  ]) {
    const adapter = createNodeNativeExploratoryAdapter({ cryptoModule: mutatingCrypto(mutate) });
    await assert.rejects(adapter.executePublicTest({
      operationId: 'ml-kem-1024-seed-expand',
      providerId: adapter.descriptor.id,
      signal: undefined,
    }), (error) => error?.code === 'provider-operation-failed');
    if (representation) assert.throws(() => expandNodeNativeV3MlKemSeed({ cryptoModule: mutatingCrypto(mutate), seed }));
    else {
      const altered = expandNodeNativeV3MlKemSeed({ cryptoModule: mutatingCrypto(mutate), seed }).publicKey;
      assert.notEqual(nodeCrypto.createHash('sha3-512').update(altered).digest('hex'),
        V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.publicKeySha3_512);
    }
  }
});

test('capability observations consume adapter probes without exposing KAT outputs', async () => {
  const adapter = createBrowserWebCryptoExploratoryAdapter({ runtimeCrypto: nodeCrypto.webcrypto });
  const observation = await runExploratoryCapabilityProbe({
    descriptor: adapter.descriptor,
    probeOperation: adapter.probeOperation,
  });
  assert.equal(observation.operationResults.every((result) => result.result === 'supported'), true);
  assert.equal(JSON.stringify(observation).includes('ciphertext'), false);
  assert.equal(JSON.stringify(observation).includes('sharedSecret'), false);
  assert.equal(observation.productionEligible, false);
  assert.equal(observation.releaseEligible, false);
  assert.equal(observation.conformingBytesEnabled, false);
});
