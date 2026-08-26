import {
  V3_EXPLORATORY_PROVIDER_STATUS,
  defineExploratoryProviderDescriptor,
} from './contract.js';
import { defineExploratoryRuntimeAdapter } from './runtime-adapter.js';
import {
  V3_PROVIDER_PUBLIC_TEST_VECTORS,
  bytesFromProviderTestHex,
} from './public-test-vectors.js';
import {
  assertNotCancelled,
  assertPublicTestHex,
  equalPublicTestBytes,
  passedPublicTest,
  unsupportedPublicTest,
  unsupportedUnlessExactNodeRuntime,
  wipeProviderTestBytes,
} from './provider-test-helpers.js';
import {
  webCryptoAesGcmTest,
  webCryptoAesKwTest,
  webCryptoRandomTest,
} from './webcrypto-public-tests.js';

export const V3_NODE_WEBCRYPTO_PROVIDER_ID = 'node-webcrypto-24.19.0';

const OPERATION_IDS = Object.freeze([
  'aes-256-gcm-decrypt',
  'aes-256-gcm-encrypt',
  'aes-256-kw-unwrap-32',
  'aes-256-kw-wrap-32',
  'kmac256-l256',
  'kmac256-l64',
  'random-bytes',
]);

function exactRuntimeTest(runtimeVersion, id, operationId, run) {
  return async (context) => {
    const unsupported = unsupportedUnlessExactNodeRuntime(runtimeVersion, id, operationId);
    if (unsupported) return unsupported;
    return run(context);
  };
}

function nodeKmacTest({ id, operationId, runtimeCrypto, runtimeVersion }) {
  return exactRuntimeTest(runtimeVersion, id, operationId, async ({ signal }) => {
    const subtle = runtimeCrypto?.subtle;
    if (!subtle || typeof subtle.importKey !== 'function' || typeof subtle.sign !== 'function') {
      return unsupportedPublicTest(id, operationId, ['node-webcrypto-kmac-api-absent']);
    }
    assertNotCancelled(signal);
    const vector = V3_PROVIDER_PUBLIC_TEST_VECTORS.kmac;
    const keyBytes = bytesFromProviderTestHex(vector.keyHex);
    const message = bytesFromProviderTestHex(vector.messageHex);
    const customization = new TextEncoder().encode(vector.customization);
    const outputBits = operationId === 'kmac256-l64' ? 64 : 256;
    const expected = operationId === 'kmac256-l64' ? vector.l64Hex : vector.l256Hex;
    let output;
    let longOutput;
    let wrongBitUnitOutput;
    let wrongByteUnitOutput;
    try {
      const key = await subtle.importKey('raw-secret', keyBytes, { name: 'KMAC256' }, false, ['sign']);
      output = new Uint8Array(await subtle.sign({
        customization,
        name: 'KMAC256',
        outputLength: outputBits,
      }, key, message));
      assertPublicTestHex(output, expected);
      longOutput = new Uint8Array(await subtle.sign({
        customization,
        name: 'KMAC256',
        outputLength: 512,
      }, key, message));
      assertPublicTestHex(longOutput, vector.l512Hex);
      wrongBitUnitOutput = new Uint8Array(await subtle.sign({
        customization,
        name: 'KMAC256',
        outputLength: outputBits === 64 ? 8 : 32,
      }, key, message));
      wrongByteUnitOutput = new Uint8Array(await subtle.sign({
        customization,
        name: 'KMAC256',
        outputLength: outputBits * 8,
      }, key, message));
      if (equalPublicTestBytes(output, wrongBitUnitOutput)
        || equalPublicTestBytes(output, wrongByteUnitOutput)) {
        throw new Error('KMAC outputLength unit mismatch was not detected');
      }
      const prefix = longOutput.subarray(0, output.byteLength);
      if (prefix.every((byte, index) => byte === output[index])) throw new Error('KMAC fixed output was truncated from a longer output');
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'sp-800-185-kmac256-fixed-output',
        'node-24.19-outputlength-bits',
        'non-prefix-non-truncation',
        'raw-secret-key-format',
        'wrong-unit-output-negative',
      ]);
    } finally {
      wipeProviderTestBytes(
        keyBytes,
        message,
        customization,
        output,
        longOutput,
        wrongBitUnitOutput,
        wrongByteUnitOutput,
      );
    }
  });
}

export function nodeKmacOperationParameters(operationId, runtimeVersion) {
  if (runtimeVersion !== 'v24.19.0') return null;
  if (operationId === 'kmac256-l64') return Object.freeze({ outputLength: 64, outputBytes: 8 });
  if (operationId === 'kmac256-l256') return Object.freeze({ outputLength: 256, outputBytes: 32 });
  return null;
}

export function createNodeWebCryptoExploratoryAdapter({
  runtimeCrypto = globalThis.crypto,
  runtimeVersion = globalThis.process?.version,
} = {}) {
  const descriptor = defineExploratoryProviderDescriptor({
    id: V3_NODE_WEBCRYPTO_PROVIDER_ID,
    operationIds: OPERATION_IDS,
    runtimeKind: 'node',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
  const definitions = [
    ['aes-256-gcm-decrypt-nist-kat', 'aes-256-gcm-decrypt', webCryptoAesGcmTest],
    ['aes-256-gcm-encrypt-nist-kat', 'aes-256-gcm-encrypt', webCryptoAesGcmTest],
    ['aes-256-kw-unwrap-rfc3394-kat', 'aes-256-kw-unwrap-32', webCryptoAesKwTest],
    ['aes-256-kw-wrap-rfc3394-kat', 'aes-256-kw-wrap-32', webCryptoAesKwTest],
    ['kmac256-l256-sp800185-kat', 'kmac256-l256', nodeKmacTest],
    ['kmac256-l64-sp800185-kat', 'kmac256-l64', nodeKmacTest],
    ['random-bytes-webcrypto-quota', 'random-bytes', webCryptoRandomTest],
  ];
  return defineExploratoryRuntimeAdapter({
    descriptor,
    publicTests: definitions.map(([id, operationId, factory]) => ({
      id,
      operationId,
      run: factory === nodeKmacTest
        ? factory({ id, operationId, runtimeCrypto, runtimeVersion })
        : exactRuntimeTest(
          runtimeVersion,
          id,
          operationId,
          factory({ id, operationId, runtimeCrypto }),
        ),
    })),
  });
}
