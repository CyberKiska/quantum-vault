import {
  PROVIDER_STATUS,
  defineProviderDescriptor,
} from './contract.js';
import { defineRuntimeAdapter } from './runtime-adapter.js';
import {
  webCryptoAesGcmTest,
  webCryptoAesKwTest,
  webCryptoRandomTest,
} from './webcrypto-public-tests.js';

export const BROWSER_WEBCRYPTO_PROVIDER_ID = 'browser-webcrypto';

const OPERATION_IDS = Object.freeze([
  'aes-256-gcm-decrypt',
  'aes-256-gcm-encrypt',
  'aes-256-kw-unwrap-32',
  'aes-256-kw-wrap-32',
  'random-bytes',
]);

export function createBrowserWebCryptoAdapter({
  runtimeCrypto = globalThis.crypto,
} = {}) {
  const descriptor = defineProviderDescriptor({
    id: BROWSER_WEBCRYPTO_PROVIDER_ID,
    operationIds: OPERATION_IDS,
    runtimeKind: 'browser',
    status: PROVIDER_STATUS,
  });
  const definitions = [
    ['aes-256-gcm-decrypt-nist-kat', 'aes-256-gcm-decrypt', webCryptoAesGcmTest],
    ['aes-256-gcm-encrypt-nist-kat', 'aes-256-gcm-encrypt', webCryptoAesGcmTest],
    ['aes-256-kw-unwrap-rfc3394-kat', 'aes-256-kw-unwrap-32', webCryptoAesKwTest],
    ['aes-256-kw-wrap-rfc3394-kat', 'aes-256-kw-wrap-32', webCryptoAesKwTest],
    ['random-bytes-webcrypto-quota', 'random-bytes', webCryptoRandomTest],
  ];
  return defineRuntimeAdapter({
    descriptor,
    publicTests: definitions.map(([id, operationId, factory]) => ({
      id,
      operationId,
      run: factory({ id, operationId, runtimeCrypto }),
    })),
  });
}
