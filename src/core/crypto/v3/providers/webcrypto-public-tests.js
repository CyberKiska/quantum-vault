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
  wipeProviderTestBytes,
} from './provider-test-helpers.js';

function hasWebCrypto(runtimeCrypto) {
  return runtimeCrypto
    && typeof runtimeCrypto.getRandomValues === 'function'
    && runtimeCrypto.subtle
    && typeof runtimeCrypto.subtle.importKey === 'function';
}

export function webCryptoAesGcmTest({ id, operationId, runtimeCrypto }) {
  return async ({ signal }) => {
    if (!hasWebCrypto(runtimeCrypto)) return unsupportedPublicTest(id, operationId, ['webcrypto-api-absent']);
    assertNotCancelled(signal);
    const vector = V3_PROVIDER_PUBLIC_TEST_VECTORS.aesGcm;
    const keyBytes = bytesFromProviderTestHex(vector.keyHex);
    const nonce = bytesFromProviderTestHex(vector.nonceHex);
    const plaintext = bytesFromProviderTestHex(vector.plaintextHex);
    const aad = bytesFromProviderTestHex(vector.aadHex);
    let output;
    try {
      const usages = operationId === 'aes-256-gcm-encrypt' ? ['encrypt'] : ['decrypt'];
      const key = await runtimeCrypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, usages);
      if (operationId === 'aes-256-gcm-encrypt') {
        output = new Uint8Array(await runtimeCrypto.subtle.encrypt({
          additionalData: aad,
          iv: nonce,
          name: 'AES-GCM',
          tagLength: 128,
        }, key, plaintext));
        assertPublicTestHex(output, vector.ciphertextAndTagHex);
      } else {
        const ciphertextAndTag = bytesFromProviderTestHex(vector.ciphertextAndTagHex);
        output = new Uint8Array(await runtimeCrypto.subtle.decrypt({
          additionalData: aad,
          iv: nonce,
          name: 'AES-GCM',
          tagLength: 128,
        }, key, ciphertextAndTag));
        if (!equalPublicTestBytes(output, plaintext)) throw new Error('AES-GCM plaintext KAT mismatch');
        wipeProviderTestBytes(ciphertextAndTag);
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, ['nist-sp-800-38d-aes-256-gcm-kat']);
    } finally {
      wipeProviderTestBytes(keyBytes, nonce, plaintext, aad, output);
    }
  };
}

export function webCryptoAesKwTest({ id, operationId, runtimeCrypto }) {
  return async ({ signal }) => {
    if (!hasWebCrypto(runtimeCrypto)) return unsupportedPublicTest(id, operationId, ['webcrypto-api-absent']);
    assertNotCancelled(signal);
    const vector = V3_PROVIDER_PUBLIC_TEST_VECTORS.aesKw;
    const kekBytes = bytesFromProviderTestHex(vector.kekHex);
    const keyData = bytesFromProviderTestHex(vector.keyDataHex);
    const expectedWrapped = bytesFromProviderTestHex(vector.wrappedHex);
    let actual;
    try {
      const kek = await runtimeCrypto.subtle.importKey(
        'raw', kekBytes, { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey'],
      );
      if (operationId === 'aes-256-kw-wrap-32') {
        const carrier = await runtimeCrypto.subtle.importKey(
          'raw', keyData, { name: 'AES-GCM' }, true, ['encrypt'],
        );
        actual = new Uint8Array(await runtimeCrypto.subtle.wrapKey('raw', carrier, kek, 'AES-KW'));
        if (!equalPublicTestBytes(actual, expectedWrapped)) throw new Error('AES-KW wrap KAT mismatch');
      } else {
        const carrier = await runtimeCrypto.subtle.unwrapKey(
          'raw', expectedWrapped, kek, 'AES-KW', { name: 'AES-GCM' }, true, ['encrypt'],
        );
        actual = new Uint8Array(await runtimeCrypto.subtle.exportKey('raw', carrier));
        if (!equalPublicTestBytes(actual, keyData)) throw new Error('AES-KW unwrap KAT mismatch');
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, ['rfc-3394-aes-256-kw-kat']);
    } finally {
      wipeProviderTestBytes(kekBytes, keyData, expectedWrapped, actual);
    }
  };
}

export function webCryptoRandomTest({ id, operationId, runtimeCrypto }) {
  return async ({ signal }) => {
    if (!hasWebCrypto(runtimeCrypto)) return unsupportedPublicTest(id, operationId, ['webcrypto-api-absent']);
    assertNotCancelled(signal);
    const atLimit = new Uint8Array(65536);
    runtimeCrypto.getRandomValues(atLimit);
    let oneOverRejected = false;
    try {
      runtimeCrypto.getRandomValues(new Uint8Array(65537));
    } catch (error) {
      oneOverRejected = error?.name === 'QuotaExceededError';
    } finally {
      wipeProviderTestBytes(atLimit);
    }
    if (!oneOverRejected) throw new Error('Web Crypto randomness quota KAT mismatch');
    assertNotCancelled(signal);
    return passedPublicTest(id, operationId, ['webcrypto-65536-byte-quota-boundary']);
  };
}
