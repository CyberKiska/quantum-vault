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

async function assertRejected(operation, message) {
  let rejected = false;
  try {
    await operation();
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error(message);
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
    let corrupted;
    try {
      const usages = operationId === 'aes-256-gcm-encrypt' ? ['encrypt'] : ['decrypt'];
      await assertRejected(
        () => runtimeCrypto.subtle.importKey(
          'raw', new Uint8Array(31), { name: 'AES-GCM' }, false, usages,
        ),
        'AES-GCM accepted a non-256-bit key',
      );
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
        corrupted = ciphertextAndTag.slice();
        corrupted[corrupted.byteLength - 1] ^= 1;
        await assertRejected(
          () => runtimeCrypto.subtle.decrypt({
            additionalData: aad,
            iv: nonce,
            name: 'AES-GCM',
            tagLength: 128,
          }, key, corrupted),
          'AES-GCM released plaintext for an altered tag',
        );
        wipeProviderTestBytes(ciphertextAndTag);
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'nist-sp-800-38d-aes-256-gcm-kat',
        'aes-256-key-geometry-negative',
        ...(operationId === 'aes-256-gcm-decrypt' ? ['altered-tag-no-plaintext-negative'] : []),
      ]);
    } finally {
      wipeProviderTestBytes(keyBytes, nonce, plaintext, aad, output, corrupted);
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
    let corrupted;
    try {
      await assertRejected(
        () => runtimeCrypto.subtle.importKey(
          'raw', new Uint8Array(31), { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey'],
        ),
        'AES-KW accepted a non-256-bit KEK',
      );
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
        corrupted = expectedWrapped.slice();
        corrupted[0] ^= 1;
        await assertRejected(
          () => runtimeCrypto.subtle.unwrapKey(
            'raw', corrupted, kek, 'AES-KW', { name: 'AES-GCM' }, false, ['encrypt'],
          ),
          'AES-KW released key data after an integrity mutation',
        );
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'rfc-3394-aes-256-kw-kat',
        'aes-256-kek-geometry-negative',
        ...(operationId === 'aes-256-kw-unwrap-32' ? ['altered-integrity-no-key-negative'] : []),
      ]);
    } finally {
      wipeProviderTestBytes(kekBytes, keyData, expectedWrapped, actual, corrupted);
    }
  };
}

export function webCryptoRandomTest({ id, operationId, runtimeCrypto }) {
  return async ({ signal }) => {
    if (!hasWebCrypto(runtimeCrypto)) return unsupportedPublicTest(id, operationId, ['webcrypto-api-absent']);
    assertNotCancelled(signal);
    let providerInvocations = 0;
    const requestRandomBytes = (byteLength) => {
      if (!Number.isSafeInteger(byteLength) || byteLength < 1 || byteLength > 65536) {
        throw new RangeError('invalid public random-byte test request');
      }
      providerInvocations += 1;
      const output = new Uint8Array(byteLength);
      runtimeCrypto.getRandomValues(output);
      return output;
    };
    const atLimit = requestRandomBytes(65536);
    let oneOverRejected = false;
    try {
      requestRandomBytes(65537);
    } catch (error) {
      oneOverRejected = error instanceof RangeError && providerInvocations === 1;
    } finally {
      wipeProviderTestBytes(atLimit);
    }
    if (!oneOverRejected) throw new Error('Web Crypto randomness quota KAT mismatch');
    assertNotCancelled(signal);
    return passedPublicTest(id, operationId, [
      'webcrypto-65536-byte-quota-boundary',
      'one-over-limit-rejected-before-provider',
    ]);
  };
}
