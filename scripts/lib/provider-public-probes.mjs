export async function runWebCryptoPublicProbes(runtimeCrypto) {
  const cryptoProvider = runtimeCrypto || globalThis.crypto;
  function bytesFromHex(value) {
    const bytes = new Uint8Array(value.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(value.slice(index * 2, (index * 2) + 2), 16);
    }
    return bytes;
  }

  function hexFromBytes(value) {
    return [...value].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  async function capture(id, operation) {
    try {
      const detail = await operation();
      return { id, result: 'pass', detail };
    } catch (error) {
      return {
        id,
        result: 'fail',
        errorName: typeof error?.name === 'string' ? error.name : 'Error',
      };
    }
  }

  if (!cryptoProvider || typeof cryptoProvider.getRandomValues !== 'function' || !cryptoProvider.subtle) {
    return [{ id: 'webcrypto-presence', result: 'unsupported' }];
  }

  return Promise.all([
    capture('aes-256-gcm-nist-public-kat', async () => {
      const key = await cryptoProvider.subtle.importKey(
        'raw',
        new Uint8Array(32),
        { name: 'AES-GCM' },
        false,
        ['encrypt'],
      );
      const actual = new Uint8Array(await cryptoProvider.subtle.encrypt({
        name: 'AES-GCM',
        iv: new Uint8Array(12),
        tagLength: 128,
      }, key, new Uint8Array(16)));
      const expected = 'cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919';
      if (hexFromBytes(actual) !== expected) throw new Error('AES-GCM public KAT mismatch');
      return { ciphertextAndTagBytes: actual.byteLength };
    }),
    capture('aes-256-kw-rfc3394-public-kat', async () => {
      const kek = await cryptoProvider.subtle.importKey(
        'raw',
        bytesFromHex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
        { name: 'AES-KW' },
        false,
        ['wrapKey', 'unwrapKey'],
      );
      const rawDek = bytesFromHex('00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f');
      const carrier = await cryptoProvider.subtle.importKey(
        'raw',
        rawDek,
        { name: 'AES-GCM' },
        true,
        ['encrypt'],
      );
      const wrapped = new Uint8Array(await cryptoProvider.subtle.wrapKey('raw', carrier, kek, 'AES-KW'));
      const expected = '28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21';
      if (hexFromBytes(wrapped) !== expected) throw new Error('AES-KW public KAT mismatch');
      const unwrapped = await cryptoProvider.subtle.unwrapKey(
        'raw',
        wrapped,
        kek,
        'AES-KW',
        { name: 'AES-GCM' },
        true,
        ['encrypt'],
      );
      const recovered = new Uint8Array(await cryptoProvider.subtle.exportKey('raw', unwrapped));
      if (hexFromBytes(recovered) !== hexFromBytes(rawDek)) throw new Error('AES-KW unwrap/export mismatch');
      recovered.fill(0);
      rawDek.fill(0);
      return { unwrappedBytes: 32, wrappedBytes: wrapped.byteLength };
    }),
    capture('random-bytes-quota-boundary', async () => {
      cryptoProvider.getRandomValues(new Uint8Array(65536));
      let rejected = false;
      try {
        cryptoProvider.getRandomValues(new Uint8Array(65537));
      } catch (error) {
        rejected = error?.name === 'QuotaExceededError';
      }
      if (!rejected) throw new Error('getRandomValues did not enforce the 65,536-byte quota');
      return { exactLimitBytes: 65536, oneOverRejected: true };
    }),
  ]);
}
