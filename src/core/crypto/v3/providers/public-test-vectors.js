function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const member of Object.values(value)) deepFreeze(member);
  return Object.freeze(value);
}

export const V3_PROVIDER_PUBLIC_TEST_VECTORS = deepFreeze({
  aesGcm: {
    aadHex: '',
    ciphertextAndTagHex: 'cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919',
    keyHex: '0000000000000000000000000000000000000000000000000000000000000000',
    nonceHex: '000000000000000000000000',
    plaintextHex: '00000000000000000000000000000000',
    provenance: 'nist-sp-800-38d-aes-256-gcm-public-kat',
  },
  aesKw: {
    kekHex: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
    keyDataHex: '00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f',
    provenance: 'rfc-3394-aes-256-kw-public-kat',
    wrappedHex: '28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21',
  },
  kmac: {
    customization: 'My Tagged Application',
    keyHex: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
    l256Hex: 'f2d95c33c9a201eb10c524b9084b4bacae0092f869122df7d7870b92c842e05b',
    l512Hex: '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd',
    l64Hex: '2820be6ada810d2d',
    messageHex: '00010203',
    provenance: 'nist-sp-800-185-sample-4-plus-qv-derived-fixed-length-cases',
  },
  mlKem1024: {
    ciphertextSha3_512: '0b9ddac8f64ab278f35b9ee6e86235cfd5dee3a259b525c02aa93c121194f2e1a31a6d7126272541dfda9fc61a7ad7ca9bfed3013a04b0d69971a9992463713b',
    decapsulationKeySha3_512: 'a1d0bd1cc897b8d250bb45a124abb059df5a3d8f26430675c57b3a46417e053667b3682c7940768e2c8e44a5e016c34ee9dd4a10ba80d89c6d5ae3cdc63cf3af',
    messageHex: 'a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5',
    provenance: 'fips-203-seed-key-and-deterministic-pairwise-qv-public-kat',
    publicKeySha3_512: '51557ffe635255199247df6ce698ff688c3f56e5def423533d543e34dce39d02930b358c150f4300920df104d85b9f62f3a0f525d11c9bb88162a21d36d5af6f',
    seedHex: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f',
    sharedSecretHex: 'c5960fa68784df41af3d9defaf85b76c6363d85595a3c8603a7e1be0ef697ffc',
  },
  sha3_512: {
    emptyHex: 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
    provenance: 'nist-fips-202-empty-message-kat',
  },
});

export function bytesFromProviderTestHex(value) {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !/^[0-9a-f]*$/.test(value)) {
    throw new TypeError('provider public-test hex must be canonical lowercase even-length hexadecimal');
  }
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, (index * 2) + 2), 16);
  }
  return bytes;
}

export function hexFromProviderTestBytes(value) {
  if (!(value instanceof Uint8Array)) throw new TypeError('provider public-test value must be bytes');
  return [...value].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}
