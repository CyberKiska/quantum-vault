// Public synthetic vector, never a real key or secret: the recipient fixture's seed,
// 01..40, protected under a secret in the required generated format and exported
// once by the V3 key-backup child. Salt and IV were random and are now frozen.
// Decrypts with any OpenSSL 3.5+ `pkcs8 -inform DER -passin fd:3` (add
// `-provparam ml-kem.output_formats=seed-only` for the 86-byte seed-only form).
export const V3_M3_BACKUP_VECTOR = Object.freeze({
  secret: '0123456789abcdef'.repeat(4),
  backupHex: [
    '3081c3305f06092a864886f70d01050d3052303106092a864886f70d01050c3024041001f71852cb35f032556d9d62ab',
    'ff458002020800300c06082a864886f70d02090500301d060960864801650304012a0410fcba14d6c382067bfcec7658',
    '5456d535046020704d4a6dd74363f0af9cea74998a0889539ad5fb2085ab28f0cb2dc7d571dd2e214c9efb8c74f6bd36',
    '5cbec3f2d15d0ef5c0d00b036f23ab9a1370421c6a849d181da6748c9e9614a4cdd48c45eac939c0800ec3b93b5e5748',
    '2c0ca26dc548',
  ].join(''),
});
