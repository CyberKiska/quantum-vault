import { fromHex, timingSafeEqual } from '../../bytes.js';
import { requireUnsharedBytes } from '../m2/common.js';

// A strict subset of the standard RFC 5958/RFC 8018 EncryptedPrivateKeyInfo, not
// a new QV container: PBES2, PBKDF2-HMAC-SHA256 (16-byte salt, 2,048 iterations),
// AES-256-CBC, over the 86-byte seed-only RFC 9935 key (96 bytes of ciphertext).
// Bounds and fixed parameters precede any password work.
export const V3_EXTERNAL_BACKUP_BYTES = 198;
const PREFIX = fromHex('3081c3305f06092a864886f70d01050d3052303106092a864886f70d01050c30240410');
const MIDDLE = fromHex('02020800300c06082a864886f70d02090500301d060960864801650304012a0410');
const SALT_END = PREFIX.byteLength + 16;
const IV_START = SALT_END + MIDDLE.byteLength;
const CIPHERTEXT_TAG = IV_START + 16;
export function validateExploratoryV3ExternalBackup(bytes) {
  requireUnsharedBytes(bytes, V3_EXTERNAL_BACKUP_BYTES);
  if (!timingSafeEqual(bytes.subarray(0, PREFIX.byteLength), PREFIX)
    || !timingSafeEqual(bytes.subarray(SALT_END, IV_START), MIDDLE)
    || bytes[CIPHERTEXT_TAG] !== 4 || bytes[CIPHERTEXT_TAG + 1] !== 96) throw new Error('unsupported external PKCS#8 profile');
}
