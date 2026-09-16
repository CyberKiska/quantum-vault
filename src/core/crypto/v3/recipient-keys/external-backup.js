import { fromHex, timingSafeEqual } from '../../bytes.js';
import { requireUnsharedBytes } from '../m2/common.js';

// A strict subset of external RFC 5958/RFC 8018 EncryptedPrivateKeyInfo, not
// a new QV container. Bounds and fixed parameters precede any password work.
const PREFIX = fromHex('3081c4306006092a864886f70d01050d3053303206092a864886f70d01050c30250410');
const MIDDLE = fromHex('02030f4240300c06082a864886f70d02090500301d060960864801650304012a0410');
export function validateExploratoryV3ExternalBackup(bytes) {
  requireUnsharedBytes(bytes, 199);
  if (!timingSafeEqual(bytes.subarray(0, 35), PREFIX)
    || !timingSafeEqual(bytes.subarray(51, 85), MIDDLE)
    || bytes[101] !== 4 || bytes[102] !== 96) throw new Error('unsupported external PKCS#8 profile');
}
