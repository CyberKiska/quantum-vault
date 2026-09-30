import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  requireUnsharedBytes,
} from './m2/common.js';
import { readExploratoryV3QvcsStructure } from './m2/qvcs.js';
import { readExploratoryV3QvctStructure } from './m2/qvct.js';

const REASONS = Object.freeze([
  V3_M2_ERROR_CODES.FORMAT_INVALID, V3_M2_ERROR_CODES.RESOURCE_LIMIT,
  V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION, V3_M2_ERROR_CODES.UNSUPPORTED_SUITE,
]);

// Pre-open classification reads the clear outer grammar only: no key, provider,
// digest or inner parsing. Every result is an allowlist of outer facts, so a
// sealed capsule cannot be grouped, named or previewed before it is opened.
// Predecessor and unknown bytes are one class; nothing is imported or guessed.
export function classifyExploratoryV3Artifact({ bytes, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const magic = bytes.byteLength < 4 ? '' : String.fromCharCode(...bytes.subarray(0, 4));
  const carrier = { QVCS: 'qvcs', QVCT: 'qvct' }[magic];
  if (carrier === undefined) return disabledV3M2Result({ kind: 'unsupported' });
  try {
    if (carrier === 'qvcs') {
      // ponytail: whole-buffer framing check, bounded by the 17 MiB local carrier
      // cap; use readExploratoryV3QvcsStructureSource when larger carriers qualify.
      const structure = readExploratoryV3QvcsStructure({ bytes, signal });
      return disabledV3M2Result({
        byteLength: bytes.byteLength,
        carrier,
        formatGeneration: 3,
        innerMetadata: 'hidden-until-opened',
        kind: 'sealed-capsule',
        paddedSizeClassId: structure.paddedSizeClassId,
        recipientKeyPrivacy: 'not-established',
        recordCount: structure.recordCount,
        suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1',
      });
    }
    const structure = readExploratoryV3QvctStructure({ bytes, signal });
    return disabledV3M2Result({
      byteLength: bytes.byteLength,
      carrier,
      formatGeneration: 3,
      innerCapsuleLength: structure.innerCapsuleLength,
      innerMetadata: 'public',
      kind: 'transparent-capsule',
    });
  } catch (error) {
    if (!REASONS.includes(error?.code)) throw error;
    return disabledV3M2Result({ carrier, kind: 'invalid', reason: error.code });
  }
}
