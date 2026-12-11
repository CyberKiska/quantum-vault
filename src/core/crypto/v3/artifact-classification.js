import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  requireUnsharedBytes,
} from './m2/common.js';
import { readExploratoryV3ByteSource } from './m2/byte-source.js';
import { readExploratoryV3QvcsStructure, readExploratoryV3QvcsStructureSource } from './m2/qvcs.js';
import { readExploratoryV3QvctStructure, readExploratoryV3QvctStructureSource } from './m2/qvct.js';

const REASONS = Object.freeze([
  V3_M2_ERROR_CODES.FORMAT_INVALID, V3_M2_ERROR_CODES.RESOURCE_LIMIT,
  V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION, V3_M2_ERROR_CODES.UNSUPPORTED_SUITE,
]);

// Pre-open classification reads the clear outer grammar only: no key, provider,
// digest or inner parsing. Every result is an allowlist of outer facts, so a
// sealed capsule cannot be grouped, named or previewed before it is opened.
// Predecessor and unknown bytes are one class; nothing is imported or guessed.
function carrierOf(bytes) {
  const magic = bytes.byteLength < 4 ? '' : String.fromCharCode(...bytes.subarray(0, 4));
  return { QVCS: 'qvcs', QVCT: 'qvct' }[magic];
}
function outerFacts(carrier, structure, byteLength) {
  if (carrier === 'qvcs') return disabledV3M2Result({
    byteLength, carrier, formatGeneration: 3, innerMetadata: 'hidden-until-opened',
    kind: 'sealed-capsule', paddedSizeClassId: structure.paddedSizeClassId,
    recipientKeyPrivacy: 'not-established', recordCount: structure.recordCount,
    suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1',
  });
  return disabledV3M2Result({
    byteLength, carrier, formatGeneration: 3, innerCapsuleLength: Number(structure.innerCapsuleLength),
    innerMetadata: 'public', kind: 'transparent-capsule',
  });
}
function invalid(carrier, error, requireSupportedSealedSuite) {
  if (requireSupportedSealedSuite && carrier === 'qvcs' && error?.code === V3_M2_ERROR_CODES.UNSUPPORTED_SUITE) throw error;
  if (!REASONS.includes(error?.code)) throw error;
  return disabledV3M2Result({ carrier, kind: 'invalid', reason: error.code });
}
export function classifyExploratoryV3Artifact({ bytes, signal, requireSupportedSealedSuite = false }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const carrier = carrierOf(bytes);
  if (!carrier) return disabledV3M2Result({ kind: 'unsupported' });
  const read = carrier === 'qvcs' ? readExploratoryV3QvcsStructure : readExploratoryV3QvctStructure;
  try { return outerFacts(carrier, read({ bytes, signal }), bytes.length); }
  catch (error) { return invalid(carrier, error, requireSupportedSealedSuite); }
}

export async function classifyExploratoryV3ArtifactSource({ source, signal, requireSupportedSealedSuite = false }) {
  checkV3M2Cancellation(signal);
  if (source.byteLength < 4n) return disabledV3M2Result({ kind: 'unsupported' });
  const header = await readExploratoryV3ByteSource({ source, offset: 0n, length: 4, signal });
  const carrier = carrierOf(header);
  header.fill(0);
  if (!carrier) return disabledV3M2Result({ kind: 'unsupported' });
  const read = carrier === 'qvcs' ? readExploratoryV3QvcsStructureSource : readExploratoryV3QvctStructureSource;
  try { return outerFacts(carrier, await read({ source, signal }), Number(source.byteLength)); }
  catch (error) { return invalid(carrier, error, requireSupportedSealedSuite); }
}
