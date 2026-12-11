import {
  ERROR_CODES,
  checkCancellation,
  disabledResult,
  requireUnsharedBytes,
} from './common.js';
import { readByteSource } from './byte-source.js';
import { readQvcsStructure, readQvcsStructureSource } from './qvcs.js';
import { readQvctStructure, readQvctStructureSource } from './qvct.js';

const REASONS = Object.freeze([
  ERROR_CODES.FORMAT_INVALID, ERROR_CODES.RESOURCE_LIMIT,
  ERROR_CODES.UNSUPPORTED_GENERATION, ERROR_CODES.UNSUPPORTED_SUITE,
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
  if (carrier === 'qvcs') return disabledResult({
    byteLength, carrier, formatGeneration: 3, innerMetadata: 'hidden-until-opened',
    kind: 'sealed-capsule', paddedSizeClassId: structure.paddedSizeClassId,
    recipientKeyPrivacy: 'not-established', recordCount: structure.recordCount,
    suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1',
  });
  return disabledResult({
    byteLength, carrier, formatGeneration: 3, innerCapsuleLength: Number(structure.innerCapsuleLength),
    innerMetadata: 'public', kind: 'transparent-capsule',
  });
}
function invalid(carrier, error, requireSupportedSealedSuite) {
  if (requireSupportedSealedSuite && carrier === 'qvcs' && error?.code === ERROR_CODES.UNSUPPORTED_SUITE) throw error;
  if (!REASONS.includes(error?.code)) throw error;
  return disabledResult({ carrier, kind: 'invalid', reason: error.code });
}
export function classifyArtifact({ bytes, signal, requireSupportedSealedSuite = false }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes);
  const carrier = carrierOf(bytes);
  if (!carrier) return disabledResult({ kind: 'unsupported' });
  const read = carrier === 'qvcs' ? readQvcsStructure : readQvctStructure;
  try { return outerFacts(carrier, read({ bytes, signal }), bytes.length); }
  catch (error) { return invalid(carrier, error, requireSupportedSealedSuite); }
}

export async function classifyArtifactSource({ source, signal, requireSupportedSealedSuite = false }) {
  checkCancellation(signal);
  if (source.byteLength < 4n) return disabledResult({ kind: 'unsupported' });
  const header = await readByteSource({ source, offset: 0n, length: 4, signal });
  const carrier = carrierOf(header);
  header.fill(0);
  if (!carrier) return disabledResult({ kind: 'unsupported' });
  const read = carrier === 'qvcs' ? readQvcsStructureSource : readQvctStructureSource;
  try { return outerFacts(carrier, await read({ source, signal }), Number(source.byteLength)); }
  catch (error) { return invalid(carrier, error, requireSupportedSealedSuite); }
}
