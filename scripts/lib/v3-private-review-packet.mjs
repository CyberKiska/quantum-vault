import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { parseJsonBytesStrict } from './strict-json.mjs';

/*
 * Closed packet grammar (all integer fields are unsigned big-endian):
 *   8 bytes  "QV3PRP01"
 *   4 bytes  canonical-manifest byte length
 *   4 bytes  reserved, exactly zero
 *   N bytes  strict RFC 8785 JSON manifest
 *   M bytes  concatenated regular-file bytes in manifest order
 *
 * The manifest digest identifies the representation metadata; the digest of
 * the complete byte string identifies the transport artifact. A packet is not
 * self-authenticating: authoritative consumption requires either that complete
 * packet digest or the reviewRevision from an independently authenticated
 * control object. The parser never extracts paths onto a filesystem.
 */

export const V3_PRIVATE_REVIEW_PACKET_FORMAT = 'quantum-vault-v3-private-review-packet/v1';
export const V3_PRIVATE_REVIEW_PACKET_MANIFEST_PROFILE = 'QV-PRIVATE-REVIEW-PACKET-MANIFEST-JCS-v1';
export const V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE = 'QV-PRIVATE-REVIEW-PACKET-BYTES-v1';
export const V3_PRIVATE_REVIEW_BUNDLE_FORMAT = 'quantum-vault-v3-private-review-bundle-manifest/v1';
export const V3_PRIVATE_REVIEW_BUNDLE_PROFILE = 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1';

export const V3_PRIVATE_REVIEW_MAX_FILE_BYTES = 16 * 1024 * 1024;
export const V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES = 64 * 1024 * 1024;
export const V3_PRIVATE_REVIEW_MAX_FILES = 8192;
export const V3_PRIVATE_REVIEW_MAX_DIRECTORY_DEPTH = 32;
export const V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
export const V3_PRIVATE_REVIEW_MAX_PACKET_BYTES = 16
  + V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES
  + V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES;

export const V3_PRIVATE_REVIEW_EXCLUDED_PATHS = Object.freeze([
  'docs/schema/v3/registry/review-dispositions.json',
]);
export const V3_PRIVATE_REVIEW_EXCLUDED_PREFIXES = Object.freeze([
  'docs/internal/rework-v3/approval-evidence/',
]);

export const V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS = Object.freeze([
  'scripts/benchmark-digest-profile.mjs',
  'scripts/benchmark-v3-m2-spool.mjs',
  'scripts/benchmark-v3-m2-stage12-qvrp.mjs',
  'scripts/benchmark-v3-resources.mjs',
  'scripts/benchmark-v31-creator-source.mjs',
  'scripts/build-v3-offline-reader.mjs',
  'scripts/build-v3-posix-adapter.mjs',
  'scripts/build-v3-private-review-bundle.mjs',
  'scripts/build-v3-private-review-packet.mjs',
  'scripts/capture-v3-groundwork-baseline.mjs',
  'scripts/generate-v3-m2-local-spool-kats.mjs',
  'scripts/generate-v3-m2-math-kats.mjs',
  'scripts/generate-v3-m2-qvcs-open-corpus.mjs',
  'scripts/generate-v3-m2-recovery-corpus.mjs',
  'scripts/generate-v3-m2-recovery-intent-corpus.mjs',
  'scripts/generate-v3-m2-sealed-context-kats.mjs',
  'scripts/generate-v3-m2-structural-corpus.mjs',
  'scripts/generate-v3-merkle-reference.py',
  'scripts/generate-v3-preimage-kats.mjs',
  'scripts/generate-v3-qenc-record-kats.mjs',
  'scripts/generate-v3-release-evidence-instances.mjs',
  'scripts/generate-v31-deep-archive-corpus.mjs',
  'scripts/lib/json-schema-lite.mjs',
  'scripts/lib/strict-json.mjs',
  'scripts/lib/v3-crypto-suite-composition.mjs',
  'scripts/lib/v3-g0-acceptance-snapshot.mjs',
  'scripts/lib/v3-g0-approval.mjs',
  'scripts/lib/v3-g0-checkpoint.mjs',
  'scripts/lib/v3-g0-disposition.mjs',
  'scripts/lib/v3-g0-readiness-core.mjs',
  'scripts/lib/v3-g0-transition.mjs',
  'scripts/lib/v3-groundwork-baseline.mjs',
  'scripts/lib/v3-m1-authorization.mjs',
  'scripts/lib/v3-m1-change-set.mjs',
  'scripts/lib/v3-m2-qualified-runtime.mjs',
  'scripts/lib/v3-ml-kem-key-profile.mjs',
  'scripts/lib/v3-phase.mjs',
  'scripts/lib/v3-preimage-kat.mjs',
  'scripts/lib/v3-preimage-source-extractor.mjs',
  'scripts/lib/v3-private-review-packet.mjs',
  'scripts/lib/v3-provider-public-probes.mjs',
  'scripts/lib/v3-release-evidence-carrier.mjs',
  'scripts/lib/v3-release-evidence-graph.mjs',
  'scripts/lib/v3-resource-measurement-core.mjs',
  'scripts/lib/v31-deep-migration-drill.mjs',
  'scripts/lib/v31-evidence-succession.mjs',
  'scripts/lib/v31-governed-approval-auditor.mjs',
  'scripts/lib/v31-governed-state-signer.mjs',
  'scripts/lib/v31-research-kem-combiner.mjs',
  'scripts/probe-v3-provider-candidates.mjs',
  'scripts/provider-matrix.mjs',
  'scripts/provider-selftest.mjs',
  'scripts/v3-g0-authority.mjs',
  'scripts/v3-offline-reader.mjs',
  'scripts/verify-crypto-provider-boundary.mjs',
  'scripts/verify-digest-boundary.mjs',
  'scripts/verify-v3-adr-completeness.mjs',
  'scripts/verify-v3-browser-contract.mjs',
  'scripts/verify-v3-candidate-intake.mjs',
  'scripts/verify-v3-construction-gates.mjs',
  'scripts/verify-v3-corpus-manifest.mjs',
  'scripts/verify-v3-crypto-suite-composition-kat.mjs',
  'scripts/verify-v3-crypto-suite-composition.mjs',
  'scripts/verify-v3-decision-dependencies.mjs',
  'scripts/verify-v3-development-readiness.mjs',
  'scripts/verify-v3-format-specification.mjs',
  'scripts/verify-v3-g0-readiness.mjs',
  'scripts/verify-v3-live-corpus.mjs',
  'scripts/verify-v3-m1-authorization.mjs',
  'scripts/verify-v3-m2-complete.mjs',
  'scripts/verify-v3-m2-rust-maximum.mjs',
  'scripts/verify-v3-m2-sealed-carrier-registry.mjs',
  'scripts/verify-v3-m2-wire-profiles.mjs',
  'scripts/verify-v3-ml-kem-key-kat.mjs',
  'scripts/verify-v3-ml-kem-key-profile.mjs',
  'scripts/verify-v3-preimage-kats.mjs',
  'scripts/verify-v3-preimage-sources.mjs',
  'scripts/verify-v3-provider-matrix.mjs',
  'scripts/verify-v3-registries.mjs',
  'scripts/verify-v3-release-evidence-instances.mjs',
  'scripts/verify-v3-release-evidence.mjs',
  'scripts/verify-v3-resource-plan.mjs',
  'scripts/verify-v3-review-dispositions.mjs',
  'scripts/verify-v3-review-state.mjs',
  'scripts/verify-v31-large-build-artifact.mjs',
]);
export const V3_PRIVATE_REVIEW_BUNDLED_SOURCE_PATHS = Object.freeze([
  'src/core/crypto/manifest/jcs.js',
  'src/core/crypto/manifest/strict-json.js',
  'src/core/crypto/v3/qenc/contexts.js',
]);

const PACKET_MAGIC = Buffer.from('QV3PRP01', 'ascii');
const PACKET_HEADER_BYTES = 16;
const REGULAR_FILE_TYPE = 'regular-file-bytes';
const LOWER_HEX_512 = /^[0-9a-f]{128}$/;
const PORTABLE_ASCII_PATH = /^[A-Za-z0-9._/-]+$/;
const MAX_PATH_BYTES = 512;
// A SHA3-512 content-addressed filename is 128 hexadecimal bytes plus its
// extension. Keep this aligned with the portable 255-byte filesystem ceiling.
const MAX_SEGMENT_BYTES = 255;
const REQUIRED_PATHS = Object.freeze([
  '.gitattributes',
  '.github/workflows/reusable-verify-build.yml',
  '.gitignore',
  'docs/internal/matrix.md',
  'docs/schema/v3/registry/review-findings.json',
  'docs/schema/v3/registry/review-phase.json',
  'docs/schema/v3/registry/review-phase.schema.json',
  'package-lock.json',
  'package.json',
  ...V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS,
  ...V3_PRIVATE_REVIEW_BUNDLED_SOURCE_PATHS,
  'tests/core/v3-release-evidence-graph.test.mjs',
]);
const APPROVED_EXACT_PATHS = new Set(REQUIRED_PATHS);
const APPROVED_PREFIXES = Object.freeze([
  ['docs/internal/rework-v3/', new Set(['md', 'json'])],
  ['docs/schema/v3/', new Set(['md', 'json'])],
  ['docs/schema/corpus/v3/', new Set([
    'json',
    'md',
    'qvcl',
    'qvcs',
    'qvct',
    'qvfr',
    'qvic',
    'qvpl',
    'qvre',
    'qvrp',
    'qvsh',
  ])],
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function assert(condition, message, ErrorType = Error) {
  if (!condition) throw new ErrorType(message);
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertClosedObject(value, keys, label) {
  assert(isPlainObject(value), `${label} must be an object`);
  const actual = Object.keys(value).sort(compareText);
  const expected = [...keys].sort(compareText);
  assert(JSON.stringify(actual) === JSON.stringify(expected), `${label} must have an exact closed shape`);
}

function assertExactStringArray(actual, expected, label) {
  assert(Array.isArray(actual), `${label} must be an array`);
  assert(actual.length === expected.length, `${label} has the wrong length`);
  for (let index = 0; index < expected.length; index += 1) {
    assert(actual[index] === expected[index], `${label} differs at index ${index}`);
  }
}

function isExcludedPath(path) {
  return V3_PRIVATE_REVIEW_EXCLUDED_PATHS.includes(path)
    || V3_PRIVATE_REVIEW_EXCLUDED_PREFIXES.some((prefix) => path === prefix.slice(0, -1) || path.startsWith(prefix));
}

function assertApprovedPortablePath(path, normalizedAliases) {
  assert(typeof path === 'string' && path.length > 0, 'private review packet path must be a non-empty string');
  assert(Buffer.byteLength(path, 'utf8') <= MAX_PATH_BYTES, `private review packet path exceeds ${MAX_PATH_BYTES} bytes`);
  assert(PORTABLE_ASCII_PATH.test(path), `private review packet path is not portable ASCII: ${path}`);
  assert(path === path.normalize('NFC'), `private review packet path is not NFC: ${path}`);
  assert(!path.startsWith('/') && !path.endsWith('/') && !path.includes('//') && !path.includes('\\'), `private review packet path is not canonical: ${path}`);
  const segments = path.split('/');
  assert(segments.length - 1 <= V3_PRIVATE_REVIEW_MAX_DIRECTORY_DEPTH, `private review packet path exceeds directory depth ${V3_PRIVATE_REVIEW_MAX_DIRECTORY_DEPTH}: ${path}`);
  for (const segment of segments) {
    assert(segment !== '' && segment !== '.' && segment !== '..', `private review packet path has a forbidden segment: ${path}`);
    assert(Buffer.byteLength(segment, 'utf8') <= MAX_SEGMENT_BYTES, `private review packet path segment exceeds ${MAX_SEGMENT_BYTES} bytes: ${path}`);
  }
  assert(!isExcludedPath(path), `private review packet contains an excluded path: ${path}`);
  const approvedByPrefix = APPROVED_PREFIXES.some(([prefix, extensions]) => {
    if (!path.startsWith(prefix) || path === prefix) return false;
    const extensionIndex = path.lastIndexOf('.');
    return extensionIndex > path.lastIndexOf('/') && extensions.has(path.slice(extensionIndex + 1));
  });
  assert(APPROVED_EXACT_PATHS.has(path) || approvedByPrefix, `private review packet path is outside approved roots: ${path}`);
  const aliasKey = path.normalize('NFC').toLowerCase();
  assert(!normalizedAliases.has(aliasKey), `private review packet contains duplicate or case-fold alias paths: ${normalizedAliases.get(aliasKey)} and ${path}`);
  normalizedAliases.set(aliasKey, path);
}

export function assertV3PrivateReviewPacketPathSet(paths, { requireRequiredPaths = true } = {}) {
  assert(Array.isArray(paths) && paths.length > 0, 'private review path set must be a non-empty array');
  assert(paths.length <= V3_PRIVATE_REVIEW_MAX_FILES, `private review path set exceeds ${V3_PRIVATE_REVIEW_MAX_FILES} files`);
  const normalizedAliases = new Map();
  let previousPath = null;
  for (const path of paths) {
    assertApprovedPortablePath(path, normalizedAliases);
    assert(previousPath === null || compareText(previousPath, path) < 0, 'private review paths must be unique and strictly sorted');
    previousPath = path;
  }
  if (requireRequiredPaths) {
    for (const path of REQUIRED_PATHS) {
      assert(normalizedAliases.has(path.toLowerCase()), `private review path set omits required path: ${path}`);
    }
  }
}

function validateReviewRevision(reviewRevision, bundleManifest) {
  assertClosedObject(reviewRevision, ['digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind'], 'private review packet reviewRevision');
  assert(reviewRevision.digestAlgorithm === 'SHA3-512', 'private review packet reviewRevision digest algorithm must be SHA3-512');
  assert(reviewRevision.preimageProfile === V3_PRIVATE_REVIEW_BUNDLE_PROFILE, 'private review packet reviewRevision profile is unsupported');
  assert(reviewRevision.sourceKind === 'private-content-addressed-review-bundle', 'private review packet reviewRevision source kind is unsupported');
  assert(LOWER_HEX_512.test(reviewRevision.digestValue), 'private review packet reviewRevision digest must be 128 lowercase hexadecimal characters');
  const actualDigest = digestHex(canonicalizeJsonToBytes(bundleManifest));
  assert(reviewRevision.digestValue === actualDigest, 'private review packet reviewRevision does not bind its reconstructed bundle manifest');
}

function reconstructAndValidateBundleManifest(packetManifest) {
  assertClosedObject(packetManifest, [
    'canonicalization',
    'digestAlgorithm',
    'entries',
    'format',
    'manifestPreimageProfile',
    'payloadByteLength',
    'reviewBundle',
    'reviewRevision',
  ], 'private review packet manifest');
  assert(packetManifest.canonicalization === 'RFC8785', 'private review packet canonicalization must be RFC8785');
  assert(packetManifest.digestAlgorithm === 'SHA3-512', 'private review packet digest algorithm must be SHA3-512');
  assert(packetManifest.format === V3_PRIVATE_REVIEW_PACKET_FORMAT, 'private review packet format is unsupported');
  assert(packetManifest.manifestPreimageProfile === V3_PRIVATE_REVIEW_PACKET_MANIFEST_PROFILE, 'private review packet manifest profile is unsupported');
  assert(Number.isSafeInteger(packetManifest.payloadByteLength) && packetManifest.payloadByteLength >= 0 && packetManifest.payloadByteLength <= V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES, 'private review packet payloadByteLength is invalid');
  assertClosedObject(packetManifest.reviewBundle, [
    'canonicalization',
    'digestAlgorithm',
    'excludedMutableOutputs',
    'format',
    'preimageProfile',
  ], 'private review packet reviewBundle');
  assert(packetManifest.reviewBundle.canonicalization === 'RFC8785', 'private review bundle canonicalization must be RFC8785');
  assert(packetManifest.reviewBundle.digestAlgorithm === 'SHA3-512', 'private review bundle digest algorithm must be SHA3-512');
  assert(packetManifest.reviewBundle.format === V3_PRIVATE_REVIEW_BUNDLE_FORMAT, 'private review bundle format is unsupported');
  assert(packetManifest.reviewBundle.preimageProfile === V3_PRIVATE_REVIEW_BUNDLE_PROFILE, 'private review bundle profile is unsupported');
  assertExactStringArray(packetManifest.reviewBundle.excludedMutableOutputs, [
    ...V3_PRIVATE_REVIEW_EXCLUDED_PATHS,
    ...V3_PRIVATE_REVIEW_EXCLUDED_PREFIXES.map((prefix) => `${prefix}**`),
  ], 'private review bundle excludedMutableOutputs');
  assert(Array.isArray(packetManifest.entries) && packetManifest.entries.length > 0, 'private review packet entries must be a non-empty array');
  assert(packetManifest.entries.length <= V3_PRIVATE_REVIEW_MAX_FILES, `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_FILES} entries`);

  const normalizedAliases = new Map();
  const files = [];
  let payloadByteLength = 0;
  let previousPath = null;
  for (const [index, entry] of packetManifest.entries.entries()) {
    assertClosedObject(entry, ['byteLength', 'path', 'sha3_512', 'type'], `private review packet entry ${index}`);
    assert(entry.type === REGULAR_FILE_TYPE, `private review packet entry ${index} is not regular file bytes`);
    assertApprovedPortablePath(entry.path, normalizedAliases);
    assert(previousPath === null || compareText(previousPath, entry.path) < 0, 'private review packet paths must be unique and strictly sorted');
    previousPath = entry.path;
    assert(Number.isSafeInteger(entry.byteLength) && entry.byteLength >= 0 && entry.byteLength <= V3_PRIVATE_REVIEW_MAX_FILE_BYTES, `private review packet entry ${entry.path} has an invalid byteLength`);
    assert(typeof entry.sha3_512 === 'string' && LOWER_HEX_512.test(entry.sha3_512), `private review packet entry ${entry.path} has an invalid SHA3-512 digest`);
    payloadByteLength += entry.byteLength;
    assert(Number.isSafeInteger(payloadByteLength) && payloadByteLength <= V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES, `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_TOTAL_BYTES} payload bytes`);
    files.push({ byteLength: entry.byteLength, path: entry.path, sha3_512: entry.sha3_512 });
  }
  assert(payloadByteLength === packetManifest.payloadByteLength, 'private review packet payload length does not equal its entry lengths');
  for (const path of REQUIRED_PATHS) {
    assert(normalizedAliases.has(path.toLowerCase()), `private review packet omits required path: ${path}`);
  }
  const bundleManifest = {
    canonicalization: packetManifest.reviewBundle.canonicalization,
    digestAlgorithm: packetManifest.reviewBundle.digestAlgorithm,
    excludedMutableOutputs: packetManifest.reviewBundle.excludedMutableOutputs,
    files,
    format: packetManifest.reviewBundle.format,
    preimageProfile: packetManifest.reviewBundle.preimageProfile,
  };
  validateReviewRevision(packetManifest.reviewRevision, bundleManifest);
  return { bundleManifest, payloadByteLength };
}

function assertExpectedIdentity(expectations) {
  assertClosedObject(expectations, ['expectedPacketDigestValue', 'expectedReviewRevision'], 'private review packet expectations');
  const { expectedPacketDigestValue, expectedReviewRevision } = expectations;
  assert(expectedPacketDigestValue !== null || expectedReviewRevision !== null, 'private review packet verification requires an externally supplied packet digest or review revision');
  if (expectedPacketDigestValue !== null) {
    assert(typeof expectedPacketDigestValue === 'string' && LOWER_HEX_512.test(expectedPacketDigestValue), 'expected private review packet digest must be 128 lowercase hexadecimal characters');
  }
  if (expectedReviewRevision !== null) {
    assertClosedObject(expectedReviewRevision, ['digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind'], 'expected private review revision');
  }
}

function decodePacketSnapshot(buffer, expectations) {
  assert(Buffer.isBuffer(buffer), 'private review packet snapshot must be a Buffer', TypeError);
  assert(buffer.byteLength >= PACKET_HEADER_BYTES, 'private review packet is truncated');
  assert(buffer.byteLength <= V3_PRIVATE_REVIEW_MAX_PACKET_BYTES, `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_PACKET_BYTES} bytes`);
  assertExpectedIdentity(expectations);
  const packetDigestValue = digestHex(buffer);
  if (expectations.expectedPacketDigestValue !== null) {
    assert(packetDigestValue === expectations.expectedPacketDigestValue, 'private review packet whole-packet digest mismatch');
  }
  assert(buffer.subarray(0, PACKET_MAGIC.byteLength).equals(PACKET_MAGIC), 'private review packet magic is invalid');
  const manifestByteLength = buffer.readUInt32BE(8);
  assert(buffer.readUInt32BE(12) === 0, 'private review packet reserved header field must be zero');
  assert(manifestByteLength > 0 && manifestByteLength <= V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES, 'private review packet manifest length is invalid');
  const payloadOffset = PACKET_HEADER_BYTES + manifestByteLength;
  assert(payloadOffset <= buffer.byteLength, 'private review packet manifest is truncated');
  const manifestBytes = buffer.subarray(PACKET_HEADER_BYTES, payloadOffset);
  const packetManifest = parseJsonBytesStrict(manifestBytes, {
    source: '<private-review-packet-manifest>',
    maxBytes: V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES,
    maxDepth: 16,
  });
  const canonicalManifestBytes = Buffer.from(canonicalizeJsonToBytes(packetManifest));
  assert(canonicalManifestBytes.equals(manifestBytes), 'private review packet manifest is not exact RFC8785 canonical JSON');
  const { bundleManifest, payloadByteLength } = reconstructAndValidateBundleManifest(packetManifest);
  assert(buffer.byteLength === payloadOffset + payloadByteLength, 'private review packet has a truncated payload or trailing bytes');
  if (expectations.expectedReviewRevision !== null) {
    const expectedBytes = Buffer.from(canonicalizeJsonToBytes(expectations.expectedReviewRevision));
    const actualBytes = Buffer.from(canonicalizeJsonToBytes(packetManifest.reviewRevision));
    assert(expectedBytes.equals(actualBytes), 'private review packet review revision does not match the externally supplied revision');
  }

  const fileBytesByPath = Object.create(null);
  let offset = payloadOffset;
  for (const entry of bundleManifest.files) {
    const end = offset + entry.byteLength;
    const fileBytes = buffer.subarray(offset, end);
    assert(digestHex(fileBytes) === entry.sha3_512, `private review packet payload digest mismatch for ${entry.path}`);
    fileBytesByPath[entry.path] = Buffer.from(fileBytes);
    offset = end;
  }
  assert(offset === buffer.byteLength, 'private review packet payload framing is inconsistent');
  return {
    fileBytesByPath,
    manifest: bundleManifest,
    manifestIdentity: {
      digestAlgorithm: 'SHA3-512',
      digestValue: digestHex(manifestBytes),
      preimageProfile: V3_PRIVATE_REVIEW_PACKET_MANIFEST_PROFILE,
    },
    packetIdentity: {
      digestAlgorithm: 'SHA3-512',
      digestValue: packetDigestValue,
      preimageProfile: V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE,
    },
    reviewRevision: { ...packetManifest.reviewRevision },
    totalBytes: payloadByteLength,
  };
}

function decodePacket(bytes, expectations) {
  assert(bytes instanceof Uint8Array, 'private review packet input must be bytes', TypeError);
  assert(bytes.byteLength >= PACKET_HEADER_BYTES, 'private review packet is truncated');
  assert(bytes.byteLength <= V3_PRIVATE_REVIEW_MAX_PACKET_BYTES, `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_PACKET_BYTES} bytes`);
  // Snapshot caller-owned bytes before any identity or framing decision. This
  // also prevents concurrent SharedArrayBuffer mutation from changing bytes
  // after the externally authenticated whole-packet digest has been checked.
  return decodePacketSnapshot(Buffer.from(bytes), expectations);
}

export function createV3PrivateReviewPacket(bundle) {
  assertClosedObject(bundle, ['fileBytesByPath', 'manifest', 'reviewRevision', 'totalBytes'], 'private review bundle packet input');
  assert(isPlainObject(bundle.fileBytesByPath), 'private review bundle packet input requires fileBytesByPath');
  assertClosedObject(bundle.manifest, ['canonicalization', 'digestAlgorithm', 'excludedMutableOutputs', 'files', 'format', 'preimageProfile'], 'private review bundle manifest');
  const packetManifest = {
    canonicalization: 'RFC8785',
    digestAlgorithm: 'SHA3-512',
    entries: bundle.manifest.files.map((entry) => ({ ...entry, type: REGULAR_FILE_TYPE })),
    format: V3_PRIVATE_REVIEW_PACKET_FORMAT,
    manifestPreimageProfile: V3_PRIVATE_REVIEW_PACKET_MANIFEST_PROFILE,
    payloadByteLength: bundle.totalBytes,
    reviewBundle: {
      canonicalization: bundle.manifest.canonicalization,
      digestAlgorithm: bundle.manifest.digestAlgorithm,
      excludedMutableOutputs: bundle.manifest.excludedMutableOutputs,
      format: bundle.manifest.format,
      preimageProfile: bundle.manifest.preimageProfile,
    },
    reviewRevision: bundle.reviewRevision,
  };
  reconstructAndValidateBundleManifest(packetManifest);
  const manifestBytes = Buffer.from(canonicalizeJsonToBytes(packetManifest));
  assert(manifestBytes.byteLength <= V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES, `private review packet manifest exceeds ${V3_PRIVATE_REVIEW_MAX_MANIFEST_BYTES} bytes`);
  const header = Buffer.alloc(PACKET_HEADER_BYTES);
  PACKET_MAGIC.copy(header, 0);
  header.writeUInt32BE(manifestBytes.byteLength, 8);
  header.writeUInt32BE(0, 12);
  const payload = [];
  for (const entry of bundle.manifest.files) {
    const bytes = bundle.fileBytesByPath[entry.path];
    assert(bytes instanceof Uint8Array, `private review bundle is missing bytes for ${entry.path}`);
    assert(bytes.byteLength === entry.byteLength, `private review bundle byte length mismatch for ${entry.path}`);
    assert(digestHex(bytes) === entry.sha3_512, `private review bundle digest mismatch for ${entry.path}`);
    payload.push(Buffer.from(bytes));
  }
  const packetBytes = Buffer.concat([header, manifestBytes, ...payload]);
  const packetDigestValue = digestHex(packetBytes);
  const verified = decodePacketSnapshot(packetBytes, {
    expectedPacketDigestValue: packetDigestValue,
    expectedReviewRevision: bundle.reviewRevision,
  });
  return {
    bytes: packetBytes,
    manifestIdentity: verified.manifestIdentity,
    packetIdentity: verified.packetIdentity,
    reviewRevision: verified.reviewRevision,
    totalBytes: verified.totalBytes,
  };
}

export function verifyV3PrivateReviewPacketBytes(bytes, {
  expectedPacketDigestValue = null,
  expectedReviewRevision = null,
} = {}) {
  return decodePacket(bytes, { expectedPacketDigestValue, expectedReviewRevision });
}

async function readStablePacketFile(path) {
  if (!Number.isInteger(fsConstants.O_NOFOLLOW)) throw new Error('private review packet loading requires O_NOFOLLOW support');
  const before = await lstat(path, { bigint: true });
  assert(!before.isSymbolicLink() && before.isFile(), 'private review packet path must be a regular file');
  assert(before.size <= BigInt(V3_PRIVATE_REVIEW_MAX_PACKET_BYTES), `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_PACKET_BYTES} bytes`);
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = await handle.stat({ bigint: true });
    assert(opened.isFile() && opened.dev === before.dev && opened.ino === before.ino, 'private review packet path changed before open');
    assert(opened.size <= BigInt(V3_PRIVATE_REVIEW_MAX_PACKET_BYTES), `private review packet exceeds ${V3_PRIVATE_REVIEW_MAX_PACKET_BYTES} bytes`);
    const expectedSize = Number(opened.size);
    const bytes = Buffer.alloc(expectedSize + 1);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    for (const field of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
      assert(after[field] === opened[field], 'private review packet file changed while being read');
    }
    assert(offset === expectedSize, 'private review packet file changed while being read');
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

export async function loadV3PrivateReviewPacketFile({
  packetPath,
  expectedPacketDigestValue = null,
  expectedReviewRevision = null,
}) {
  assert(typeof packetPath === 'string' && packetPath.length > 0, 'private review packetPath must be a non-empty string', TypeError);
  const bytes = await readStablePacketFile(packetPath);
  return decodePacketSnapshot(bytes, { expectedPacketDigestValue, expectedReviewRevision });
}

export function summarizeV3PrivateReviewPacket(value, { status = 'computed-not-accepted' } = {}) {
  const packetIdentity = value?.packetIdentity;
  const manifestIdentity = value?.manifestIdentity;
  const reviewRevision = value?.reviewRevision;
  assertClosedObject(packetIdentity, ['digestAlgorithm', 'digestValue', 'preimageProfile'], 'private review packet identity');
  assertClosedObject(manifestIdentity, ['digestAlgorithm', 'digestValue', 'preimageProfile'], 'private review packet manifest identity');
  assertClosedObject(reviewRevision, ['digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind'], 'private review packet review revision');
  assert(Number.isSafeInteger(value.totalBytes) && value.totalBytes >= 0, 'private review packet totalBytes is invalid');
  return {
    manifestDigestAlgorithm: manifestIdentity.digestAlgorithm,
    manifestDigestValue: manifestIdentity.digestValue,
    manifestPreimageProfile: manifestIdentity.preimageProfile,
    packetDigestAlgorithm: packetIdentity.digestAlgorithm,
    packetDigestValue: packetIdentity.digestValue,
    packetPreimageProfile: packetIdentity.preimageProfile,
    reviewRevisionDigestValue: reviewRevision.digestValue,
    status,
    totalPayloadBytes: value.totalBytes,
  };
}
