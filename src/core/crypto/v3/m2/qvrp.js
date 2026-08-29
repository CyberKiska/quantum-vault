import { fromHex, timingSafeEqual } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  V3DigestProfileError,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  validateV3TypedReference,
} from '../digest-profile.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';
import { V3_DECODER_ERROR_CODES, V3DecoderError } from '../format/errors.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';

export const V3_QVRP_HEADER_BYTES = 24;
export const V3_QVRP_MANIFEST_MAXIMUM_BYTES = 1_048_552;
export const V3_QVRP_ENTRY_MAXIMUM_COUNT = 4_096;
export const V3_QVRP_WIRE_MAXIMUM_BYTES = 17_179_869_184n;
export const V3_QVRP_LOCAL_MAXIMUM_BYTES = 8 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x52, 0x50]);
const ENTRY_FIELDS = Object.freeze(['digest', 'length', 'logicalName', 'mediaType']);
const MANIFEST_FIELDS = Object.freeze(['entries', 'profile', 'salt', 'schema', 'version']);
const SEGMENT = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const MEDIA_TYPE = /^[a-z0-9!#$%&'*+.^_`|~-]+\/[a-z0-9!#$%&'*+.^_`|~-]+$/;
const DEVICES = new Set([
  'AUX', 'CON', 'NUL', 'PRN',
  ...Array.from({ length: 9 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 9 }, (_, index) => `LPT${index + 1}`),
]);

function exactKeys(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== fields.length
    || fields.some((field) => !Object.hasOwn(value, field))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function mapDecoder(error) {
  if (error instanceof V3DecoderError) {
    failV3M2(error.code === V3_DECODER_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function mapDigest(error) {
  if (error instanceof V3DigestProfileError) {
    failV3M2(error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function reference(value, objectType) {
  let normalized;
  try { normalized = validateV3TypedReference(value); } catch (error) { mapDigest(error); }
  if (normalized.objectType !== objectType) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return normalized;
}

function validatePath(name, exactPaths, foldedPaths) {
  if (typeof name !== 'string' || name.length < 1 || name.length > 1_024
    || [...name].some((character) => character.codePointAt(0) > 0x7f)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const segments = name.split('/');
  if (segments.length < 1 || segments.length > 32) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  for (const segment of segments) {
    if (!SEGMENT.test(segment) || DEVICES.has(segment.split('.')[0].toUpperCase())) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
  }
  const folded = name.replace(/[A-Z]/g, (character) => character.toLowerCase());
  function collides(candidate, existing) {
    return candidate === existing
      || candidate.startsWith(`${existing}/`)
      || existing.startsWith(`${candidate}/`);
  }
  if (exactPaths.some((path) => collides(name, path))
    || foldedPaths.some((path) => collides(folded, path))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  exactPaths.push(name);
  foldedPaths.push(folded);
}

function validateManifest(manifest, manifestBytes) {
  exactKeys(manifest, MANIFEST_FIELDS);
  if (manifest.schema !== 'quantum-vault-private-representation-manifest/v3'
    || manifest.version !== 3
    || manifest.profile !== 'QV-PRIVATE-REPRESENTATION-v1'
    || typeof manifest.salt !== 'string'
    || !/^[0-9a-f]{64}$/.test(manifest.salt)
    || !Array.isArray(manifest.entries)
    || manifest.entries.length < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (manifest.entries.length > V3_QVRP_ENTRY_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (manifestBytes.byteLength > V3_QVRP_MANIFEST_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const exactPaths = [];
  const foldedPaths = [];
  let previousName = null;
  for (const entry of manifest.entries) {
    exactKeys(entry, ENTRY_FIELDS);
    if (!Number.isSafeInteger(entry.length) || entry.length < 0
      || BigInt(entry.length) > V3_QVRP_WIRE_MAXIMUM_BYTES) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    validatePath(entry.logicalName, exactPaths, foldedPaths);
    if (previousName !== null && entry.logicalName <= previousName) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    previousName = entry.logicalName;
    if (entry.mediaType !== null
      && (typeof entry.mediaType !== 'string'
        || entry.mediaType.length > 127
        || !MEDIA_TYPE.test(entry.mediaType))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    reference(entry.digest, 'representation-entry');
  }
}

function entryReference(bytes, digestProvider, signal) {
  checkV3M2Cancellation(signal);
  let digest;
  try {
    digest = digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
        Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
      signal,
    });
  } catch (error) { mapDigest(error); }
  checkV3M2Cancellation(signal);
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

function manifestReference(manifest, manifestBytes, digestProvider, signal) {
  let digest;
  try {
    digest = digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: manifest.profile }),
        Object.freeze({ id: 2, type: 'OCTETS', value: fromHex(manifest.salt) }),
        Object.freeze({ id: 3, type: 'CANONICAL_JCS', value: manifestBytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationManifestRef,
      signal,
    });
  } catch (error) { mapDigest(error); }
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationManifestRef,
  });
}

export function readExploratoryV3RepresentationManifest({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  let decoded;
  try {
    decoded = decodeV3CanonicalJson(bytes, {
      maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  return disabledV3M2Result({
    get canonicalBytes() { return Uint8Array.from(decoded.canonicalBytes); },
    manifest: decoded.value,
    reference: manifestReference(decoded.value, decoded.canonicalBytes, digestProvider, signal),
  });
}

function writeU64(view, offset, value) {
  view.setBigUint64(offset, BigInt(value), false);
}

function preflight(input) {
  if (input.byteLength > V3_QVRP_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (input.byteLength < V3_QVRP_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const manifestLength = view.getUint32(8, false);
  const entryCount = view.getUint32(12, false);
  const aggregate = view.getBigUint64(16, false);
  if (manifestLength > V3_QVRP_MANIFEST_MAXIMUM_BYTES
    || entryCount > V3_QVRP_ENTRY_MAXIMUM_COUNT
    || aggregate > V3_QVRP_WIRE_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (entryCount < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const declared = BigInt(V3_QVRP_HEADER_BYTES) + BigInt(manifestLength)
    + (8n * BigInt(entryCount)) + aggregate;
  if (declared > V3_QVRP_WIRE_MAXIMUM_BYTES
    || declared > BigInt(V3_QVRP_LOCAL_MAXIMUM_BYTES)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (declared !== BigInt(input.byteLength)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return { aggregate, entryCount, manifestLength, view };
}

export function readExploratoryV3Qvrp({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const input = Uint8Array.from(bytes);
  const header = preflight(input);
  if (!timingSafeEqual(input.subarray(0, 4), MAGIC)
    || header.view.getUint16(4, false) !== 1
    || header.view.getUint16(6, false) !== 0) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const manifestEnd = V3_QVRP_HEADER_BYTES + header.manifestLength;
  let decoded;
  try {
    decoded = decodeV3CanonicalJson(input.subarray(V3_QVRP_HEADER_BYTES, manifestEnd), {
      maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  if (decoded.value.entries.length !== header.entryCount) {
    input.fill(0);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const entries = [];
  try {
    let offset = manifestEnd;
    let aggregate = 0n;
    for (let index = 0; index < header.entryCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset > input.byteLength - 8) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const length = header.view.getBigUint64(offset, false);
      offset += 8;
      if (length !== BigInt(decoded.value.entries[index].length)
        || length > BigInt(input.byteLength - offset)) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const end = offset + Number(length);
      const entryBytes = input.slice(offset, end);
      entries.push(entryBytes);
      const computed = entryReference(entryBytes, digestProvider, signal);
      if (!compareV3TypedReferences(computed, decoded.value.entries[index].digest)) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
      aggregate += length;
      offset = end;
    }
    if (offset !== input.byteLength || aggregate !== header.aggregate) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    const representationReference = manifestReference(
      decoded.value, decoded.canonicalBytes, digestProvider, signal,
    );
    const snapshots = entries.map((entry) => Uint8Array.from(entry));
    const canonicalManifest = Uint8Array.from(decoded.canonicalBytes);
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(input); },
      get entries() { return snapshots.map((entry) => Uint8Array.from(entry)); },
      manifest: decoded.value,
      get manifestBytes() { return Uint8Array.from(canonicalManifest); },
      metrics: Object.freeze({
        aggregateEntryBytes: Number(header.aggregate),
        entryCount: header.entryCount,
        manifestBytes: header.manifestLength,
        streamBytes: input.byteLength,
      }),
      representationReference,
    });
  } catch (error) {
    input.fill(0);
    throw error;
  } finally {
    for (const entry of entries) entry.fill(0);
  }
}

export function writeExploratoryV3Qvrp({ digestProvider, entries, manifest, signal }) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(entries)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let manifestBytes;
  try { manifestBytes = canonicalizeJsonToBytes(manifest); } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
  validateManifest(manifest, manifestBytes);
  if (entries.length !== manifest.entries.length) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const snapshots = entries.map((entry) => Uint8Array.from(requireUnsharedBytes(entry)));
  let aggregate = 0;
  try {
    for (let index = 0; index < snapshots.length; index += 1) {
      checkV3M2Cancellation(signal);
      const entry = snapshots[index];
      if (entry.byteLength !== manifest.entries[index].length
        || !compareV3TypedReferences(
          entryReference(entry, digestProvider, signal), manifest.entries[index].digest,
        )) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      aggregate += entry.byteLength;
    }
  } catch (error) {
    for (const snapshot of snapshots) snapshot.fill(0);
    throw error;
  }
  const total = V3_QVRP_HEADER_BYTES + manifestBytes.byteLength + (8 * entries.length) + aggregate;
  if (!Number.isSafeInteger(total) || total > V3_QVRP_LOCAL_MAXIMUM_BYTES) {
    for (const snapshot of snapshots) snapshot.fill(0);
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const output = new Uint8Array(total);
  const view = new DataView(output.buffer);
  output.set(MAGIC);
  view.setUint16(4, 1, false);
  view.setUint16(6, 0, false);
  view.setUint32(8, manifestBytes.byteLength, false);
  view.setUint32(12, entries.length, false);
  writeU64(view, 16, aggregate);
  output.set(manifestBytes, V3_QVRP_HEADER_BYTES);
  let offset = V3_QVRP_HEADER_BYTES + manifestBytes.byteLength;
  for (const entry of snapshots) {
    writeU64(view, offset, entry.byteLength);
    offset += 8;
    output.set(entry, offset);
    offset += entry.byteLength;
    entry.fill(0);
  }
  return readExploratoryV3Qvrp({ bytes: output, digestProvider, signal });
}
