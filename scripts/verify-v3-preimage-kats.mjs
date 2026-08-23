import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import { verifyV3PreimageKat } from './lib/v3-preimage-kat.mjs';
import {
  extractV3PreimageSource,
  loadV3PreimageSourceContract,
  summarizeV3PreimageSourceContract,
} from './lib/v3-preimage-source-extractor.mjs';
import { verifyAcceptedV3PreimageVectorRecord } from './verify-v3-registries.mjs';
import { verifyV3PreimageVectorIndex } from './verify-v3-corpus-manifest.mjs';

const INDEX_PATH = 'docs/schema/corpus/v3/preimages/index.json';
const PREIMAGE_REGISTRY_PATH = 'docs/schema/v3/registry/preimages.json';
const MAX_INDEX_BYTES = 256 * 1024;
const MAX_VECTOR_BYTES = 2 * 1024 * 1024;
const MAX_REGISTRY_BYTES = 1024 * 1024;
const WHOLE_HEX = /^(?:[0-9a-f]{2})*$/;
const EXPECTED_PACKAGE_OBJECT_TYPES = Object.freeze([
  'audit-scope',
  'implementation-manifest',
  'offline-input-archive',
  'provenance',
  'release-evidence-snapshot',
  'release-preservation-inventory',
  'reproduction',
  'sbom-envelope',
  'test-evidence',
  'vulnerability-snapshot',
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertExactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} has an invalid member set`);
}

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function sourceSchemaInventory(registry) {
  const records = [...registry.supportSchemas];
  for (const entry of registry.entries) {
    if (entry.source.kind === 'fixed-schema') {
      records.push({ bundlePath: entry.source.schemaBundlePath, sha3_512: entry.source.schemaSha3_512 });
    } else {
      records.push(...entry.source.schemas.map((schema) => ({
        bundlePath: schema.schemaBundlePath,
        sha3_512: schema.schemaSha3_512,
      })));
    }
  }
  const byPath = new Map();
  for (const record of records) {
    const previous = byPath.get(record.bundlePath);
    assert(previous == null || previous === record.sha3_512, `source schema has conflicting pins: ${record.bundlePath}`);
    byPath.set(record.bundlePath, record.sha3_512);
  }
  return [...byPath]
    .sort(([left], [right]) => compareText(left, right))
    .map(([bundlePath, sha3_512]) => ({ bundlePath, sha3_512 }));
}

async function readRepositoryFile(rootDir, path, maximumBytes) {
  return readBoundedV3ReviewFile(
    resolve(rootDir, path),
    maximumBytes,
    path,
    { rootDir },
  );
}

function parseCanonicalJson(bytes, path, maximumBytes, maximumDepth) {
  const value = parseJsonBytesStrict(bytes, {
    maxBytes: maximumBytes,
    maxDepth: maximumDepth,
    source: path,
  });
  assert(Buffer.from(canonicalizeJsonToBytes(value)).equals(Buffer.from(bytes)), `${path} must use exact RFC 8785 bytes`);
  return value;
}

function snapshotUnsharedBytes(bytes, label) {
  assert(bytes instanceof Uint8Array, `${label} must be bytes`);
  const shared = typeof SharedArrayBuffer === 'function'
    && bytes.buffer instanceof SharedArrayBuffer;
  assert(!shared, `${label} must not be backed by SharedArrayBuffer`);
  return Buffer.from(bytes);
}

function bytesFor(fileBytesByPath, path) {
  const bytes = fileBytesByPath instanceof Map
    ? fileBytesByPath.get(path)
    : fileBytesByPath?.[path];
  return snapshotUnsharedBytes(bytes, path);
}

export function verifyV3PreimageKatBundle({
  contract,
  fileBytesByPath,
  indexBytes,
  preimageRegistryBytes,
}) {
  const indexSnapshot = snapshotUnsharedBytes(indexBytes, INDEX_PATH);
  const registrySnapshot = snapshotUnsharedBytes(preimageRegistryBytes, PREIMAGE_REGISTRY_PATH);
  const index = parseCanonicalJson(indexSnapshot, INDEX_PATH, MAX_INDEX_BYTES, 32);
  const preimages = parseJsonBytesStrict(registrySnapshot, {
    maxBytes: MAX_REGISTRY_BYTES,
    maxDepth: 64,
    source: PREIMAGE_REGISTRY_PATH,
  });
  verifyV3PreimageVectorIndex(index);
  assert(index.coreRegistryPath === PREIMAGE_REGISTRY_PATH, 'preimage-vector index core-registry path mismatch');
  const contractSummary = summarizeV3PreimageSourceContract(contract);
  assert(index.sourceContract.registryTransitionSha3_512 === contractSummary.sourceRegistryTransitionSha3_512, 'preimage-vector index source-registry transition pin mismatch');
  assert(sameJson(index.sourceContract.schemas, sourceSchemaInventory(contract.registry)), 'preimage-vector index does not inventory the exact source-contract schema set');
  const packageEntry = contract.entriesById.get('packageObjectId');
  assert(packageEntry?.source?.kind === 'object-type-dispatch', 'packageObjectId source contract is not an object-type dispatch');
  assert(sameJson(packageEntry.source.schemas.map((entry) => entry.objectType), EXPECTED_PACKAGE_OBJECT_TYPES), 'packageObjectId source contract must contain exactly the ten registered release-evidence object types');
  const coreById = new Map(preimages.entries.map((entry) => [entry.id, entry]));
  const expectedIds = [...contract.entriesById.keys()];
  assert(sameJson(index.vectors.map((entry) => entry.preimageId), expectedIds), 'preimage-vector index differs from the exact extractable source set');

  for (const record of index.vectors) {
    const katBytes = bytesFor(fileBytesByPath, record.katPath);
    const sourceVectorBytes = bytesFor(fileBytesByPath, record.sourcePath);
    assert(katBytes.byteLength <= MAX_VECTOR_BYTES, `preimage KAT exceeds ${MAX_VECTOR_BYTES} bytes: ${record.katPath}`);
    assert(sourceVectorBytes.byteLength <= MAX_VECTOR_BYTES, `preimage source instance exceeds ${MAX_VECTOR_BYTES} bytes: ${record.sourcePath}`);
    assert(digest(katBytes) === record.katSha3_512, `preimage KAT digest mismatch: ${record.katPath}`);
    assert(digest(sourceVectorBytes) === record.sourceSha3_512, `preimage source-instance digest mismatch: ${record.sourcePath}`);
    const kat = parseCanonicalJson(katBytes, record.katPath, MAX_VECTOR_BYTES, 64);
    const sourceVector = parseCanonicalJson(sourceVectorBytes, record.sourcePath, MAX_VECTOR_BYTES, 128);
    assertExactKeys(sourceVector, ['artifactBytesHex', 'format', 'preimageId', 'source', 'sourceContract'], `preimage source instance ${record.preimageId}`);
    assert(sourceVector.format === 'quantum-vault-v3-preimage-source-instance/v1', `preimage source instance ${record.preimageId} format mismatch`);
    assert(sourceVector.preimageId === record.preimageId, `preimage source instance ${record.preimageId} identity mismatch`);
    assert(sourceVector.source && typeof sourceVector.source === 'object' && !Array.isArray(sourceVector.source), `preimage source instance ${record.preimageId} source must be an object`);
    assertExactKeys(sourceVector.sourceContract, ['bundlePath', 'entrySha3_512', 'format', 'preimageId'], `preimage source instance ${record.preimageId}.sourceContract`);
    assert(sourceVector.sourceContract.bundlePath === index.sourceContract.registryPath, `preimage source instance ${record.preimageId} source-contract path mismatch`);
    assert(sourceVector.sourceContract.format === index.sourceContract.format, `preimage source instance ${record.preimageId} source-contract format mismatch`);
    assert(sourceVector.sourceContract.preimageId === record.preimageId, `preimage source instance ${record.preimageId} source-contract ID mismatch`);
    const sourceContractEntry = contract.entriesById.get(record.preimageId);
    const sourceContractEntrySha3_512 = digest(canonicalizeJsonToBytes(sourceContractEntry));
    assert(sourceVector.sourceContract.entrySha3_512 === sourceContractEntrySha3_512, `preimage source instance ${record.preimageId} source-contract entry digest mismatch`);
    assert(record.sourceContractEntrySha3_512 === sourceContractEntrySha3_512, `preimage-vector index ${record.preimageId} source-contract entry digest mismatch`);
    assert(sourceVector.artifactBytesHex === null
      || (typeof sourceVector.artifactBytesHex === 'string' && WHOLE_HEX.test(sourceVector.artifactBytesHex)), `preimage source instance ${record.preimageId} artifact encoding is invalid`);

    const sourceBytes = canonicalizeJsonToBytes(sourceVector.source);
    const extracted = extractV3PreimageSource({
      artifactBytes: sourceVector.artifactBytesHex === null
        ? undefined
        : Buffer.from(sourceVector.artifactBytesHex, 'hex'),
      contract,
      preimageId: record.preimageId,
      sourceBytes,
    });
    assert(kat.preimageId === record.preimageId, `preimage KAT ${record.preimageId} identity mismatch`);
    assert(sameJson(kat.fields, extracted.fields), `preimage KAT ${record.preimageId} fields differ from source extraction`);
    assert(kat.expectedFrameHex === extracted.frameBytes.toString('hex'), `preimage KAT ${record.preimageId} frame differs from source extraction`);
    assert(kat.expectedDigestValue === extracted.digestValue, `preimage KAT ${record.preimageId} digest differs from source extraction`);
    assert(record.expectedDigestValue === extracted.digestValue, `preimage-vector index ${record.preimageId} digest differs from source extraction`);
    if (record.preimageId === 'packageObjectId') {
      const matches = packageEntry.source.schemas.filter((entry) => entry.objectType === sourceVector.source.objectType);
      assert(matches.length === 1, 'packageObjectId KAT source must select exactly one dispatch branch');
      assert(extracted.sourceSchemaBundlePath === matches[0].schemaBundlePath, 'packageObjectId KAT extraction selected the wrong schema branch');
    }

    const core = coreById.get(record.preimageId);
    assert(core, `preimage KAT ${record.preimageId} is absent from the core registry`);
    assert(sameJson(core.sourceContract, {
      bundlePath: index.sourceContract.registryPath,
      entrySha3_512: sourceContractEntrySha3_512,
      format: index.sourceContract.format,
      preimageId: record.preimageId,
    }), `core preimage ${record.preimageId} source-contract binding mismatch`);
    assert(sameJson(
      core.fields.map((field) => ({ id: field.id, source: field.source, type: field.type })),
      sourceContractEntry.fields.map((field) => ({ id: field.id, source: field.source, type: field.type })),
    ), `core preimage ${record.preimageId} fields differ from the source-contract entry`);
    verifyAcceptedV3PreimageVectorRecord(core);
    assert(core.conformanceVector.bundlePath === record.katPath, `core preimage ${record.preimageId} KAT path differs from the vector index`);
    assert(core.conformanceVector.bundleSha3_512 === record.katSha3_512, `core preimage ${record.preimageId} KAT digest differs from the vector index`);
    assert(core.conformanceVector.expectedDigestValue === record.expectedDigestValue, `core preimage ${record.preimageId} expected digest differs from the vector index`);
    verifyV3PreimageKat({ entry: core, vectorBytes: katBytes });
  }

  return {
    extractablePreimages: expectedIds,
    residualPreimages: [...contract.residualsById.keys()],
    status: 'verified-proposed-disabled-source-derived-kats',
    vectors: index.vectors.length,
  };
}

export async function verifyV3PreimageKats({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  const [contract, indexBytes, preimageRegistryBytes] = await Promise.all([
    loadV3PreimageSourceContract({ rootDir: resolvedRoot }),
    readRepositoryFile(resolvedRoot, INDEX_PATH, MAX_INDEX_BYTES),
    readRepositoryFile(resolvedRoot, PREIMAGE_REGISTRY_PATH, MAX_REGISTRY_BYTES),
  ]);
  const index = parseCanonicalJson(indexBytes, INDEX_PATH, MAX_INDEX_BYTES, 32);
  verifyV3PreimageVectorIndex(index);
  const fileBytesByPath = new Map();
  await Promise.all(index.vectors.flatMap((record) => [record.katPath, record.sourcePath].map(async (path) => {
    fileBytesByPath.set(path, await readRepositoryFile(resolvedRoot, path, MAX_VECTOR_BYTES));
  })));
  return verifyV3PreimageKatBundle({
    contract,
    fileBytesByPath,
    indexBytes,
    preimageRegistryBytes,
  });
}

async function main() {
  const report = await verifyV3PreimageKats();
  console.log(`V3 preimage KATs: VALID PROPOSED-DISABLED GROUNDWORK (${report.vectors} source-derived vectors; ${report.residualPreimages.length} residual preimages remain blocked)`);
}

const isMain = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((error) => {
    console.error(`V3 preimage KATs: FAIL: ${error.message}`);
    process.exit(1);
  });
}
