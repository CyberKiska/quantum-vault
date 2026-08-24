import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import {
  V3ReleaseEvidenceGraphError,
  v3ReleaseReferenceKey,
} from './lib/v3-release-evidence-graph.mjs';
import { verifyV3ReleaseEvidenceCarrier } from './lib/v3-release-evidence-carrier.mjs';

const INDEX_PATH = 'docs/schema/corpus/v3/release-evidence/index.json';
const CARRIER_PATH = 'docs/schema/corpus/v3/release-evidence/positive.qvre';
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const REQUIRED_ADVERSARIAL_CASES = Object.freeze([
  { expectedCode: 'INVALID_RELEASE_CARRIER_MAGIC', id: 'bad-magic', mutation: 'flip-first-magic-byte' },
  { expectedCode: 'RELEASE_CARRIER_ENTRY_COUNT_MISMATCH', id: 'declared-entry-count-plus-one', mutation: 'increment-prefix-entry-count' },
  { expectedCode: 'BUILD_ARTIFACT_IDENTITY_MISMATCH', id: 'resource-byte-substitution', mutation: 'flip-final-payload-byte' },
  { expectedCode: 'TRUNCATED_RELEASE_CARRIER', id: 'truncated-payload', mutation: 'remove-final-byte' },
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assertExactKeys(value, keys, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(), [...keys].sort()), `${label} has an invalid member set`);
}

function verifyInstanceIndex(index) {
  assertExactKeys(index, ['adversarialCases', 'format', 'positive', 'status'], 'release-evidence instance index');
  assert(index.format === 'quantum-vault-v3-release-evidence-instance-index/v1'
    && index.status === 'proposed-disabled-synthetic-test-data-not-release-evidence', 'release-evidence instance index identity/status mismatch');
  assertExactKeys(index.positive, [
    'carrierPath', 'carrierSha3_512', 'expectedEntries', 'expectedObjectRecords',
    'expectedResourceRecords', 'rootReference',
  ], 'release-evidence positive instance');
  assert(index.positive.carrierPath === CARRIER_PATH
    && SHA3_512_HEX.test(index.positive.carrierSha3_512)
    && index.positive.expectedEntries === 24
    && index.positive.expectedObjectRecords === 10
    && index.positive.expectedResourceRecords === 14,
  'release-evidence positive instance contract mismatch');
  assertExactKeys(index.positive.rootReference, ['digestAlgorithm', 'digestValue', 'objectType'], 'release-evidence positive root');
  assert(index.positive.rootReference.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1'
    && SHA3_512_HEX.test(index.positive.rootReference.digestValue)
    && index.positive.rootReference.objectType === 'release-evidence-snapshot',
  'release-evidence positive root contract mismatch');
  assert(sameJson(index.adversarialCases, REQUIRED_ADVERSARIAL_CASES), 'release-evidence adversarial case contract mismatch');
}

function mutateCarrier(bytes, mutation) {
  const copy = Buffer.from(bytes);
  if (mutation === 'flip-first-magic-byte') {
    copy[0] ^= 1;
    return copy;
  }
  if (mutation === 'increment-prefix-entry-count') {
    copy.writeUInt32BE(copy.readUInt32BE(12) + 1, 12);
    return copy;
  }
  if (mutation === 'flip-final-payload-byte') {
    copy[copy.byteLength - 1] ^= 1;
    return copy;
  }
  if (mutation === 'remove-final-byte') return copy.subarray(0, copy.byteLength - 1);
  throw new Error(`unsupported release-evidence adversarial mutation ${mutation}`);
}

export function verifyV3ReleaseEvidenceInstanceBundle({ carrierBytes, indexBytes, schemas }) {
  const index = parseJsonBytesStrict(indexBytes, { source: INDEX_PATH, maxBytes: 64 * 1024, maxDepth: 16 });
  verifyInstanceIndex(index);
  assert(digest(carrierBytes) === index.positive.carrierSha3_512, 'release-evidence positive carrier digest mismatch');
  const positive = verifyV3ReleaseEvidenceCarrier({ bytes: carrierBytes, schemas });
  assert(positive.entries === index.positive.expectedEntries, 'release-evidence positive entry count mismatch');
  assert(positive.graph.counts.objects === index.positive.expectedObjectRecords
    && positive.graph.counts.resources === index.positive.expectedResourceRecords, 'release-evidence positive object/resource counts mismatch');
  assert(positive.graph.rootKey === v3ReleaseReferenceKey(index.positive.rootReference), 'release-evidence positive root mismatch');
  assert(positive.graph.relationshipsValid === true, 'release-evidence positive graph relationships did not validate');
  const adversarialCodes = [];
  for (const testCase of index.adversarialCases) {
    let error = null;
    try {
      verifyV3ReleaseEvidenceCarrier({ bytes: mutateCarrier(carrierBytes, testCase.mutation), schemas });
    } catch (caught) {
      error = caught;
    }
    assert(error instanceof V3ReleaseEvidenceGraphError, `${testCase.id} did not fail with a normalized release-evidence error`);
    assert(error.code === testCase.expectedCode, `${testCase.id} expected ${testCase.expectedCode} but received ${error.code}`);
    adversarialCodes.push(error.code);
  }
  return {
    adversarialCases: adversarialCodes.length,
    carrierSha3_512: index.positive.carrierSha3_512,
    entries: positive.entries,
    graphBlockers: positive.graph.blockers.map((entry) => entry.code),
    status: 'verified-bundled-positive-adversarial-instance-contract',
  };
}

export async function verifyV3ReleaseEvidenceInstances({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  const evidenceDirectory = resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  const schemaNames = (await readdir(evidenceDirectory)).filter((name) => name.endsWith('.schema.json')).sort();
  const schemas = Object.fromEntries(await Promise.all(schemaNames.map(async (name) => [
    name,
    JSON.parse(await readFile(resolve(evidenceDirectory, name), 'utf8')),
  ])));
  const indexBytes = await readFile(resolve(resolvedRoot, INDEX_PATH));
  const index = JSON.parse(indexBytes);
  const carrierBytes = await readFile(resolve(resolvedRoot, index.positive.carrierPath));
  return verifyV3ReleaseEvidenceInstanceBundle({ carrierBytes, indexBytes, schemas });
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  verifyV3ReleaseEvidenceInstances().then((report) => {
    console.log(`V3 release-evidence instances: VALID PROPOSED-DISABLED (${report.entries} entries; ${report.adversarialCases} adversarial cases)`);
  }).catch((error) => {
    console.error(`V3 release-evidence instances: FAIL: ${error?.stack || error}`);
    process.exit(1);
  });
}
