import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { encodeV3ReleaseEvidenceCarrier } from './lib/v3-release-evidence-carrier.mjs';
import {
  buildFixture,
  loadSchemas,
  materialize,
} from '../tests/core/v3-release-evidence-graph.test.mjs';

const OUTPUT_DIRECTORY = 'docs/schema/corpus/v3/release-evidence';

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function recordPath(record, kind) {
  const extension = kind === 'object' ? 'json' : 'bin';
  return `${kind === 'object' ? 'objects' : 'resources'}/${record.reference.objectType}-${record.reference.digestValue}.${extension}`;
}

export async function generateV3ReleaseEvidenceInstances({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  const schemas = await loadSchemas({ rootDir: resolvedRoot });
  schemas['carrier-manifest.schema.json'] = JSON.parse(await readFile(
    resolve(resolvedRoot, 'docs/schema/v3/release-evidence/carrier-manifest.schema.json'),
    'utf8',
  ));
  const input = materialize(buildFixture(schemas));
  const objectRecords = input.objectRecords.map((record) => ({
    ...record,
    mediaType: 'application/json',
    path: recordPath(record, 'object'),
  })).sort((left, right) => compareText(left.path, right.path));
  const resourceRecords = input.resourceRecords.map((record) => ({
    ...record,
    mediaType: 'application/octet-stream',
    path: recordPath(record, 'resource'),
  })).sort((left, right) => compareText(left.path, right.path));
  const carrier = encodeV3ReleaseEvidenceCarrier({
    objectRecords,
    resourceRecords,
    rootReference: input.rootReference,
    schemas,
  });
  const index = {
    adversarialCases: [
      { expectedCode: 'INVALID_RELEASE_CARRIER_MAGIC', id: 'bad-magic', mutation: 'flip-first-magic-byte' },
      { expectedCode: 'RELEASE_CARRIER_ENTRY_COUNT_MISMATCH', id: 'declared-entry-count-plus-one', mutation: 'increment-prefix-entry-count' },
      { expectedCode: 'BUILD_ARTIFACT_IDENTITY_MISMATCH', id: 'resource-byte-substitution', mutation: 'flip-final-payload-byte' },
      { expectedCode: 'TRUNCATED_RELEASE_CARRIER', id: 'truncated-payload', mutation: 'remove-final-byte' }
    ],
    format: 'quantum-vault-v3-release-evidence-instance-index/v1',
    positive: {
      carrierPath: `${OUTPUT_DIRECTORY}/positive.qvre`,
      carrierSha3_512: digest(carrier),
      expectedEntries: objectRecords.length + resourceRecords.length,
      expectedObjectRecords: objectRecords.length,
      expectedResourceRecords: resourceRecords.length,
      rootReference: input.rootReference,
    },
    status: 'proposed-disabled-synthetic-test-data-not-release-evidence',
  };
  const outputDirectory = resolve(resolvedRoot, OUTPUT_DIRECTORY);
  await mkdir(outputDirectory, { recursive: true });
  await Promise.all([
    writeFile(resolve(outputDirectory, 'index.json'), canonicalizeJsonToBytes(index)),
    writeFile(resolve(outputDirectory, 'positive.qvre'), carrier),
  ]);
  return { carrier, index };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  generateV3ReleaseEvidenceInstances().then(({ carrier, index }) => {
    console.log(`V3 release-evidence instances: generated ${index.positive.expectedEntries} entries in ${carrier.byteLength} bytes`);
  }).catch((error) => {
    console.error(`V3 release-evidence instance generation: FAIL: ${error?.stack || error}`);
    process.exit(1);
  });
}
