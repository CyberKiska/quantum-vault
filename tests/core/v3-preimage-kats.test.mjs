import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { loadV3PreimageSourceContract } from '../../scripts/lib/v3-preimage-source-extractor.mjs';
import {
  verifyV3PreimageKatBundle,
  verifyV3PreimageKats,
} from '../../scripts/verify-v3-preimage-kats.mjs';

const INDEX_PATH = 'docs/schema/corpus/v3/preimages/index.json';
const CORE_PATH = 'docs/schema/v3/registry/preimages.json';
const EXPECTED_EXTRACTABLE = [
  'buildArtifactId',
  'ceremonyResultId',
  'closureCommitment',
  'cohortId',
  'envelopeId',
  'fragmentCommitment',
  'merkleLeafHash',
  'merkleNodeHash',
  'merkleRoot',
  'packageObjectId',
  'packageSnapshotId',
  'participantSetId',
  'payloadId',
  'publicDescriptionRef',
  'publicKeyRef',
  'recoveryRouteId',
  'representationEntryId',
  'representationManifestRef',
  'shareCommitment',
  'signatureRequestMatchingDigest',
  'stateId',
];
const EXPECTED_RESIDUALS = [];

let contract;
let coreBytes;
let coreRegistry;
let index;
let indexBytes;
let vectorBytesByPath;

function digest(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function cloneBundle() {
  return {
    core: structuredClone(coreRegistry),
    files: new Map([...vectorBytesByPath].map(([path, bytes]) => [path, Buffer.from(bytes)])),
    manifest: structuredClone(index),
  };
}

function verifyBundle(bundle) {
  return verifyV3PreimageKatBundle({
    contract,
    fileBytesByPath: bundle.files,
    indexBytes: canonicalizeJsonToBytes(bundle.manifest),
    preimageRegistryBytes: canonicalizeJsonToBytes(bundle.core),
  });
}

function replaceSourceVector(bundle, preimageId, mutate) {
  const record = bundle.manifest.vectors.find((entry) => entry.preimageId === preimageId);
  const source = JSON.parse(bundle.files.get(record.sourcePath));
  mutate(source);
  const bytes = canonicalizeJsonToBytes(source);
  bundle.files.set(record.sourcePath, bytes);
  record.sourceSha3_512 = digest(bytes);
}

test.before(async () => {
  contract = await loadV3PreimageSourceContract();
  [indexBytes, coreBytes] = await Promise.all([readFile(INDEX_PATH), readFile(CORE_PATH)]);
  index = JSON.parse(indexBytes);
  coreRegistry = JSON.parse(coreBytes);
  vectorBytesByPath = new Map();
  await Promise.all(index.vectors.flatMap((record) => [record.katPath, record.sourcePath].map(async (path) => {
    vectorBytesByPath.set(path, await readFile(path));
  })));
});

test('all twenty-one source-derived KATs bind source, exact frame, and SHA3-512 without enabling a format', async () => {
  const report = await verifyV3PreimageKats();
  assert.equal(report.status, 'verified-proposed-disabled-source-derived-kats');
  assert.deepEqual(report.extractablePreimages, EXPECTED_EXTRACTABLE);
  assert.deepEqual(report.residualPreimages, EXPECTED_RESIDUALS);
  assert.equal(report.vectors, 21);

  for (const id of EXPECTED_EXTRACTABLE) {
    const entry = coreRegistry.entries.find((candidate) => candidate.id === id);
    assert.equal(entry.eligibility, 'proposed-disabled');
    assert.ok(entry.sourceContract);
    assert.ok(entry.conformanceVector);
    assert.ok(entry.fields.every((field) => field.encoding && field.source));
  }
  for (const id of EXPECTED_RESIDUALS) {
    const entry = coreRegistry.entries.find((candidate) => candidate.id === id);
    assert.equal(entry.eligibility, 'proposed-disabled');
    assert.equal(entry.fields, null);
    assert.equal(entry.sourceContract, undefined);
    assert.equal(entry.conformanceVector, undefined);
  }
});

test('source substitution cannot be concealed by refreshing only its corpus digest', () => {
  const bundle = cloneBundle();
  replaceSourceVector(bundle, 'merkleNodeHash', (sourceVector) => {
    [sourceVector.source.leftChildHash, sourceVector.source.rightChildHash]
      = [sourceVector.source.rightChildHash, sourceVector.source.leftChildHash];
  });
  assert.throws(
    () => verifyBundle(bundle),
    /fields differ from source extraction/,
  );
});

test('source-contract entry and core-field aliases fail the three-way join', () => {
  const sourceAlias = cloneBundle();
  replaceSourceVector(sourceAlias, 'stateId', (sourceVector) => {
    sourceVector.sourceContract.entrySha3_512 = '0'.repeat(128);
  });
  assert.throws(
    () => verifyBundle(sourceAlias),
    /source-contract entry digest mismatch/,
  );

  const coreAlias = cloneBundle();
  const entry = coreAlias.core.entries.find((candidate) => candidate.id === 'merkleNodeHash');
  entry.fields[1].source.member = 'rightChildHash';
  assert.throws(
    () => verifyBundle(coreAlias),
    /fields differ from the source-contract entry/,
  );
});

test('a recomputed KAT file digest cannot conceal a changed expected frame', () => {
  const bundle = cloneBundle();
  const record = bundle.manifest.vectors.find((entry) => entry.preimageId === 'merkleRoot');
  const kat = JSON.parse(bundle.files.get(record.katPath));
  kat.expectedFrameHex = `${kat.expectedFrameHex.slice(0, -2)}00`;
  const bytes = canonicalizeJsonToBytes(kat);
  bundle.files.set(record.katPath, bytes);
  record.katSha3_512 = digest(bytes);
  bundle.core.entries.find((entry) => entry.id === 'merkleRoot')
    .conformanceVector.bundleSha3_512 = record.katSha3_512;
  assert.throws(
    () => verifyBundle(bundle),
    /frame differs from source extraction/,
  );
});

test('KAT verification rejects SharedArrayBuffer-backed bundle bytes before hashing', () => {
  const bundle = cloneBundle();
  const record = bundle.manifest.vectors[0];
  const original = bundle.files.get(record.katPath);
  const shared = new Uint8Array(new SharedArrayBuffer(original.byteLength));
  shared.set(original);
  bundle.files.set(record.katPath, shared);
  assert.throws(
    () => verifyBundle(bundle),
    /must not be backed by SharedArrayBuffer/,
  );
});
