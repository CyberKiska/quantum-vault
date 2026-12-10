import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { V3_PROVIDER_PUBLIC_TEST_VECTORS } from '../src/core/crypto/v3/providers/public-test-vectors.js';
import { parseJsonBytesStrict, readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const REQUIRED_LANES = ['positive', 'boundary', 'negative'];
const REQUIRED_CRITICAL_COVERAGE = [
  'browser-execution',
  'capsule-receipt-snapshot-join',
  'cohort-frame',
  'cohort-one-field-substitution',
  'cohort-route-join',
  'continuity-descendant-cycle',
  'local-report-distinction',
  'package-cycle',
  'package-field-substitution',
  'package-objectbag-substitution',
  'provider-audit-qualification',
  'route-receipt-snapshot-join',
  'signature-purpose-context-eligibility',
  'slot-acceptance-key-signer',
  'state-frame',
];
const PREIMAGE_VECTOR_INDEX_PATH = 'docs/schema/corpus/v3/preimages/index.json';
const COMPOSITION_KAT_PATH = 'docs/schema/corpus/v3/crypto-suite/composition.kat.json';
const KEY_OBJECT_KAT_PATH = 'docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json';
const PROVIDER_KAT_PATH = 'docs/schema/corpus/v3/providers/public-kats.json';
const FORMAT_DECODER_CORPUS_PATH = 'docs/schema/corpus/v3/vectors/format-decoder.json';
const MERKLE_CORPUS_PATH = 'docs/schema/corpus/v3/vectors/merkle/cohort-merkle.json';
const M2_MATHEMATICS_KAT_PATH = 'docs/schema/corpus/v3/m2/mathematics.kat.json';
const M2_LOCAL_SPOOL_CONTEXT_KAT_PATH = 'docs/schema/corpus/v3/m2/local-spool-contexts.kat.json';
const M2_PROVIDER_PREFLIGHT_KAT_PATH = 'docs/schema/corpus/v3/m2/provider-preflight.kat.json';
const M2_SEALED_CONTEXT_KAT_PATH = 'docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json';
const M2_CREATION_KAT_PATH = 'docs/schema/corpus/v3/m2/creation/kits.kat.json';
const M2_BINARY_CORPORA = Object.freeze([
  {
    count: 35,
    format: 'quantum-vault-v31-inventory-corpus/v1',
    member: 'inventoryCorpus',
    path: 'docs/schema/corpus/v3/m2/inventory/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 18,
    format: 'quantum-vault-v31-personal-reshare-corpus/v1',
    member: 'personalReshareCorpus',
    path: 'docs/schema/corpus/v3/m2/personal-reshare/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 15,
    format: 'quantum-vault-v31-multi-entry-corpus/v1',
    member: 'multiEntryCorpus',
    path: 'docs/schema/corpus/v3/m2/multi-entry/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 15,
    format: 'quantum-vault-v31-personal-threshold-corpus/v1',
    member: 'personalThresholdCorpus',
    path: 'docs/schema/corpus/v3/m2/personal-threshold/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 8,
    format: 'quantum-vault-v31-deep-archive-corpus/v1',
    member: 'deepArchiveCorpus',
    path: 'docs/schema/corpus/v3/m2/deep-archive/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 22,
    format: 'quantum-vault-v3-m2-recovery-intent/v1',
    member: 'm2RecoveryIntentCorpus',
    path: 'docs/schema/corpus/v3/m2/recovery-intent/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 4,
    format: 'quantum-vault-v3-qenc-record-kat/v1',
    member: 'm2QencRecordCorpus',
    path: 'docs/schema/corpus/v3/m2/qenc-records/index.json',
    status: 'proposed-disabled-reference-vectors-not-independent-evidence',
  },
  {
    count: 8,
    format: 'quantum-vault-v3-m2-qvcl-graph/v1',
    member: 'm2QvclGraphCorpus',
    path: 'docs/schema/corpus/v3/m2/qvcl-graph/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 3,
    format: 'quantum-vault-v3-m2-qvic-ordered-joins/v1',
    member: 'm2QvicJoinCorpus',
    path: 'docs/schema/corpus/v3/m2/qvic-joins/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 5,
    format: 'quantum-vault-v3-m2-qvcs-open/v1',
    member: 'm2QvcsOpenCorpus',
    path: 'docs/schema/corpus/v3/m2/qvcs-open/index.json',
    status: 'exploratory-disabled',
  },
  {
    count: 3,
    format: 'quantum-vault-v3-m2-sealed-recovery/v1',
    member: 'm2SealedRecoveryCorpus',
    nestedCapsules: true,
    path: 'docs/schema/corpus/v3/m2/sealed-recovery/index.json',
    status: 'exploratory-disabled',
    vectorCount: 1,
  },
  {
    count: 21,
    format: 'quantum-vault-v3-m2-recovery-pipeline/v1',
    member: 'm2RecoveryPipelineCorpus',
    nestedCapsules: true,
    path: 'docs/schema/corpus/v3/m2/recovery-pipeline/index.json',
    status: 'exploratory-disabled',
    vectorCount: 9,
  },
  {
    count: 18,
    format: 'quantum-vault-v3-m2-structural-readers/v1',
    member: 'm2StructuralReaderCorpus',
    path: 'docs/schema/corpus/v3/m2/structural-readers/index.json',
    status: 'exploratory-disabled',
  },
]);
const QSIG_CORPUS_PATH = 'docs/schema/corpus/v3/vectors/qsig/ml-dsa-87-node-24.20.0.json';
const QSIG_SLH_DSA_CORPUS_PATH = 'docs/schema/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json';
const RELEASE_EVIDENCE_INSTANCE_INDEX_PATH = 'docs/schema/corpus/v3/release-evidence/index.json';
const RELEASE_EVIDENCE_POSITIVE_CARRIER_PATH = 'docs/schema/corpus/v3/release-evidence/positive.qvre';
const PREIMAGE_VECTOR_PATH = /^docs\/schema\/corpus\/v3\/preimages\/[A-Za-z0-9._-]+\.(?:kat|source)\.json$/;
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const REQUIRED_PROVIDER_NEGATIVE_CASE_IDS = Object.freeze([
  'aes-gcm-altered-tag',
  'aes-gcm-key-geometry',
  'aes-kw-altered-integrity',
  'aes-kw-kek-geometry',
  'kmac-outputlength-256-as-bytes',
  'kmac-outputlength-32-as-bits',
  'kmac-outputlength-64-as-bytes',
  'kmac-outputlength-8-as-bits',
  'ml-kem-same-length-ciphertext-mismatch',
  'ml-kem-seed-expand-63-byte-seed',
  'ml-kem-seed-expand-output-geometry',
  'node-outputlength-byte-era',
  'node-runtime-version-mismatch',
  'provider-operational-failure',
  'random-bytes-one-over-limit',
  'selftest-cancellation',
]);
const REQUIRED_LIVE_HANDLERS = Object.freeze([
  {
    id: 'crypto-suite-composition',
    manifestMember: 'compositionKat',
    path: COMPOSITION_KAT_PATH,
    resultLanes: ['exact-byte-match', 'exact-identity-match'],
  },
  {
    id: 'format-decoder',
    manifestMember: 'formatDecoderCorpus',
    path: FORMAT_DECODER_CORPUS_PATH,
    resultLanes: ['accept', 'normalized-rejection'],
  },
  {
    id: 'merkle',
    manifestMember: 'merkleCorpus',
    path: MERKLE_CORPUS_PATH,
    resultLanes: ['exact-root', 'exact-proof', 'normalized-rejection'],
  },
  {
    id: 'm2-qenc-records',
    manifestMember: 'm2QencRecordCorpus',
    path: 'docs/schema/corpus/v3/m2/qenc-records/index.json',
    resultLanes: ['exact-frame', 'exact-record-aad', 'authenticated-rejection-no-plaintext'],
  },
  {
    id: 'm2-qvcl-graph',
    manifestMember: 'm2QvclGraphCorpus',
    path: 'docs/schema/corpus/v3/m2/qvcl-graph/index.json',
    resultLanes: ['exact-identity', 'closed-graph', 'normalized-rejection'],
  },
  {
    id: 'm2-qvic-joins',
    manifestMember: 'm2QvicJoinCorpus',
    path: 'docs/schema/corpus/v3/m2/qvic-joins/index.json',
    resultLanes: ['ordered-join', 'exact-merkle', 'normalized-rejection-no-plaintext'],
  },
  {
    id: 'm2-qvcs-open',
    manifestMember: 'm2QvcsOpenCorpus',
    path: 'docs/schema/corpus/v3/m2/qvcs-open/index.json',
    resultLanes: ['exact-open', 'fixed-candidate-work', 'normalized-rejection-no-inner-release'],
  },
  {
    id: 'm2-sealed-recovery',
    manifestMember: 'm2SealedRecoveryCorpus',
    path: 'docs/schema/corpus/v3/m2/sealed-recovery/index.json',
    resultLanes: ['exact-open', 'sealed-to-stage-11', 'authenticated-release'],
  },
  {
    id: 'm2-recovery-pipeline',
    manifestMember: 'm2RecoveryPipelineCorpus',
    path: 'docs/schema/corpus/v3/m2/recovery-pipeline/index.json',
    resultLanes: [
      'exact-stage-11-order',
      'threshold-and-loss',
      'authenticated-release',
      'normalized-rejection-no-plaintext',
    ],
  },
  {
    id: 'm2-structural-readers',
    manifestMember: 'm2StructuralReaderCorpus',
    path: 'docs/schema/corpus/v3/m2/structural-readers/index.json',
    resultLanes: ['accept', 'boundary-rejection', 'normalized-rejection', 'exact-eof'],
  },
  {
    id: 'ml-kem-key-object',
    manifestMember: 'keyObjectKat',
    path: KEY_OBJECT_KAT_PATH,
    resultLanes: ['exact-key-encoding', 'exact-identity-match', 'pairwise-consistency'],
  },
  {
    id: 'preimage-identities',
    manifestMember: 'preimageVectorIndexPath',
    path: PREIMAGE_VECTOR_INDEX_PATH,
    resultLanes: ['exact-preimage-bytes', 'exact-identity-match'],
  },
  {
    id: 'provider-public-kats',
    manifestMember: 'providerKat',
    path: PROVIDER_KAT_PATH,
    resultLanes: ['exact-public-kat', 'fail-closed-runtime-selection'],
  },
  {
    id: 'qsig',
    manifestMember: 'qsigCorpus',
    path: QSIG_CORPUS_PATH,
    resultLanes: [
      'exact-carrier',
      'exact-request-match',
      'normalized-rejection',
      'valid-signature-not-authority',
    ],
  },
  {
    id: 'release-evidence-instances',
    manifestMember: 'releaseEvidenceInstances',
    path: RELEASE_EVIDENCE_INSTANCE_INDEX_PATH,
    resultLanes: ['exact-graph', 'normalized-rejection'],
  },
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function sourceRegistrySchemaInventory(registry) {
  const records = [...(registry.supportSchemas || [])];
  for (const entry of registry.entries || []) {
    if (entry?.source?.kind === 'fixed-schema') {
      records.push({ bundlePath: entry.source.schemaBundlePath, sha3_512: entry.source.schemaSha3_512 });
    } else {
      records.push(...(entry?.source?.schemas || []).map((schema) => ({
        bundlePath: schema.schemaBundlePath,
        sha3_512: schema.schemaSha3_512,
      })));
    }
  }
  const byPath = new Map();
  for (const record of records) {
    assert(record && typeof record.bundlePath === 'string' && SHA3_512_HEX.test(record.sha3_512), 'v3 preimage source registry has an invalid schema record');
    const previous = byPath.get(record.bundlePath);
    assert(previous == null || previous === record.sha3_512, `v3 preimage source registry has conflicting schema pins: ${record.bundlePath}`);
    byPath.set(record.bundlePath, record.sha3_512);
  }
  return [...byPath]
    .sort(([left], [right]) => compareText(left, right))
    .map(([bundlePath, sha3_512]) => ({ bundlePath, sha3_512 }));
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export function extractReviewInvariantIds(markdown) {
  const rowIds = [...markdown.matchAll(/^\|\s*`(INV-[A-Z]+(?:-[A-Z]+)*-\d{3})`\s*\|/gm)]
    .map((match) => match[1]);
  assert(rowIds.length > 0, 'review brief contains no invariant ledger rows');
  const duplicates = [...new Set(rowIds.filter((id, index) => rowIds.indexOf(id) !== index))].sort(compareText);
  assert(duplicates.length === 0, `review brief contains duplicate invariant ledger IDs: ${duplicates.join(',')}`);
  return rowIds.sort(compareText);
}

async function listRelativeFiles(directory, root = directory) {
  const files = [];
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries.sort((left, right) => compareText(left.name, right.name))) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await listRelativeFiles(path, root));
    else if (entry.isFile()) files.push(relative(root, path));
  }
  return files;
}

export function verifyV3CorpusManifest(index, reviewInvariantIds) {
  assert(index.format === 'quantum-vault-v3-corpus-index/v1', 'v3 corpus manifest format mismatch');
  assert(index.status === 'partial-proposed-disabled-vectors', 'v3 corpus manifest must identify partial proposed-disabled vector groundwork');
  assert(index.preimageVectorIndexPath === PREIMAGE_VECTOR_INDEX_PATH, 'v3 corpus manifest preimage-vector index path mismatch');
  assert(index.compositionKat && sameJson(Object.keys(index.compositionKat).sort(compareText), ['format', 'path', 'sha3_512', 'status']), 'v3 corpus composition KAT record has an invalid member set');
  assert(index.compositionKat.format === 'quantum-vault-v3-crypto-suite-composition-kat/v1'
    && index.compositionKat.path === COMPOSITION_KAT_PATH
    && SHA3_512_HEX.test(index.compositionKat.sha3_512)
    && index.compositionKat.status === 'proposed-disabled-public-test-data',
  'v3 corpus composition KAT record mismatch');
  assert(index.keyObjectKat && sameJson(Object.keys(index.keyObjectKat).sort(compareText), ['format', 'path', 'sha3_512', 'status']), 'v3 corpus key-object KAT record has an invalid member set');
  assert(index.keyObjectKat.format === 'quantum-vault-v3-ml-kem-1024-key-kat/v1'
    && index.keyObjectKat.path === KEY_OBJECT_KAT_PATH
    && SHA3_512_HEX.test(index.keyObjectKat.sha3_512)
    && index.keyObjectKat.status === 'proposed-disabled-public-test-data',
  'v3 corpus key-object KAT record mismatch');
  assert(index.providerKat && sameJson(Object.keys(index.providerKat).sort(compareText), ['format', 'path', 'sha3_512', 'status']), 'v3 corpus provider KAT record has an invalid member set');
  assert(index.providerKat.format === 'quantum-vault-v3-provider-public-kat-corpus/v1'
    && index.providerKat.path === PROVIDER_KAT_PATH
    && SHA3_512_HEX.test(index.providerKat.sha3_512)
    && index.providerKat.status === 'proposed-disabled-public-test-data',
  'v3 corpus provider KAT record mismatch');
  assert(index.formatDecoderCorpus && sameJson(
    Object.keys(index.formatDecoderCorpus).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 format-decoder corpus record has an invalid member set');
  assert(index.formatDecoderCorpus.format === 'quantum-vault-v3-format-decoder-corpus/v1'
    && index.formatDecoderCorpus.path === FORMAT_DECODER_CORPUS_PATH
    && SHA3_512_HEX.test(index.formatDecoderCorpus.sha3_512)
    && index.formatDecoderCorpus.status === 'proposed-disabled-public-test-data',
  'v3 format-decoder corpus record mismatch');
  assert(index.merkleCorpus && sameJson(
    Object.keys(index.merkleCorpus).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 Merkle corpus record has an invalid member set');
  assert(index.merkleCorpus.format === 'quantum-vault-v3-cohort-merkle-corpus/v1'
    && index.merkleCorpus.path === MERKLE_CORPUS_PATH
    && SHA3_512_HEX.test(index.merkleCorpus.sha3_512)
    && index.merkleCorpus.status === 'proposed-disabled-public-test-data',
  'v3 Merkle corpus record mismatch');
  assert(index.m2MathematicsKat && sameJson(
    Object.keys(index.m2MathematicsKat).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 M2 mathematics KAT record has an invalid member set');
  assert(index.m2MathematicsKat.format === 'quantum-vault-v3-m2-mathematics-kat/v1'
    && index.m2MathematicsKat.path === M2_MATHEMATICS_KAT_PATH
    && SHA3_512_HEX.test(index.m2MathematicsKat.sha3_512)
    && index.m2MathematicsKat.status === 'proposed-disabled-reference-vectors-not-independent-evidence',
  'v3 M2 mathematics KAT record mismatch');
  assert(index.m2CreationKat && sameJson(
    Object.keys(index.m2CreationKat).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 M2 creation KAT record has an invalid member set');
  assert(index.m2CreationKat.format === 'quantum-vault-v31-creation-kat/v1'
    && index.m2CreationKat.path === M2_CREATION_KAT_PATH
    && SHA3_512_HEX.test(index.m2CreationKat.sha3_512)
    && index.m2CreationKat.status === 'exploratory-disabled',
  'v3 M2 creation KAT record mismatch');
  assert(index.m2LocalSpoolContextKat && sameJson(
    Object.keys(index.m2LocalSpoolContextKat).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 M2 local-spool context KAT record has an invalid member set');
  assert(index.m2LocalSpoolContextKat.format === 'quantum-vault-v3-m2-local-spool-context-kat/v1'
    && index.m2LocalSpoolContextKat.path === M2_LOCAL_SPOOL_CONTEXT_KAT_PATH
    && SHA3_512_HEX.test(index.m2LocalSpoolContextKat.sha3_512)
    && index.m2LocalSpoolContextKat.status === 'proposed-disabled-public-test-constants-not-independent-evidence',
  'v3 M2 local-spool context KAT record mismatch');
  assert(index.m2ProviderPreflightKat && sameJson(
    Object.keys(index.m2ProviderPreflightKat).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 M2 provider-preflight KAT record has an invalid member set');
  assert(index.m2ProviderPreflightKat.format === 'quantum-vault-v3-m2-provider-preflight-kat/v1'
    && index.m2ProviderPreflightKat.path === M2_PROVIDER_PREFLIGHT_KAT_PATH
    && SHA3_512_HEX.test(index.m2ProviderPreflightKat.sha3_512)
    && index.m2ProviderPreflightKat.status === 'exploratory-disabled-public-test-data',
  'v3 M2 provider-preflight KAT record mismatch');
  assert(index.m2SealedCarrierContextKat && sameJson(
    Object.keys(index.m2SealedCarrierContextKat).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 M2 sealed-carrier context KAT record has an invalid member set');
  assert(index.m2SealedCarrierContextKat.format === 'quantum-vault-v3-m2-sealed-carrier-context-kat/v1'
    && index.m2SealedCarrierContextKat.path === M2_SEALED_CONTEXT_KAT_PATH
    && SHA3_512_HEX.test(index.m2SealedCarrierContextKat.sha3_512)
    && index.m2SealedCarrierContextKat.status === 'proposed-disabled-reference-vectors-not-independent-evidence',
  'v3 M2 sealed-carrier context KAT record mismatch');
  for (const declaration of M2_BINARY_CORPORA) {
    const record = index[declaration.member];
    assert(record && sameJson(
      Object.keys(record).sort(compareText),
      ['format', 'path', 'sha3_512', 'status'],
    ), `v3 ${declaration.member} record has an invalid member set`);
    assert(record.format === declaration.format
      && record.path === declaration.path
      && SHA3_512_HEX.test(record.sha3_512)
      && record.status === declaration.status,
    `v3 ${declaration.member} record mismatch`);
  }
  assert(index.qsigCorpus && sameJson(
    Object.keys(index.qsigCorpus).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 QSIG corpus record has an invalid member set');
  assert(index.qsigCorpus.format === 'quantum-vault-v3-qsig-vector/v1'
    && index.qsigCorpus.path === QSIG_CORPUS_PATH
    && SHA3_512_HEX.test(index.qsigCorpus.sha3_512)
    && index.qsigCorpus.status === 'proposed-disabled-public-verification-vector',
  'v3 QSIG corpus record mismatch');
  assert(index.qsigSlhDsaCorpus && sameJson(
    Object.keys(index.qsigSlhDsaCorpus).sort(compareText),
    ['format', 'path', 'sha3_512', 'status'],
  ), 'v3 SLH-DSA QSIG corpus record has an invalid member set');
  assert(index.qsigSlhDsaCorpus.format === 'quantum-vault-v3-qsig-vector/v1'
    && index.qsigSlhDsaCorpus.path === QSIG_SLH_DSA_CORPUS_PATH
    && SHA3_512_HEX.test(index.qsigSlhDsaCorpus.sha3_512)
    && index.qsigSlhDsaCorpus.status === 'proposed-disabled-public-verification-vector',
  'v3 SLH-DSA QSIG corpus record mismatch');
  assert(index.releaseEvidenceInstances && sameJson(
    Object.keys(index.releaseEvidenceInstances).sort(compareText),
    ['carrierPath', 'carrierSha3_512', 'format', 'indexPath', 'indexSha3_512', 'status'],
  ), 'v3 corpus release-evidence instance record has an invalid member set');
  assert(index.releaseEvidenceInstances.format === 'quantum-vault-v3-release-evidence-instance-index/v1'
    && index.releaseEvidenceInstances.indexPath === RELEASE_EVIDENCE_INSTANCE_INDEX_PATH
    && index.releaseEvidenceInstances.carrierPath === RELEASE_EVIDENCE_POSITIVE_CARRIER_PATH
    && SHA3_512_HEX.test(index.releaseEvidenceInstances.indexSha3_512)
    && SHA3_512_HEX.test(index.releaseEvidenceInstances.carrierSha3_512)
    && index.releaseEvidenceInstances.status === 'proposed-disabled-synthetic-test-data-not-release-evidence',
  'v3 corpus release-evidence instance record mismatch');

  assert(index.liveExecution && sameJson(
    Object.keys(index.liveExecution).sort(compareText),
    ['format', 'handlers', 'networkPolicy', 'status'],
  ), 'v3 live corpus plan has an invalid member set');
  assert(index.liveExecution.format === 'quantum-vault-v3-live-corpus-plan/v1'
    && index.liveExecution.networkPolicy === 'forbidden'
    && index.liveExecution.status === 'exploratory-disabled',
  'v3 live corpus plan identity/status/network policy mismatch');
  assert(sameJson(index.liveExecution.handlers, REQUIRED_LIVE_HANDLERS),
    'v3 live corpus handler inventory or result lanes mismatch');
  for (const handler of index.liveExecution.handlers) {
    const member = index[handler.manifestMember];
    const declaredPath = typeof member === 'string'
      ? member
      : handler.manifestMember === 'releaseEvidenceInstances'
        ? member?.indexPath
        : member?.path;
    assert(declaredPath === handler.path,
      `v3 live corpus handler ${handler.id} is not bound to its manifest vector`);
  }

  const profileIds = Object.keys(index.expectationProfiles || {}).sort(compareText);
  assert(sameJson(profileIds, ['accept-parity', 'boundary-parity', 'reject-parity']), 'expectation profiles must be the closed three-lane set');
  for (const id of profileIds) {
    const profile = index.expectationProfiles[id];
    assert(typeof profile.javascript === 'string' && profile.javascript.length > 0, `${id} lacks a JavaScript expectation`);
    assert(typeof profile.rust === 'string' && profile.rust.length > 0, `${id} lacks a Rust expectation`);
  }

  assert(Array.isArray(index.invariants), 'invariants must be an array');
  const invariantIds = index.invariants.map((entry) => entry.id);
  assert(new Set(invariantIds).size === invariantIds.length, 'invariant IDs must be unique');
  assert(sameJson(invariantIds, [...invariantIds].sort(compareText)), 'invariants must be sorted by ID');
  assert(sameJson(invariantIds, reviewInvariantIds), `corpus invariants differ from review brief: corpus=${invariantIds.join(',')}; review=${reviewInvariantIds.join(',')}`);

  const caseIds = new Set();
  for (const invariant of index.invariants) {
    assert(invariant.cases && typeof invariant.cases === 'object', `${invariant.id} has no cases`);
    assert(sameJson(Object.keys(invariant.cases).sort(compareText), [...REQUIRED_LANES].sort(compareText)), `${invariant.id} must name positive, boundary, and negative cases`);
    for (const lane of REQUIRED_LANES) {
      const tuple = invariant.cases[lane];
      assert(Array.isArray(tuple) && tuple.length === 2, `${invariant.id}/${lane} must be [caseId, expectationProfile]`);
      const [caseId, profileId] = tuple;
      assert(typeof caseId === 'string' && caseId.length > 0, `${invariant.id}/${lane} has invalid case ID`);
      assert(!caseIds.has(caseId), `duplicate corpus case ID ${caseId}`);
      caseIds.add(caseId);
      assert(index.expectationProfiles[profileId], `${invariant.id}/${lane} references unknown expectation profile ${profileId}`);
    }
  }

  assert(Array.isArray(index.criticalCases), 'criticalCases must be an array');
  const criticalIds = index.criticalCases.map((entry) => entry.id);
  assert(new Set(criticalIds).size === criticalIds.length, 'critical case IDs must be unique');
  assert(sameJson(criticalIds, [...criticalIds].sort(compareText)), 'critical cases must be sorted by ID');
  const invariantSet = new Set(invariantIds);
  for (const criticalCase of index.criticalCases) {
    assert(invariantSet.has(criticalCase.invariant), `${criticalCase.id} references unknown invariant`);
    assert(criticalCase.availability === 'planned', `${criticalCase.id} must not claim vector availability`);
    assert(typeof criticalCase.javascript === 'string' && criticalCase.javascript.length > 0, `${criticalCase.id} lacks a JavaScript expectation`);
    assert(typeof criticalCase.rust === 'string' && criticalCase.rust.length > 0, `${criticalCase.id} lacks a Rust expectation`);
  }
  const criticalCoverage = [...new Set(index.criticalCases.map((entry) => entry.requirement))].sort(compareText);
  assert(sameJson(criticalCoverage, REQUIRED_CRITICAL_COVERAGE), `critical corpus coverage mismatch: found ${criticalCoverage.join(',')}`);

  const cohortFrameKinds = index.criticalCases
    .filter((entry) => entry.requirement === 'cohort-frame')
    .map((entry) => entry.kind)
    .sort(compareText);
  assert(sameJson(cohortFrameKinds, ['boundary', 'positive']), 'cohort frame coverage must name positive and boundary expectations');

  return {
    liveHandlers: index.liveExecution.handlers.length,
    invariants: invariantIds.length,
    plannedCases: caseIds.size,
    criticalCases: criticalIds.length,
  };
}

export function verifyV3ProviderKatCorpus(corpus) {
  assert(corpus && typeof corpus === 'object' && !Array.isArray(corpus), 'v3 provider KAT corpus must be an object');
  assert(sameJson(Object.keys(corpus).sort(compareText), ['format', 'negativeCases', 'status', 'vectors']), 'v3 provider KAT corpus has an invalid member set');
  assert(corpus.format === 'quantum-vault-v3-provider-public-kat-corpus/v1'
    && corpus.status === 'proposed-disabled-public-test-data',
  'v3 provider KAT corpus identity/status mismatch');
  assert(sameJson(corpus.vectors, V3_PROVIDER_PUBLIC_TEST_VECTORS), 'v3 provider KAT corpus differs from executable public vectors');
  assert(Array.isArray(corpus.negativeCases), 'v3 provider KAT negativeCases must be an array');
  const ids = corpus.negativeCases.map((entry) => entry?.id);
  assert(sameJson(ids, REQUIRED_PROVIDER_NEGATIVE_CASE_IDS), 'v3 provider KAT negative-case inventory mismatch');
  assert(new Set(ids).size === ids.length, 'v3 provider KAT negative-case IDs must be unique');
  const expectedResults = new Set([
    'authentication-failed-no-plaintext',
    'cancelled-no-partial-report',
    'implicit-rejection-32-byte-secret-not-success',
    'invalid-input-before-operation',
    'invalid-input-before-provider-call',
    'invalid-input-before-provider-call-no-output',
    'invalid-output-destroy-and-wipe-no-output',
    'kat-mismatch',
    'key-wrap-integrity-failed-no-key',
    'operation-failed-no-fallback-no-partial-report',
    'unsupported-before-provider-access',
  ]);
  for (const entry of corpus.negativeCases) {
    assert(sameJson(Object.keys(entry).sort(compareText), ['expected', 'id', 'operationId']), `v3 provider KAT negative case has an invalid member set: ${entry?.id}`);
    assert(expectedResults.has(entry.expected), `v3 provider KAT negative case has an invalid expectation: ${entry.id}`);
    assert(typeof entry.operationId === 'string' && /^[a-z0-9][a-z0-9.-]{0,127}$/.test(entry.operationId), `v3 provider KAT negative case has an invalid operation ID: ${entry.id}`);
  }
  return { negativeCases: corpus.negativeCases.length, vectors: Object.keys(corpus.vectors).length };
}

export function verifyV3PreimageVectorIndex(index) {
  assert(index && typeof index === 'object' && !Array.isArray(index), 'v3 preimage-vector index must be an object');
  assert(sameJson(Object.keys(index).sort(compareText), ['coreRegistryPath', 'format', 'sourceContract', 'status', 'vectors']), 'v3 preimage-vector index has an invalid member set');
  assert(index.coreRegistryPath === 'docs/schema/v3/registry/preimages.json', 'v3 preimage-vector core-registry path mismatch');
  assert(index?.format === 'quantum-vault-v3-preimage-vector-index/v1', 'v3 preimage-vector index format mismatch');
  assert(index.status === 'proposed-disabled-groundwork', 'v3 preimage-vector index must remain proposed-disabled groundwork');
  assert(index.sourceContract && typeof index.sourceContract === 'object' && !Array.isArray(index.sourceContract), 'v3 preimage-vector source contract must be an object');
  assert(sameJson(Object.keys(index.sourceContract).sort(compareText), [
    'format', 'registryPath', 'registryTransitionSha3_512', 'schemas',
  ]), 'v3 preimage-vector source contract has an invalid member set');
  assert(index.sourceContract.format === 'quantum-vault-v3-preimage-source-registry/v1', 'v3 preimage-vector source-contract format mismatch');
  assert(index.sourceContract.registryPath === 'docs/schema/v3/preimage-sources/registry.json', 'v3 preimage-vector source-contract registry path mismatch');
  assert(SHA3_512_HEX.test(index.sourceContract.registryTransitionSha3_512), 'v3 preimage-vector source-contract transition digest is invalid');
  assert(Array.isArray(index.sourceContract.schemas) && index.sourceContract.schemas.length > 0, 'v3 preimage-vector source-contract schema inventory is empty');
  const schemaPaths = index.sourceContract.schemas.map((entry) => entry?.bundlePath);
  assert(new Set(schemaPaths).size === schemaPaths.length, 'v3 preimage-vector source-contract schema inventory has duplicate paths');
  assert(sameJson(schemaPaths, [...schemaPaths].sort(compareText)), 'v3 preimage-vector source-contract schema inventory must be sorted');
  for (const [offset, schema] of index.sourceContract.schemas.entries()) {
    const label = `v3 preimage-vector source schema ${schema?.bundlePath ?? offset}`;
    assert(schema && typeof schema === 'object' && !Array.isArray(schema), `${label} must be an object`);
    assert(sameJson(Object.keys(schema).sort(compareText), ['bundlePath', 'sha3_512']), `${label} has an invalid member set`);
    assert(/^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.schema\.json$/.test(schema.bundlePath)
      && !schema.bundlePath.split('/').includes('..'), `${label}.bundlePath is invalid`);
    assert(SHA3_512_HEX.test(schema.sha3_512), `${label}.sha3_512 is invalid`);
  }
  assert(Array.isArray(index.vectors) && index.vectors.length > 0, 'v3 preimage-vector index is empty');
  const ids = index.vectors.map((entry) => entry?.preimageId);
  assert(new Set(ids).size === ids.length, 'v3 preimage-vector index has duplicate preimage IDs');
  assert(sameJson(ids, [...ids].sort(compareText)), 'v3 preimage-vector index must be sorted by preimage ID');
  const paths = new Set();
  for (const [offset, entry] of index.vectors.entries()) {
    const label = `v3 preimage-vector index entry ${entry?.preimageId ?? offset}`;
    assert(entry && typeof entry === 'object' && !Array.isArray(entry), `${label} must be an object`);
    assert(sameJson(Object.keys(entry).sort(compareText), [
      'expectedDigestValue', 'katPath', 'katSha3_512', 'preimageId', 'sourceContractEntrySha3_512',
      'sourcePath', 'sourceSha3_512',
    ]), `${label} has an invalid member set`);
    assert(typeof entry.preimageId === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(entry.preimageId), `${label}.preimageId is invalid`);
    assert(PREIMAGE_VECTOR_PATH.test(entry.katPath) && entry.katPath.endsWith(`${entry.preimageId}.kat.json`), `${label}.katPath is invalid`);
    assert(PREIMAGE_VECTOR_PATH.test(entry.sourcePath) && entry.sourcePath.endsWith(`${entry.preimageId}.source.json`), `${label}.sourcePath is invalid`);
    assert(SHA3_512_HEX.test(entry.katSha3_512), `${label}.katSha3_512 is invalid`);
    assert(SHA3_512_HEX.test(entry.sourceSha3_512), `${label}.sourceSha3_512 is invalid`);
    assert(SHA3_512_HEX.test(entry.sourceContractEntrySha3_512), `${label}.sourceContractEntrySha3_512 is invalid`);
    assert(SHA3_512_HEX.test(entry.expectedDigestValue), `${label}.expectedDigestValue is invalid`);
    for (const path of [entry.katPath, entry.sourcePath]) {
      assert(!path.split('/').includes('..') && !paths.has(path), `${label} contains an invalid or duplicate path`);
      paths.add(path);
    }
  }
  return { paths: [...paths].sort(compareText), vectors: index.vectors.length };
}

async function verifyM2BinaryCorpus(root, manifest, declaration) {
  const record = manifest[declaration.member];
  const indexBytes = await readFile(resolve(root, record.path));
  assert(createHash('sha3-512').update(indexBytes).digest('hex') === record.sha3_512,
    `v3 ${declaration.member} index digest mismatch`);
  const corpus = parseJsonBytesStrict(indexBytes, {
    maxBytes: 2 * 1024 * 1024,
    maxDepth: 32,
    source: record.path,
  });
  assert((corpus.format ?? corpus.corpus) === declaration.format
    && corpus.status === declaration.status,
  `v3 ${declaration.member} identity/status mismatch`);
  if (Object.hasOwn(corpus, 'networkResolutionCount')) {
    assert(corpus.networkResolutionCount === 0,
      `v3 ${declaration.member} must not resolve network resources`);
  }
  if (Object.hasOwn(corpus, 'laterPhasesEvaluated')) {
    assert(corpus.laterPhasesEvaluated === false,
      `v3 ${declaration.member} must not claim later-phase evaluation`);
  }

  let entries;
  if (declaration.nestedCapsules) {
    assert(Array.isArray(corpus.vectors) && corpus.vectors.length === declaration.vectorCount,
      `v3 ${declaration.member} recovery-vector inventory mismatch`);
    const unique = new Map();
    for (const vector of corpus.vectors) {
      assert(Array.isArray(vector.capsules),
        `v3 ${declaration.member} recovery vector lacks capsules`);
      for (const capsule of vector.capsules) unique.set(capsule.file, capsule);
    }
    entries = [...unique.values()];
  } else {
    entries = declaration.member === 'm2QencRecordCorpus'
      ? [...(corpus.cases || []), ...(corpus.negatives || [])]
      : corpus.vectors;
  }
  assert(Array.isArray(entries) && entries.length === declaration.count,
    `v3 ${declaration.member} vector inventory mismatch`);
  const files = new Set();
  let negatives = 0;
  for (const [offset, entry] of entries.entries()) {
    const label = `v3 ${declaration.member} vector ${offset}`;
    assert(entry && typeof entry === 'object' && !Array.isArray(entry), `${label} is invalid`);
    assert(typeof entry.file === 'string'
      && /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/.test(entry.file), `${label} file is invalid`);
    assert(!files.has(entry.file), `${label} file is duplicated`);
    files.add(entry.file);
    const expectedDigest = entry.sha3_512 ?? entry.frameSha3_512;
    assert(SHA3_512_HEX.test(expectedDigest), `${label} digest is invalid`);
    const path = `${dirname(record.path)}/${entry.file}`;
    const bytes = await readFile(resolve(root, path));
    assert(createHash('sha3-512').update(bytes).digest('hex') === expectedDigest,
      `${label} file digest mismatch`);

    const isNegative = declaration.nestedCapsules ? false
      : declaration.member === 'm2QencRecordCorpus'
      ? (corpus.negatives || []).includes(entry)
      : entry.outcome === 'negative' || entry.outcome === 'boundary-negative';
    if (isNegative) {
      negatives += 1;
      const providerCalls = entry.expectedProviderCallCount
        ?? entry.expectedSecretProviderCallCount;
      const workCount = entry.expectedWorkCount ?? entry.expectedGcmDecryptCalls;
      const callbackCount = entry.expectedPlaintextCallbackCount
        ?? entry.plaintextCallbackCount;
      assert(Number.isSafeInteger(entry.firstFailingStage) && entry.firstFailingStage >= 1,
        `${label} lacks a first failing stage`);
      assert(typeof entry.publicErrorClass === 'string' && entry.publicErrorClass.length > 0,
        `${label} lacks a public error class`);
      assert(Number.isSafeInteger(providerCalls) && providerCalls >= 0,
        `${label} lacks a provider-call count`);
      assert(Number.isSafeInteger(workCount) && workCount >= 0,
        `${label} lacks a work count`);
      assert(Number.isSafeInteger(entry.allocationCeilingBytes)
        && entry.allocationCeilingBytes > 0,
      `${label} lacks an allocation ceiling`);
      assert(callbackCount === 0, `${label} permits a plaintext callback`);
      if (Object.hasOwn(entry, 'plaintextCallbackForbidden')) {
        assert(entry.plaintextCallbackForbidden === true,
          `${label} must forbid plaintext callbacks`);
      }
    }
  }
  if (declaration.nestedCapsules) {
    for (const [offset, vector] of corpus.vectors.entries()) {
      if (vector.outcome !== 'negative') continue;
      negatives += 1;
      const label = `v3 ${declaration.member} recovery vector ${offset}`;
      assert(Number.isSafeInteger(vector.firstFailingStage) && vector.firstFailingStage >= 1,
        `${label} lacks a first failing stage`);
      assert(Number.isSafeInteger(vector.firstFailingSuborder)
        && vector.firstFailingSuborder >= 1, `${label} lacks a first failing suborder`);
      assert(typeof vector.publicErrorClass === 'string' && vector.publicErrorClass.length > 0,
        `${label} lacks a public error class`);
      assert(Number.isSafeInteger(vector.expectedProviderWorkCount)
        && vector.expectedProviderWorkCount >= 0, `${label} lacks a provider-work count`);
      assert(Number.isSafeInteger(vector.expectedWorkCount) && vector.expectedWorkCount >= 0,
        `${label} lacks a work count`);
      assert(Number.isSafeInteger(vector.allocationCeilingBytes)
        && vector.allocationCeilingBytes > 0, `${label} lacks an allocation ceiling`);
      assert(vector.expectedPlaintextCallbackCount === 0,
        `${label} permits a plaintext callback`);
      assert(Object.hasOwn(vector, 'cancellationInjectionPoint'),
        `${label} lacks a cancellation injection point`);
      assert(vector.quarantineTreatment === 'terminal-no-release',
        `${label} lacks terminal treatment`);
    }
  }
  return {
    negatives,
    paths: [record.path, ...[...files].map((file) => `${dirname(record.path)}/${file}`)],
    vectors: declaration.nestedCapsules ? corpus.vectors.length : entries.length,
  };
}

export async function runV3CorpusManifestCheck({
  rootDir,
  phase,
  indexPath,
  invariantRegistryPath,
  internalReviewBriefPath,
} = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRoot, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const resolvedIndexPath = indexPath || resolve(resolvedRoot, 'docs/schema/corpus/v3/index.json');
  const resolvedRegistryPath = invariantRegistryPath || resolve(resolvedRoot, 'docs/schema/v3/registry/review-invariants.json');
  const index = await readJsonStrict(resolvedIndexPath);
  const registry = await readJsonStrict(resolvedRegistryPath);
  assert(registry.format === 'quantum-vault-v3-review-invariant-registry/v1', 'review invariant registry format mismatch');
  const allowedInvariantStatuses = validationMode === 'groundwork'
    ? ['proposed']
    : validationMode === 'progress'
      ? ['accepted-review-input', 'proposed']
      : ['accepted-review-input'];
  assert(allowedInvariantStatuses.includes(registry.status), `review invariant registry status is invalid for ${resolvedPhase}`);
  assert(Array.isArray(registry.invariants), 'review invariant registry must contain an invariants array');
  assert(new Set(registry.invariants).size === registry.invariants.length, 'review invariant registry contains duplicate IDs');
  assert(sameJson(registry.invariants, [...registry.invariants].sort(compareText)), 'review invariant registry must be sorted by ID');

  const report = verifyV3CorpusManifest(index, registry.invariants);
  const preimageVectorIndexBytes = await readFile(resolve(resolvedRoot, index.preimageVectorIndexPath));
  const preimageVectorIndex = parseJsonBytesStrict(preimageVectorIndexBytes, {
    maxBytes: 256 * 1024,
    maxDepth: 64,
    source: index.preimageVectorIndexPath,
  });
  const preimageReport = verifyV3PreimageVectorIndex(preimageVectorIndex);
  const sourceRegistryBytes = await readFile(resolve(resolvedRoot, preimageVectorIndex.sourceContract.registryPath));
  const sourceRegistry = parseJsonBytesStrict(sourceRegistryBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 64,
    source: preimageVectorIndex.sourceContract.registryPath,
  });
  const sourceTransition = structuredClone(sourceRegistry);
  sourceTransition.status = 'phase-transition-status';
  assert(
    createHash('sha3-512').update(canonicalizeJsonToBytes(sourceTransition)).digest('hex')
      === preimageVectorIndex.sourceContract.registryTransitionSha3_512,
    'v3 preimage corpus source-registry transition digest mismatch',
  );
  assert(
    sameJson(preimageVectorIndex.sourceContract.schemas, sourceRegistrySchemaInventory(sourceRegistry)),
    'v3 preimage corpus source-schema inventory differs from the source registry',
  );
  for (const schema of preimageVectorIndex.sourceContract.schemas) {
    const bytes = await readFile(resolve(resolvedRoot, schema.bundlePath));
    const value = parseJsonBytesStrict(bytes, {
      maxBytes: 16 * 1024 * 1024,
      maxDepth: 256,
      source: schema.bundlePath,
    });
    assert(createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex') === schema.sha3_512, `v3 preimage corpus source-schema digest mismatch: ${schema.bundlePath}`);
  }
  for (const entry of preimageVectorIndex.vectors) {
    for (const [path, expectedDigest] of [
      [entry.katPath, entry.katSha3_512],
      [entry.sourcePath, entry.sourceSha3_512],
    ]) {
      const bytes = await readFile(resolve(resolvedRoot, path));
      assert(createHash('sha3-512').update(bytes).digest('hex') === expectedDigest, `v3 preimage corpus digest mismatch: ${path}`);
    }
  }
  const compositionKatBytes = await readFile(resolve(resolvedRoot, index.compositionKat.path));
  assert(createHash('sha3-512').update(compositionKatBytes).digest('hex') === index.compositionKat.sha3_512,
    'v3 composition KAT digest mismatch');
  const compositionKat = parseJsonBytesStrict(compositionKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 64,
    source: index.compositionKat.path,
  });
  assert(compositionKat.format === index.compositionKat.format
    && compositionKat.status === index.compositionKat.status,
  'v3 composition KAT identity/status mismatch');
  const keyObjectKatBytes = await readFile(resolve(resolvedRoot, index.keyObjectKat.path));
  assert(createHash('sha3-512').update(keyObjectKatBytes).digest('hex') === index.keyObjectKat.sha3_512,
    'v3 key-object KAT digest mismatch');
  const keyObjectKat = parseJsonBytesStrict(keyObjectKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 64,
    source: index.keyObjectKat.path,
  });
  assert(keyObjectKat.format === index.keyObjectKat.format
    && keyObjectKat.status === index.keyObjectKat.status,
  'v3 key-object KAT identity/status mismatch');
  const providerKatBytes = await readFile(resolve(resolvedRoot, index.providerKat.path));
  assert(createHash('sha3-512').update(providerKatBytes).digest('hex') === index.providerKat.sha3_512,
    'v3 provider KAT digest mismatch');
  const providerKat = parseJsonBytesStrict(providerKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 64,
    source: index.providerKat.path,
  });
  const providerKatReport = verifyV3ProviderKatCorpus(providerKat);
  const formatDecoderCorpusBytes = await readFile(resolve(resolvedRoot, index.formatDecoderCorpus.path));
  assert(createHash('sha3-512').update(formatDecoderCorpusBytes).digest('hex')
    === index.formatDecoderCorpus.sha3_512, 'v3 format-decoder corpus digest mismatch');
  const formatDecoderCorpus = parseJsonBytesStrict(formatDecoderCorpusBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 24,
    source: index.formatDecoderCorpus.path,
  });
  assert(formatDecoderCorpus.format === index.formatDecoderCorpus.format
    && formatDecoderCorpus.status === index.formatDecoderCorpus.status
    && Array.isArray(formatDecoderCorpus.cases)
    && formatDecoderCorpus.cases.length === 23,
  'v3 format-decoder corpus identity/status/case-count mismatch');
  const merkleCorpusBytes = await readFile(resolve(resolvedRoot, index.merkleCorpus.path));
  assert(createHash('sha3-512').update(merkleCorpusBytes).digest('hex')
    === index.merkleCorpus.sha3_512, 'v3 Merkle corpus digest mismatch');
  const merkleCorpus = parseJsonBytesStrict(merkleCorpusBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 24,
    source: index.merkleCorpus.path,
  });
  const expectedMerkleCounts = [1, 2, 3, 4, 5, 7, 8, 9, 255];
  assert(merkleCorpus.format === index.merkleCorpus.format
    && merkleCorpus.status === index.merkleCorpus.status
    && sameJson(merkleCorpus.trees?.map((entry) => entry.leafCount), expectedMerkleCounts)
    && merkleCorpus.trees.every((entry) => entry.proofs?.length === entry.leafCount)
    && merkleCorpus.negativeCases?.length === 15,
  'v3 Merkle corpus identity/status/tree/proof inventory mismatch');
  assert(merkleCorpus.referenceGenerator?.path === 'scripts/generate-v3-merkle-reference.py'
    && SHA3_512_HEX.test(merkleCorpus.referenceGenerator?.sha3_512),
  'v3 Merkle reference-generator binding is invalid');
  const merkleGeneratorBytes = await readFile(resolve(
    resolvedRoot,
    merkleCorpus.referenceGenerator.path,
  ));
  assert(createHash('sha3-512').update(merkleGeneratorBytes).digest('hex')
    === merkleCorpus.referenceGenerator.sha3_512,
  'v3 Merkle reference-generator digest mismatch');
  const qsigCorpusBytes = await readFile(resolve(resolvedRoot, index.qsigCorpus.path));
  assert(createHash('sha3-512').update(qsigCorpusBytes).digest('hex')
    === index.qsigCorpus.sha3_512, 'v3 QSIG corpus digest mismatch');
  const qsigCorpus = parseJsonBytesStrict(qsigCorpusBytes, {
    maxBytes: 128 * 1024,
    maxDepth: 24,
    source: index.qsigCorpus.path,
  });
  assert(qsigCorpus.format === index.qsigCorpus.format
    && qsigCorpus.status === index.qsigCorpus.status
    && qsigCorpus.vectorId === 'QSIG-ML-DSA-87-NODE-24.20.0-OPENSSL-3.5.7-001'
    && qsigCorpus.producer?.contractId === 'QV-QUANTUM-SIGNER-ML-DSA-87-v1'
    && qsigCorpus.claims?.conformingV3Bytes === false
    && qsigCorpus.claims?.privateKeyPersisted === false,
  'v3 QSIG corpus identity/status/claim limits mismatch');
  const slhDsaCorpusBytes = await readFile(resolve(resolvedRoot, index.qsigSlhDsaCorpus.path));
  assert(createHash('sha3-512').update(slhDsaCorpusBytes).digest('hex')
    === index.qsigSlhDsaCorpus.sha3_512, 'v3 SLH-DSA QSIG corpus digest mismatch');
  const slhDsaCorpus = parseJsonBytesStrict(slhDsaCorpusBytes, {
    maxBytes: 128 * 1024,
    maxDepth: 24,
    source: index.qsigSlhDsaCorpus.path,
  });
  assert(slhDsaCorpus.format === index.qsigSlhDsaCorpus.format
    && slhDsaCorpus.status === index.qsigSlhDsaCorpus.status
    && slhDsaCorpus.vectorId === 'QSIG-SLH-DSA-SHA2-256S-NOBLE-0.7.0-NODE-26.13.0-OPENSSL-3.5.9-001'
    && slhDsaCorpus.producer?.contractId === 'QV-QUANTUM-SIGNER-SLH-DSA-SHA2-256s-v1'
    && slhDsaCorpus.claims?.conformingV3Bytes === false
    && slhDsaCorpus.claims?.privateKeyPersisted === false,
  'v3 SLH-DSA QSIG corpus identity/status/claim limits mismatch');
  const m2MathematicsKatBytes = await readFile(resolve(
    resolvedRoot,
    index.m2MathematicsKat.path,
  ));
  assert(createHash('sha3-512').update(m2MathematicsKatBytes).digest('hex')
    === index.m2MathematicsKat.sha3_512, 'v3 M2 mathematics KAT digest mismatch');
  const m2MathematicsKat = parseJsonBytesStrict(m2MathematicsKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 24,
    source: index.m2MathematicsKat.path,
  });
  assert(m2MathematicsKat.format === index.m2MathematicsKat.format
    && m2MathematicsKat.status === index.m2MathematicsKat.status
    && m2MathematicsKat.erasure?.qvfrCases?.length === 6
    && m2MathematicsKat.erasure.qvfrCases.reduce(
      (total, vector) => total + (vector.fragments?.length || 0),
      0,
    ) === 24
    && m2MathematicsKat.shamir?.qvshCases?.length === 2
    && m2MathematicsKat.shamir.qvshCases.reduce(
      (total, vector) => total + (vector.shares?.length || 0),
      0,
    ) === 8,
  'v3 M2 mathematics KAT identity/status/vector inventory mismatch');
  const m2CreationKatBytes = await readFile(resolve(resolvedRoot, index.m2CreationKat.path));
  assert(createHash('sha3-512').update(m2CreationKatBytes).digest('hex') === index.m2CreationKat.sha3_512,
    'v3 M2 creation KAT digest mismatch');
  const m2CreationKat = parseJsonBytesStrict(m2CreationKatBytes, {
    maxBytes: 256 * 1024,
    maxDepth: 16,
    source: index.m2CreationKat.path,
  });
  assert(m2CreationKat.format === index.m2CreationKat.format
    && m2CreationKat.status === index.m2CreationKat.status
    && m2CreationKat.cases?.length === 5
    && m2CreationKat.cases.every((entry) => entry.capsuleSha3_512?.length === entry.capsules
      && entry.capsuleSha3_512.every((value) => SHA3_512_HEX.test(value))
      && typeof entry.pin === 'string' && /^[0-9a-f]{64}$/.test(entry.seedHex))
    && m2CreationKat.sealedCases?.length === 2
    && m2CreationKat.sealedCases.every((entry) => entry.capsuleQvspSha3_512?.length === entry.capsules
      && entry.recipientOfCapsule?.length === entry.capsules
      && [...entry.capsuleQvspSha3_512, ...entry.selfCheckQvspSha3_512].every((value) => SHA3_512_HEX.test(value))
      && typeof entry.pin === 'string' && /^[0-9a-f]{64}$/.test(entry.seedHex)),
  'v3 M2 creation KAT identity/status/case inventory mismatch');
  const m2SealedContextKatBytes = await readFile(resolve(
    resolvedRoot,
    index.m2SealedCarrierContextKat.path,
  ));
  assert(createHash('sha3-512').update(m2SealedContextKatBytes).digest('hex')
    === index.m2SealedCarrierContextKat.sha3_512,
  'v3 M2 sealed-carrier context KAT digest mismatch');
  const m2SealedContextKat = parseJsonBytesStrict(m2SealedContextKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 24,
    source: index.m2SealedCarrierContextKat.path,
  });
  assert(m2SealedContextKat.format === index.m2SealedCarrierContextKat.format
    && m2SealedContextKat.status === index.m2SealedCarrierContextKat.status
    && m2SealedContextKat.contexts?.length === 3
    && m2SealedContextKat.purposeSubstitutionNegatives?.length === 2
    && m2SealedContextKat.purposeSubstitutionNegatives.every((entry) => (
      entry.expectedProviderCallCount === 0 && entry.plaintextCallbackForbidden === true
    )),
  'v3 M2 sealed-carrier context KAT identity/status/vector inventory mismatch');
  const m2LocalSpoolContextKatBytes = await readFile(resolve(
    resolvedRoot,
    index.m2LocalSpoolContextKat.path,
  ));
  assert(createHash('sha3-512').update(m2LocalSpoolContextKatBytes).digest('hex')
    === index.m2LocalSpoolContextKat.sha3_512,
  'v3 M2 local-spool context KAT digest mismatch');
  const m2LocalSpoolContextKat = parseJsonBytesStrict(m2LocalSpoolContextKatBytes, {
    maxBytes: 1024 * 1024,
    maxDepth: 24,
    source: index.m2LocalSpoolContextKat.path,
  });
  assert(m2LocalSpoolContextKat.format === index.m2LocalSpoolContextKat.format
    && m2LocalSpoolContextKat.status === index.m2LocalSpoolContextKat.status
    && m2LocalSpoolContextKat.context?.id === 'localRollbackSpoolRecordAad'
    && m2LocalSpoolContextKat.substitutionNegatives?.length === 6
    && m2LocalSpoolContextKat.semanticConstructionNegatives?.length === 6
    && m2LocalSpoolContextKat.claims?.providerOrReleaseEnabled === false,
  'v3 M2 local-spool context KAT identity/status/vector inventory mismatch');
  const m2ProviderPreflightKatBytes = await readFile(resolve(
    resolvedRoot,
    index.m2ProviderPreflightKat.path,
  ));
  assert(createHash('sha3-512').update(m2ProviderPreflightKatBytes).digest('hex')
    === index.m2ProviderPreflightKat.sha3_512,
  'v3 M2 provider-preflight KAT digest mismatch');
  const m2ProviderPreflightKat = parseJsonBytesStrict(m2ProviderPreflightKatBytes, {
    maxBytes: 64 * 1024,
    maxDepth: 24,
    source: index.m2ProviderPreflightKat.path,
  });
  assert(m2ProviderPreflightKat.format === index.m2ProviderPreflightKat.format
    && m2ProviderPreflightKat.status === index.m2ProviderPreflightKat.status
    && m2ProviderPreflightKat.sharedSources?.thresholdAndPayload === COMPOSITION_KAT_PATH
    && m2ProviderPreflightKat.sharedSources?.mlKem === KEY_OBJECT_KAT_PATH
    && m2ProviderPreflightKat.sharedSources?.sealedContexts === M2_SEALED_CONTEXT_KAT_PATH
    && m2ProviderPreflightKat.localSpool?.source === M2_LOCAL_SPOOL_CONTEXT_KAT_PATH
    && m2ProviderPreflightKat.randomProbe?.requestBytes === 40
    && m2ProviderPreflightKat.orderedTraces?.qvct?.length === 11
    && m2ProviderPreflightKat.orderedTraces?.qvcs?.length === 20,
  'v3 M2 provider-preflight KAT identity/status/source/trace inventory mismatch');
  const m2BinaryReports = [];
  for (const declaration of M2_BINARY_CORPORA) {
    m2BinaryReports.push(await verifyM2BinaryCorpus(resolvedRoot, index, declaration));
  }
  const releaseInstanceIndexBytes = await readFile(resolve(resolvedRoot, index.releaseEvidenceInstances.indexPath));
  assert(createHash('sha3-512').update(releaseInstanceIndexBytes).digest('hex')
    === index.releaseEvidenceInstances.indexSha3_512, 'v3 release-evidence instance-index digest mismatch');
  const releaseInstanceIndex = parseJsonBytesStrict(releaseInstanceIndexBytes, {
    maxBytes: 64 * 1024,
    maxDepth: 24,
    source: index.releaseEvidenceInstances.indexPath,
  });
  assert(releaseInstanceIndex.format === index.releaseEvidenceInstances.format
    && releaseInstanceIndex.status === index.releaseEvidenceInstances.status
    && releaseInstanceIndex.positive?.carrierPath === index.releaseEvidenceInstances.carrierPath
    && releaseInstanceIndex.positive?.carrierSha3_512 === index.releaseEvidenceInstances.carrierSha3_512,
  'v3 release-evidence instance-index identity/status/carrier binding mismatch');
  const releaseCarrierBytes = await readFile(resolve(resolvedRoot, index.releaseEvidenceInstances.carrierPath));
  assert(createHash('sha3-512').update(releaseCarrierBytes).digest('hex')
    === index.releaseEvidenceInstances.carrierSha3_512, 'v3 release-evidence positive-carrier digest mismatch');
  const corpusFiles = await listRelativeFiles(dirname(resolvedIndexPath));
  const expectedCorpusFiles = [
    'README.md',
    'index.json',
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.compositionKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.keyObjectKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.providerKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.formatDecoderCorpus.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.merkleCorpus.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.m2MathematicsKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.m2CreationKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.m2LocalSpoolContextKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.m2ProviderPreflightKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.m2SealedCarrierContextKat.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.qsigCorpus.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.qsigSlhDsaCorpus.path)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.preimageVectorIndexPath)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.releaseEvidenceInstances.indexPath)),
    relative(dirname(resolvedIndexPath), resolve(resolvedRoot, index.releaseEvidenceInstances.carrierPath)),
    ...m2BinaryReports.flatMap((entry) => entry.paths.map(
      (path) => relative(dirname(resolvedIndexPath), resolve(resolvedRoot, path)),
    )),
    ...preimageReport.paths.map((path) => relative(dirname(resolvedIndexPath), resolve(resolvedRoot, path))),
  ].sort(compareText);
  assert(
    sameJson(corpusFiles, expectedCorpusFiles),
    `v3 corpus file inventory differs from the declared partial vectors: ${corpusFiles.join(',')}`,
  );
  report.preimageVectors = preimageReport.vectors;
  report.compositionKats = 1;
  report.keyObjectKats = 1;
  report.providerKats = providerKatReport.vectors;
  report.providerNegativeCases = providerKatReport.negativeCases;
  report.formatDecoderCases = formatDecoderCorpus.cases.length;
  report.merkleTrees = merkleCorpus.trees.length;
  report.merkleProofs = merkleCorpus.trees.reduce(
    (total, entry) => total + entry.proofs.length,
    0,
  );
  report.merkleNegativeCases = merkleCorpus.negativeCases.length;
  report.m2MathematicsKats = 1;
  report.m2CreationKats = 1;
  report.m2LocalSpoolContextKats = 1;
  report.m2ProviderPreflightKats = 1;
  report.m2SealedCarrierContextKats = 1;
  report.m2BinaryCorpusVectors = m2BinaryReports.reduce(
    (total, entry) => total + entry.vectors,
    0,
  );
  report.m2BinaryCorpusNegatives = m2BinaryReports.reduce(
    (total, entry) => total + entry.negatives,
    0,
  );
  report.qsigVectors = 2;
  report.releaseEvidenceInstances = 1;
  report.internalVerified = false;
  if (internalReviewBriefPath) {
    const reviewBrief = await readFile(internalReviewBriefPath, 'utf8');
    const internalInvariantIds = extractReviewInvariantIds(reviewBrief);
    assert(
      sameJson(internalInvariantIds, registry.invariants),
      `internal review invariants differ from the checked-in registry: internal=${internalInvariantIds.join(',')}; registry=${registry.invariants.join(',')}`,
    );
    report.internalVerified = true;
  }
  return report;
}

async function main() {
  const verifyInternal = process.argv.slice(2).includes('--internal');
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const report = await runV3CorpusManifestCheck(verifyInternal ? {
    internalReviewBriefPath: resolve(rootDir, 'docs/internal/rework-v3/review-brief.md'),
  } : undefined);
  console.log(`V3 corpus manifest: VALID PHASE STATE (${report.invariants} invariants, ${report.plannedCases} lane cases, ${report.criticalCases} critical cases; ${report.liveHandlers} live handlers, ${report.preimageVectors} preimage vectors, ${report.compositionKats} composition KAT, ${report.keyObjectKats} key-object KAT, ${report.providerKats} provider vector families/${report.providerNegativeCases} negatives, ${report.formatDecoderCases} format-decoder cases, ${report.merkleTrees} Merkle trees/${report.merkleProofs} proofs/${report.merkleNegativeCases} negatives, ${report.m2MathematicsKats} M2 mathematics KAT, ${report.m2CreationKats} M2 creation KAT, ${report.m2LocalSpoolContextKats} M2 local-spool KAT, ${report.m2ProviderPreflightKats} M2 provider-preflight KAT, ${report.m2SealedCarrierContextKats} M2 sealed-context KAT, ${report.m2BinaryCorpusVectors} M2 binary vectors/${report.m2BinaryCorpusNegatives} negatives, ${report.qsigVectors} QSIG vector, ${report.releaseEvidenceInstances} release-evidence instance set; internal=${report.internalVerified ? 'verified' : 'not-requested'})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 corpus manifest: FAIL: ${error.message}`);
    process.exit(1);
  });
}
