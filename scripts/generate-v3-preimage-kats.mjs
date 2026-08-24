import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  extractV3PreimageSource,
  loadV3PreimageSourceContract,
  summarizeV3PreimageSourceContract,
} from './lib/v3-preimage-source-extractor.mjs';

const OUTPUT_DIRECTORY = 'docs/schema/corpus/v3/preimages';
const CORE_PREIMAGE_REGISTRY_PATH = 'docs/schema/v3/registry/preimages.json';
const EXPECTED_PREIMAGES = Object.freeze([
  'buildArtifactId',
  'ceremonyResultId',
  'cohortId',
  'merkleLeafHash',
  'merkleNodeHash',
  'merkleRoot',
  'packageObjectId',
  'participantSetId',
  'publicKeyRef',
  'recoveryRouteId',
  'stateId',
]);

function ref(objectType, fill = '00') {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: fill.repeat(64),
    objectType,
  };
}

function stateSource() {
  return {
    archiveApprovalPolicyRef: null,
    archiveId: '11'.repeat(32),
    archiveStateProfileId: 'QV-ARCHIVE-STATE-v1',
    canonicalizationProfileId: 'QV-JSON-RFC8785-v1',
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    disclosurePolicyId: 'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1',
    envelopeRef: ref('envelope', '22'),
    formatGeneration: 3,
    governanceRootRef: null,
    minimumDisclosureProfileId: 'QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1',
    operatingProfileId: 'QV-OPERATING-PERSONAL-BACKUP-v1',
    payloadRef: ref('immutable-payload', '33'),
    publicDescriptionRef: null,
    representationManifestRef: ref('representation-manifest', '44'),
    representationProfileId: 'QV-PRIVATE-REPRESENTATION-v1',
    schema: 'quantum-vault-archive-state/v3',
    version: 3,
  };
}

function cohortSource() {
  return {
    archiveId: '11'.repeat(32),
    ceremonyResultRef: null,
    custodySchemeId: 'dealer-shamir',
    distributionNonce: '55'.repeat(32),
    fragmentCount: 1,
    fragmentProfileId: 'QV-FRAGMENT-CANDIDATE-v1',
    fragmentRecoveryCount: 1,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 1,
    participantSetRef: null,
    recoveryRouteRef: ref('recovery-route', '66'),
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 1,
      root: '77'.repeat(64),
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount: 1,
    shareEpoch: 0,
    shareProfileId: 'QV-SHARE-CANDIDATE-v1',
    shareThreshold: 1,
    stateRef: ref('archive-state', '88'),
    version: 3,
  };
}

function leafSource() {
  return {
    capsuleIndex: 0,
    distributionNonce: '55'.repeat(32),
    fragmentDigest: ref('payload-fragment', '10'),
    fragmentIndex: 0,
    fragmentLength: 0,
    holderKind: 'personal',
    leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    participantAuthenticationKeyRef: null,
    participantId: null,
    participantSetRef: null,
    shareCoordinate: 1,
    shareDigest: ref('recovery-share', '20'),
    shareLength: 32,
    stateRef: ref('archive-state', '30'),
  };
}

function participantSetSource() {
  return {
    archiveId: '11'.repeat(32),
    participantSetProfileId: 'QV-PARTICIPANT-SET-v1',
    participants: [
      {
        authenticationKeyRef: ref('public-key', 'a1'),
        participantId: `${'00'.repeat(31)}ff`,
        role: 'custodian',
      },
      {
        authenticationKeyRef: ref('public-key', 'a2'),
        participantId: `01${'00'.repeat(31)}`,
        role: 'custodian',
      },
    ],
    schema: 'quantum-vault-participant-set/v3',
    version: 3,
  };
}

function ceremonyResultSource() {
  return {
    actorAuthenticationKeyRef: ref('public-key', 'a3'),
    archiveId: '11'.repeat(32),
    ceremonyKind: 'dealer-genesis',
    ceremonyResultProfileId: 'QV-CUSTODY-CEREMONY-RESULT-v1',
    custodySchemeId: 'dealer-shamir',
    distributionNonce: '55'.repeat(32),
    fragmentCount: 1,
    fragmentProfileId: 'QV-FRAGMENT-CANDIDATE-v1',
    fragmentRecoveryCount: 1,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 1,
    participantSetRef: ref('participant-set', 'a4'),
    predecessorCohortRef: null,
    predecessorShareEpoch: null,
    recoveryRouteRef: ref('recovery-route', 'a5'),
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 1,
      root: '77'.repeat(64),
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-ceremony-result/v3',
    sessionNonce: '56'.repeat(32),
    shareCount: 1,
    shareEpoch: 0,
    shareProfileId: 'QV-SHARE-CANDIDATE-v1',
    shareThreshold: 1,
    stateRef: ref('archive-state', 'a6'),
    version: 3,
  };
}

function packageObjectSource() {
  const artifact = ref('build-artifact', 'b1');
  return {
    corpusIndexRef: artifact,
    generation: 3,
    implementationManifestRef: ref('implementation-manifest', 'b2'),
    objectType: 'test-evidence',
    providerQualificationRefs: [ref('build-artifact', 'b4')],
    result: 'succeeded',
    runnerRefs: [artifact],
    suites: [{
      failed: 0,
      passed: 1,
      skipped: 0,
      suiteId: 'core',
      transcriptRef: ref('build-artifact', 'b3'),
    }],
    testEvidenceProfile: 'QV-TEST-EVIDENCE-CANDIDATE-v1',
  };
}

function sourceCases() {
  return new Map([
    ['buildArtifactId', {
      artifactBytes: Buffer.from('Quantum Vault v3 preimage KAT\n', 'utf8'),
      source: { artifactProfileId: 'QV-BUILD-ARTIFACT-BYTES-v1' },
    }],
    ['ceremonyResultId', { artifactBytes: null, source: ceremonyResultSource() }],
    ['cohortId', { artifactBytes: null, source: cohortSource() }],
    ['merkleLeafHash', { artifactBytes: null, source: leafSource() }],
    ['merkleNodeHash', {
      artifactBytes: null,
      source: { leftChildHash: '10'.repeat(64), rightChildHash: '20'.repeat(64) },
    }],
    ['merkleRoot', {
      artifactBytes: null,
      source: {
        hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
        leafCount: 1,
        root: 'aa'.repeat(64),
        treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
      },
    }],
    ['packageObjectId', { artifactBytes: null, source: packageObjectSource() }],
    ['participantSetId', { artifactBytes: null, source: participantSetSource() }],
    ['publicKeyRef', {
      artifactBytes: null,
      source: {
        canonicalPublicKeyBytes: '01'.repeat(1568),
        keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
        publicKeyEncodingId: 'ML-KEM-1024-RAW-EK-v1',
        publicKeySuiteId: 'ML-KEM-1024-FIPS203-v1',
      },
    }],
    ['recoveryRouteId', {
      artifactBytes: null,
      source: {
        archiveId: '11'.repeat(32),
        recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
        routeNonce: '12'.repeat(32),
        schema: 'quantum-vault-recovery-route/v3',
        thresholdSlotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
        version: 3,
      },
    }],
    ['stateId', { artifactBytes: null, source: stateSource() }],
  ]);
}

function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function sourceSchemaInventory(registry) {
  const records = [...registry.supportSchemas];
  for (const entry of registry.entries) {
    if (entry.source.kind === 'fixed-schema') {
      records.push({
        bundlePath: entry.source.schemaBundlePath,
        sha3_512: entry.source.schemaSha3_512,
      });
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
    .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
    .map(([bundlePath, sha3_512]) => ({ bundlePath, sha3_512 }));
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function fieldEncoding(type) {
  const encodings = {
    ASCII_ID: 'ASCII',
    CANONICAL_JCS: 'RFC8785',
    OCTETS: 'RAW-OCTETS',
    UINT64: 'UINT64-BE',
  };
  assert(encodings[type], `preimage KAT field type has no exact encoding: ${type}`);
  return encodings[type];
}

async function bindCoreRegistry(rootDir, contract, records) {
  const registryPath = resolve(rootDir, CORE_PREIMAGE_REGISTRY_PATH);
  const registry = JSON.parse(await readFile(registryPath, 'utf8'));
  assert(registry.status === 'proposed', 'KAT generation must not promote the core preimage registry');
  const recordsById = new Map(records.map((record) => [record.preimageId, record]));
  for (const entry of registry.entries) {
    const record = recordsById.get(entry.id);
    if (!record) continue;
    assert(entry.eligibility === 'proposed-disabled', `KAT generation must not promote core preimage ${entry.id}`);
    const contractEntry = contract.entriesById.get(entry.id);
    assert(Array.isArray(entry.fields) && entry.fields.length === contractEntry.fields.length, `core preimage ${entry.id} field count differs from its source contract`);
    entry.fields = entry.fields.map((field, index) => {
      const contractField = contractEntry.fields[index];
      assert(field.id === contractField.id && field.type === contractField.type, `core preimage ${entry.id} field ${index + 1} differs from its source contract`);
      return {
        encoding: fieldEncoding(field.type),
        id: field.id,
        semantic: field.semantic,
        source: structuredClone(contractField.source),
        type: field.type,
      };
    });
    entry.sourceContract = {
      bundlePath: 'docs/schema/v3/preimage-sources/registry.json',
      entrySha3_512: record.sourceContractEntrySha3_512,
      format: 'quantum-vault-v3-preimage-source-registry/v1',
      preimageId: entry.id,
    };
    entry.conformanceVector = {
      bundlePath: record.katPath,
      bundleSha3_512: record.katSha3_512,
      expectedDigestValue: record.expectedDigestValue,
      vectorProfile: 'QV-PREIMAGE-KAT-v1',
    };
  }
  await writeFile(registryPath, `${JSON.stringify(registry, null, 2)}\n`);
}

export async function generateV3PreimageKats({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  const contract = await loadV3PreimageSourceContract({ rootDir: resolvedRoot });
  const contractSummary = summarizeV3PreimageSourceContract(contract);
  const cases = sourceCases();
  assert(JSON.stringify([...cases.keys()]) === JSON.stringify(EXPECTED_PREIMAGES), 'preimage KAT source set is not the exact extractable set');
  assert(JSON.stringify([...contract.entriesById.keys()]) === JSON.stringify(EXPECTED_PREIMAGES), 'source contract extractable set differs from the KAT source set');

  const outputDirectory = resolve(resolvedRoot, OUTPUT_DIRECTORY);
  await mkdir(outputDirectory, { recursive: true });
  const records = [];
  for (const preimageId of EXPECTED_PREIMAGES) {
    const sourceCase = cases.get(preimageId);
    const sourceContractEntry = contract.entriesById.get(preimageId);
    const sourceContractEntrySha3_512 = sha3_512(canonicalizeJsonToBytes(sourceContractEntry));
    const sourceBytes = canonicalizeJsonToBytes(sourceCase.source);
    const extracted = extractV3PreimageSource({
      artifactBytes: sourceCase.artifactBytes ?? undefined,
      contract,
      preimageId,
      sourceBytes,
    });
    const sourceVector = {
      artifactBytesHex: sourceCase.artifactBytes === null ? null : sourceCase.artifactBytes.toString('hex'),
      format: 'quantum-vault-v3-preimage-source-instance/v1',
      preimageId,
      source: sourceCase.source,
      sourceContract: {
        bundlePath: 'docs/schema/v3/preimage-sources/registry.json',
        entrySha3_512: sourceContractEntrySha3_512,
        format: 'quantum-vault-v3-preimage-source-registry/v1',
        preimageId,
      },
    };
    const kat = {
      expectedDigestAlgorithm: 'SHA3-512',
      expectedDigestValue: extracted.digestValue,
      expectedFrameHex: extracted.frameBytes.toString('hex'),
      fields: extracted.fields,
      format: 'quantum-vault-v3-preimage-kat/v1',
      preimageId,
      preimageProfile: 'qv-hash-frame-v1',
      purpose: extracted.purpose,
    };
    const katBytes = canonicalizeJsonToBytes(kat);
    const sourceVectorBytes = canonicalizeJsonToBytes(sourceVector);
    const katPath = `${OUTPUT_DIRECTORY}/${preimageId}.kat.json`;
    const sourcePath = `${OUTPUT_DIRECTORY}/${preimageId}.source.json`;
    await Promise.all([
      writeFile(resolve(resolvedRoot, katPath), katBytes),
      writeFile(resolve(resolvedRoot, sourcePath), sourceVectorBytes),
    ]);
    records.push({
      expectedDigestValue: extracted.digestValue,
      katPath,
      katSha3_512: sha3_512(katBytes),
      preimageId,
      sourcePath,
      sourceContractEntrySha3_512,
      sourceSha3_512: sha3_512(sourceVectorBytes),
    });
  }
  const index = {
    coreRegistryPath: 'docs/schema/v3/registry/preimages.json',
    format: 'quantum-vault-v3-preimage-vector-index/v1',
    sourceContract: {
      format: 'quantum-vault-v3-preimage-source-registry/v1',
      registryPath: 'docs/schema/v3/preimage-sources/registry.json',
      registryTransitionSha3_512: contractSummary.sourceRegistryTransitionSha3_512,
      schemas: sourceSchemaInventory(contract.registry),
    },
    status: 'proposed-disabled-groundwork',
    vectors: records,
  };
  await writeFile(resolve(outputDirectory, 'index.json'), canonicalizeJsonToBytes(index));
  await bindCoreRegistry(resolvedRoot, contract, records);
  return records;
}

async function main() {
  const records = await generateV3PreimageKats();
  for (const record of records) {
    console.log(`${record.preimageId} ${record.expectedDigestValue} ${record.katSha3_512}`);
  }
}

const isMain = process.argv[1]
  && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((error) => {
    console.error(`V3 preimage KAT generation: FAIL: ${error.message}`);
    process.exit(1);
  });
}
