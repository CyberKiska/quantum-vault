import { createHash, webcrypto } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { disposeExploratoryV3Qvfr, writeExploratoryV3QvfrSet } from '../src/core/crypto/v3/m2/qvfr.js';
import { createBrowserBundledExploratoryDigestProvider } from '../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';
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
    fragmentCount: 3,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount: 2,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 3,
    participantSetRef: null,
    recoveryRouteRef: ref('recovery-route', '66'),
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 3,
      root: '77'.repeat(64),
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount: 3,
    shareEpoch: 0,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    shareThreshold: 2,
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
    fragmentLength: 4132,
    holderKind: 'personal',
    leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    participantAuthenticationKeyRef: null,
    participantId: null,
    participantSetRef: null,
    shareCoordinate: 1,
    shareDigest: ref('recovery-share', '20'),
    shareLength: 41,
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
    fragmentCount: 3,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount: 2,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 3,
    participantSetRef: ref('participant-set', 'a4'),
    predecessorCohortRef: null,
    predecessorShareEpoch: null,
    recoveryRouteRef: ref('recovery-route', 'a5'),
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 3,
      root: '77'.repeat(64),
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-ceremony-result/v3',
    sessionNonce: '56'.repeat(32),
    shareCount: 3,
    shareEpoch: 0,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    shareThreshold: 2,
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

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function sortReferences(references) {
  return references.sort((left, right) => {
    const leftKey = referenceKey(left);
    const rightKey = referenceKey(right);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

function recoveryClosureSource() {
  const roots = [
    { reference: ref('custody-cohort', 'c1'), role: 'cohort' },
    { reference: ref('envelope', 'c2'), role: 'envelope' },
    { reference: ref('recovery-route', 'c3'), role: 'recovery-route' },
    { reference: ref('archive-state', 'c5'), role: 'state' },
  ];
  return {
    archiveId: '11'.repeat(32),
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
    dependencies: sortReferences(roots.map((root) => structuredClone(root.reference))),
    requiredRoots: roots,
    schema: 'quantum-vault-recovery-closure/v3',
    version: 3,
  };
}

function packageSnapshotSource() {
  const criticalRoots = [
    { reference: ref('custody-cohort', 'd2'), role: 'custody-cohort' },
    { reference: ref('archive-state', 'd1'), role: 'state' },
  ];
  return {
    criticalRoots,
    inventory: sortReferences(criticalRoots.map((root) => structuredClone(root.reference))),
    predecessorSnapshotRef: null,
    schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
    snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1',
    snapshotStage: 'pre-acceptance',
    version: 3,
  };
}

function representationManifestSource() {
  return {
    entries: [
      { digest: ref('representation-entry', 'e1'), length: 0, logicalName: 'a.txt', mediaType: 'text/plain' },
      { digest: ref('representation-entry', 'e2'), length: 3, logicalName: 'b.bin', mediaType: null },
    ],
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'e3'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
}

function signatureInputSource() {
  return {
    authorizationContext: {
      actionContextRef: null,
      governanceRootRef: null,
      policyRef: null,
    },
    formatGeneration: 3,
    purpose: 'custody-ceremony-result-attestation',
    schema: 'quantum-vault-signature-input/v3',
    signatureSuite: 'ML-DSA-87-FIPS204-PURE-v1',
    signerKeyRef: ref('public-key', 'f1'),
    target: ref('custody-ceremony-result', 'f2'),
    version: 3,
  };
}

// The committed fragmentCommitment vector is fragment 0 of a 2-of-3 QVFR set over a
// 4,128-byte ramp (byte i is i mod 256): one block, so the frame is the 36-byte
// header plus the first 4,096 source bytes. It is rebuilt here by the QVFR writer
// itself from these parameters, not copied from any other vector.
const FRAGMENT_COMMITMENT_SET = Object.freeze({ sourceLength: 4128, fragmentCount: 3, recoveryCount: 2, fragmentIndex: 0 });

async function fragmentCommitmentFrame() {
  const digestProvider = createBrowserBundledExploratoryDigestProvider({
    resolved: await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto }),
  });
  const source = Uint8Array.from({ length: FRAGMENT_COMMITMENT_SET.sourceLength }, (_, index) => index & 0xff);
  const fragments = await writeExploratoryV3QvfrSet({
    digestProvider,
    fragmentCount: FRAGMENT_COMMITMENT_SET.fragmentCount,
    recoveryCount: FRAGMENT_COMMITMENT_SET.recoveryCount,
    source,
  });
  try {
    return Buffer.concat(fragments[FRAGMENT_COMMITMENT_SET.fragmentIndex].frameChunks);
  } finally {
    for (const fragment of fragments) disposeExploratoryV3Qvfr({ fragment });
  }
}

function sourceCases(compositionKat, fragmentFrame) {
  const payloadFrame = Buffer.from(compositionKat.expected.payloadFrameHex, 'hex');
  const envelopeFrame = Buffer.from(compositionKat.expected.envelopeFrameHex, 'hex');
  const shareBytes = Buffer.concat([
    Buffer.from('QVSH', 'ascii'),
    Buffer.from([0, 1, 0, 0, 1]),
    Buffer.from('a5'.repeat(32), 'hex'),
  ]);
  return new Map([
    ['buildArtifactId', {
      artifactBytes: Buffer.from('Quantum Vault v3 preimage KAT\n', 'utf8'),
      source: { artifactProfileId: 'QV-BUILD-ARTIFACT-BYTES-v1' },
    }],
    ['ceremonyResultId', { artifactBytes: null, source: ceremonyResultSource() }],
    ['closureCommitment', { artifactBytes: null, source: recoveryClosureSource() }],
    ['cohortId', { artifactBytes: null, source: cohortSource() }],
    ['envelopeId', {
      artifactBytes: envelopeFrame,
      source: { envelopeFrameProfileId: 'QV-ENVELOPE-FRAME-v1' },
    }],
    ['fragmentCommitment', {
      artifactBytes: fragmentFrame,
      source: {
        encodedLength: 4132,
        fragmentIndex: 0,
        fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
      },
    }],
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
    ['packageSnapshotId', { artifactBytes: null, source: packageSnapshotSource() }],
    ['participantSetId', { artifactBytes: null, source: participantSetSource() }],
    ['payloadId', {
      artifactBytes: payloadFrame,
      source: { payloadFrameProfileId: 'QV-PAYLOAD-FRAME-v1' },
    }],
    ['publicDescriptionRef', {
      artifactBytes: null,
      source: {
        description: 'Public test description',
        disclosureAcknowledged: true,
        mediaTypeHint: null,
        schema: 'quantum-vault-public-description/v3',
        title: 'Quantum Vault v3 public KAT',
        version: 3,
      },
    }],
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
    ['representationEntryId', {
      artifactBytes: Buffer.from([0x00, 0x80, 0xff]),
      source: { encodedLength: 3 },
    }],
    ['representationManifestRef', { artifactBytes: null, source: representationManifestSource() }],
    ['shareCommitment', {
      artifactBytes: shareBytes,
      source: {
        encodedLength: shareBytes.byteLength,
        shareCoordinate: 1,
        shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
      },
    }],
    ['signatureRequestMatchingDigest', { artifactBytes: null, source: signatureInputSource() }],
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

export async function generateV3PreimageKats({
  rootDir = process.cwd(), preimageIds = EXPECTED_PREIMAGES,
} = {}) {
  const selected = new Set(preimageIds);
  assert(selected.size > 0 && selected.size === preimageIds.length
    && preimageIds.every((id) => EXPECTED_PREIMAGES.includes(id)), 'unknown or duplicate selected preimage');
  const resolvedRoot = resolve(rootDir);
  const contract = await loadV3PreimageSourceContract({ rootDir: resolvedRoot });
  const contractSummary = summarizeV3PreimageSourceContract(contract);
  const compositionKat = JSON.parse(await readFile(resolve(resolvedRoot, 'docs/schema/corpus/v3/crypto-suite/composition.kat.json'), 'utf8'));
  const fragmentFrame = selected.has('fragmentCommitment') ? await fragmentCommitmentFrame() : null;
  const cases = sourceCases(compositionKat, fragmentFrame);
  assert(JSON.stringify([...cases.keys()]) === JSON.stringify(EXPECTED_PREIMAGES), 'preimage KAT source set is not the exact extractable set');
  assert(JSON.stringify([...contract.entriesById.keys()]) === JSON.stringify(EXPECTED_PREIMAGES), 'source contract extractable set differs from the KAT source set');

  const outputDirectory = resolve(resolvedRoot, OUTPUT_DIRECTORY);
  await mkdir(outputDirectory, { recursive: true });
  const records = [];
  const preserved = selected.size === EXPECTED_PREIMAGES.length ? []
    : JSON.parse(await readFile(resolve(outputDirectory, 'index.json'), 'utf8')).vectors;
  for (const preimageId of EXPECTED_PREIMAGES) {
    if (!selected.has(preimageId)) {
      const record = preserved.find((entry) => entry.preimageId === preimageId);
      assert(record && record.sourceContractEntrySha3_512 === sha3_512(
        canonicalizeJsonToBytes(contract.entriesById.get(preimageId)),
      ), `unselected preimage ${preimageId} source contract changed`);
      for (const [path, digest] of [[record.sourcePath, record.sourceSha3_512],
        [record.katPath, record.katSha3_512]]) {
        assert(sha3_512(await readFile(resolve(resolvedRoot, path))) === digest,
          `unselected preimage ${preimageId} evidence changed`);
      }
      records.push(record);
      continue;
    }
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
  const args = process.argv.slice(2);
  assert(args.every((arg) => arg.startsWith('--preimage=')), 'expected --preimage=<registered-id>');
  const records = await generateV3PreimageKats(args.length === 0 ? {} : {
    preimageIds: args.map((arg) => arg.slice('--preimage='.length)),
  });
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
