import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  extractV3PreimageSource,
  loadV3PreimageSourceContract,
  summarizeV3PreimageSourceContract,
  verifyV3PreimageSourceContract,
} from '../../scripts/lib/v3-preimage-source-extractor.mjs';

let contract;
let coreObjectTypes;
let corePreimages;

function jsonBytes(value) {
  return Buffer.from(JSON.stringify(value));
}

function clone(value) {
  return structuredClone(value);
}

function ref(objectType, fill = '00') {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: fill.repeat(64),
    objectType,
  };
}

function personalState() {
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

function personalCohort() {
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

function personalLeaf() {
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

function participantSet() {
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

function ceremonyResult() {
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

function testEvidence() {
  const artifact = ref('build-artifact', 'b1');
  return {
    corpusIndexRef: artifact,
    generation: 3,
    implementationManifestRef: ref('implementation-manifest', 'b2'),
    objectType: 'test-evidence',
    providerQualificationRefs: [ref('build-artifact', 'b4')],
    result: 'succeeded',
    runnerRefs: [artifact],
    suites: [{ failed: 0, passed: 1, skipped: 0, suiteId: 'core', transcriptRef: ref('build-artifact', 'b3') }],
    testEvidenceProfile: 'QV-TEST-EVIDENCE-CANDIDATE-v1',
  };
}

test.before(async () => {
  const [loadedContract, preimagesBytes, objectTypesBytes] = await Promise.all([
    loadV3PreimageSourceContract(),
    readFile('docs/schema/v3/registry/preimages.json'),
    readFile('docs/schema/v3/registry/object-types.json'),
  ]);
  contract = loadedContract;
  corePreimages = JSON.parse(preimagesBytes);
  coreObjectTypes = JSON.parse(objectTypesBytes);
});

test('v3 preimage source contract is pinned and classifies the complete G0 set', () => {
  const summary = summarizeV3PreimageSourceContract(contract);
  assert.deepEqual(summary.extractablePreimages, [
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
  assert.deepEqual(summary.residuals, []);

  const mutatedRegistry = clone(contract.registry);
  mutatedRegistry.entries.find((entry) => entry.preimageId === 'merkleNodeHash').purpose = 'cohort-merkle-node/v2';
  assert.throws(
    () => verifyV3PreimageSourceContract({
      registry: mutatedRegistry,
      schemaDocumentsByPath: contract.schemaDocumentsByPath,
      preimages: { entries: [] },
      objectTypes: { objectTypes: [] },
    }),
    /transition-invariant registry contract digest mismatch/,
  );
});

test('package-object source dispatch remains the exact ten-role one-of contract', () => {
  const missing = clone(contract.registry);
  missing.entries.find((entry) => entry.preimageId === 'packageObjectId').source.schemas.pop();
  assert.throws(
    () => verifyV3PreimageSourceContract({
      registry: missing,
      schemaDocumentsByPath: contract.schemaDocumentsByPath,
      preimages: clone(corePreimages),
      objectTypes: clone(coreObjectTypes),
    }),
    /must dispatch exactly the ten release-evidence object types/,
  );

  const duplicate = clone(contract.registry);
  const dispatch = duplicate.entries.find((entry) => entry.preimageId === 'packageObjectId').source.schemas;
  dispatch.splice(1, 0, clone(dispatch[0]));
  assert.throws(
    () => verifyV3PreimageSourceContract({
      registry: duplicate,
      schemaDocumentsByPath: contract.schemaDocumentsByPath,
      preimages: clone(corePreimages),
      objectTypes: clone(coreObjectTypes),
    }),
    /schemas has duplicate keys/,
  );
});

test('verified source contracts retain an immutable internal snapshot', async () => {
  const isolated = await loadV3PreimageSourceContract();
  const source = personalLeaf();
  const baseline = extractV3PreimageSource({ contract: isolated, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(source) });
  const publicEntry = isolated.entriesById.get('merkleLeafHash');
  assert.throws(() => { publicEntry.semanticValidator = 'none'; }, TypeError);
  isolated.entriesById.set('merkleLeafHash', { ...publicEntry, purpose: 'caller-purpose-alias/v1', semanticValidator: 'none' });
  const publicSchemaRecord = isolated.schemaDocumentsByPath.get(publicEntry.source.schemaBundlePath);
  assert.throws(() => { publicSchemaRecord.value = {}; }, TypeError);
  assert.throws(() => { isolated.schemaRegistry.validate = () => {}; }, TypeError);
  isolated.schemaDocumentsByPath.set(publicEntry.source.schemaBundlePath, {
    value: { $id: 'https://quantum-vault.local/schema/v3/preimage-sources/cohort-merkle-leaf-source.schema.json' },
  });
  const repeated = extractV3PreimageSource({ contract: isolated, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(source) });
  assert.equal(repeated.purpose, 'cohort-merkle-leaf/v1');
  assert.equal(repeated.digestValue, baseline.digestValue);
  const invalid = personalLeaf();
  invalid.shareCoordinate = 2;
  assert.throws(
    () => extractV3PreimageSource({ contract: isolated, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(invalid) }),
    /share coordinate must equal/,
  );

  const registryInput = clone(contract.registry);
  const schemasInput = new Map([...contract.schemaDocumentsByPath].map(([path, record]) => [path, { value: clone(record.value) }]));
  const snapshotted = verifyV3PreimageSourceContract({
    registry: registryInput,
    schemaDocumentsByPath: schemasInput,
    preimages: clone(corePreimages),
    objectTypes: clone(coreObjectTypes),
  });
  registryInput.entries.find((entry) => entry.preimageId === 'merkleLeafHash').purpose = 'caller-purpose-alias/v1';
  schemasInput.get(publicEntry.source.schemaBundlePath).value.properties.shareCoordinate = { type: 'integer' };
  assert.throws(
    () => extractV3PreimageSource({ contract: snapshotted, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(invalid) }),
    /share coordinate must equal/,
  );
});

test('core registry formats, statuses, ordering, and unique IDs are fail-closed', () => {
  const verify = (preimages, objectTypes) => verifyV3PreimageSourceContract({
    registry: clone(contract.registry),
    schemaDocumentsByPath: contract.schemaDocumentsByPath,
    preimages,
    objectTypes,
  });

  const duplicatePreimages = clone(corePreimages);
  duplicatePreimages.entries.splice(1, 0, { ...duplicatePreimages.entries[0], purpose: 'conflicting-purpose/v1' });
  assert.throws(() => verify(duplicatePreimages, clone(coreObjectTypes)), /core preimage registry entries has duplicate keys/);

  const duplicateObjectTypes = clone(coreObjectTypes);
  duplicateObjectTypes.objectTypes.splice(1, 0, { ...duplicateObjectTypes.objectTypes[0], identityPurpose: 'conflicting-purpose/v1' });
  assert.throws(() => verify(clone(corePreimages), duplicateObjectTypes), /core object-type registry entries has duplicate keys/);

  const unsorted = clone(corePreimages);
  [unsorted.entries[0], unsorted.entries[1]] = [unsorted.entries[1], unsorted.entries[0]];
  assert.throws(() => verify(unsorted, clone(coreObjectTypes)), /core preimage registry entries must be sorted/);

  const wrongFormat = clone(coreObjectTypes);
  wrongFormat.format = 'quantum-vault-v3-object-type-registry/v0';
  assert.throws(() => verify(clone(corePreimages), wrongFormat), /core object-type registry format mismatch/);

  const wrongStatus = clone(corePreimages);
  wrongStatus.status = 'accepted-disabled';
  assert.throws(() => verify(wrongStatus, clone(coreObjectTypes)), /core preimage registry status must be proposed/);
});

test('contract loading rejects oversized, non-regular, symlinked, and escaping registry inputs before decoding', async (t) => {
  const roots = [];
  t.after(async () => {
    await Promise.all(roots.map((path) => rm(path, { force: true, recursive: true })));
  });
  const newRoot = async () => {
    const root = await mkdtemp(join(tmpdir(), 'qv-preimage-source-'));
    roots.push(root);
    return root;
  };
  const registryPathFor = (root) => join(root, 'docs/schema/v3/preimage-sources/registry.json');

  const oversizedRoot = await newRoot();
  await mkdir(join(oversizedRoot, 'docs/schema/v3/preimage-sources'), { recursive: true });
  await writeFile(registryPathFor(oversizedRoot), Buffer.alloc((1024 * 1024) + 1, 0x20));
  await assert.rejects(() => loadV3PreimageSourceContract({ rootDir: oversizedRoot }), /registry\.json exceeds 1048576 bytes/);

  const directoryRoot = await newRoot();
  await mkdir(registryPathFor(directoryRoot), { recursive: true });
  await assert.rejects(() => loadV3PreimageSourceContract({ rootDir: directoryRoot }), /registry\.json must be a regular file/);

  const symlinkContainer = await newRoot();
  const symlinkRoot = join(symlinkContainer, 'root');
  const outside = join(symlinkContainer, 'outside');
  await mkdir(join(outside, 'schema/v3/preimage-sources'), { recursive: true });
  await mkdir(symlinkRoot);
  await symlink(outside, join(symlinkRoot, 'docs'), 'dir');
  await assert.rejects(() => loadV3PreimageSourceContract({ rootDir: symlinkRoot }), /path components must not be symbolic links/);

  const escapingRoot = await newRoot();
  await mkdir(join(escapingRoot, 'docs/schema/v3/preimage-sources'), { recursive: true });
  const escapingRegistry = clone(contract.registry);
  escapingRegistry.supportSchemas[0].bundlePath = 'docs/schema/v3/../outside.schema.json';
  await writeFile(registryPathFor(escapingRoot), JSON.stringify(escapingRegistry));
  await assert.rejects(
    () => loadV3PreimageSourceContract({ rootDir: escapingRoot }),
    /supportSchemas\[0\]\.bundlePath is invalid/,
  );
});

test('ArchiveState extraction validates the closed authoritative schema before canonical framing', () => {
  const source = personalState();
  const extracted = extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: jsonBytes(source) });
  assert.equal(extracted.objectType, 'archive-state');
  assert.equal(extracted.purpose, 'archive-state-id/v1');
  assert.equal(extracted.fields.length, 1);
  assert.equal(extracted.fields[0].type, 'CANONICAL_JCS');
  assert.equal(extracted.fields[0].encodedValueHex, Buffer.from(canonicalizeJsonToBytes(source)).toString('hex'));
  assert.match(extracted.digestValue, /^[0-9a-f]{128}$/);

  const reordered = Object.fromEntries(Object.entries(source).reverse());
  const second = extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: jsonBytes(reordered) });
  assert.equal(second.digestValue, extracted.digestValue);
  assert.deepEqual(second.frameBytes, extracted.frameBytes);

  for (const mutate of [
    (value) => { value.schema = 'quantum-vault-archive-state/v03'; },
    (value) => { value.payloadRef.objectType = 'envelope'; },
    (value) => { value.stateId = '00'.repeat(64); },
    (value) => { value.fields = [{ id: 1, type: 'OCTETS' }]; },
  ]) {
    const invalid = personalState();
    mutate(invalid);
    assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: jsonBytes(invalid) }), /expected const|additional property/);
  }

  const duplicate = Buffer.from(`{"schema":"quantum-vault-archive-state/v3","schema":"quantum-vault-archive-state/v3"}`);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: duplicate }), /Duplicate object key/);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'archive-state-id/v1', sourceBytes: jsonBytes(source) }), /unknown v3 preimage source/);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: jsonBytes(source), artifactBytes: Buffer.alloc(0) }), /forbids hand-injected artifact bytes/);
});

test('preimage extraction rejects shared backing stores before validation or hashing', () => {
  const sourceBytes = jsonBytes(personalState());
  const sharedSource = new Uint8Array(new SharedArrayBuffer(sourceBytes.byteLength));
  sharedSource.set(sourceBytes);
  assert.throws(
    () => extractV3PreimageSource({ contract, preimageId: 'stateId', sourceBytes: sharedSource }),
    /source must not be backed by SharedArrayBuffer/,
  );

  const buildSourceBytes = jsonBytes({ artifactProfileId: 'QV-BUILD-ARTIFACT-BYTES-v1' });
  const sharedArtifact = new Uint8Array(new SharedArrayBuffer(1));
  assert.throws(
    () => extractV3PreimageSource({
      artifactBytes: sharedArtifact,
      contract,
      preimageId: 'buildArtifactId',
      sourceBytes: buildSourceBytes,
    }),
    /artifact must not be backed by SharedArrayBuffer/,
  );
});

test('public-key extraction binds generation, suite, encoding, and whole-octet canonical bytes', () => {
  const source = {
    canonicalPublicKeyBytes: '01'.repeat(1568),
    keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    publicKeyEncodingId: 'ML-KEM-1024-RAW-EK-v1',
    publicKeySuiteId: 'ML-KEM-1024-FIPS203-v1',
  };
  const extracted = extractV3PreimageSource({ contract, preimageId: 'publicKeyRef', sourceBytes: jsonBytes(source) });
  assert.deepEqual(extracted.fields.map(({ id, type }) => ({ id, type })), [
    { id: 1, type: 'ASCII_ID' },
    { id: 2, type: 'ASCII_ID' },
    { id: 3, type: 'ASCII_ID' },
    { id: 4, type: 'OCTETS' },
  ]);
  assert.equal(extracted.fields[3].encodedValueHex, source.canonicalPublicKeyBytes);

  for (const invalid of [
    { ...source, canonicalPublicKeyBytes: '0' },
    { ...source, canonicalPublicKeyBytes: 'AA' },
    { ...source, canonicalPublicKeyBytes: '' },
    { ...source, publicKeySuiteId: 'ML-DSA-87' },
    { ...source, keyObjectGeneration: 'qv-v3' },
    { ...source, publicKeyEncodingId: 'ML-KEM-1024-RAW-v1-candidate' },
    { ...source, publicKeySuite: source.publicKeySuiteId, publicKeySuiteId: undefined },
    { ...source, privateKeyBytes: '00' },
  ]) {
    const bytes = Buffer.from(JSON.stringify(invalid));
    assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'publicKeyRef', sourceBytes: bytes }), /expected const|pattern|minLength|missing required|additional property/);
  }

  const badModulus = { ...source, canonicalPublicKeyBytes: `010d${source.canonicalPublicKeyBytes.slice(4)}` };
  assert.throws(
    () => extractV3PreimageSource({ contract, preimageId: 'publicKeyRef', sourceBytes: jsonBytes(badModulus) }),
    /modulus check/,
  );
});

test('Merkle root extraction enforces exact identifiers, SHA3-512 width, and UINT64 boundaries', () => {
  const makeRoot = (leafCount) => ({
    hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
    leafCount,
    root: 'aa'.repeat(64),
    treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
  });
  const minimum = extractV3PreimageSource({ contract, preimageId: 'merkleRoot', sourceBytes: jsonBytes(makeRoot(1)) });
  const maximum = extractV3PreimageSource({ contract, preimageId: 'merkleRoot', sourceBytes: jsonBytes(makeRoot(255)) });
  assert.equal(minimum.fields[2].encodedValueHex, '0000000000000001');
  assert.equal(maximum.fields[2].encodedValueHex, '00000000000000ff');
  assert.equal(minimum.fields[3].encodedValueHex.length, 128);

  for (const invalid of [
    makeRoot(0),
    makeRoot(256),
    { ...makeRoot(1), leafCount: '1' },
    { ...makeRoot(1), root: 'aa'.repeat(63) },
    { ...makeRoot(1), root: 'AA'.repeat(64) },
    { ...makeRoot(1), treeProfileId: 'qv-static-binary-merkle-sha3-512-v1' },
    { ...makeRoot(1), recursiveTreeHash: 'aa'.repeat(64) },
  ]) {
    assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'merkleRoot', sourceBytes: jsonBytes(invalid) }), /maximum|minimum|expected type|pattern|expected const|additional property/);
  }
});

test('Merkle node and leaf extraction preserve child order and reject index or holder substitution', () => {
  const node = { leftChildHash: '10'.repeat(64), rightChildHash: '20'.repeat(64) };
  const normal = extractV3PreimageSource({ contract, preimageId: 'merkleNodeHash', sourceBytes: jsonBytes(node) });
  const swapped = extractV3PreimageSource({ contract, preimageId: 'merkleNodeHash', sourceBytes: jsonBytes({ leftChildHash: node.rightChildHash, rightChildHash: node.leftChildHash }) });
  assert.notEqual(normal.digestValue, swapped.digestValue);
  assert.equal(normal.fields[0].encodedValueHex, '01');

  const leaf = personalLeaf();
  const extracted = extractV3PreimageSource({ contract, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(leaf) });
  assert.equal(extracted.fields[0].encodedValueHex, '00');
  assert.equal(extracted.fields[1].encodedValueHex, Buffer.from(canonicalizeJsonToBytes(leaf)).toString('hex'));

  for (const mutate of [
    (value) => { value.shareCoordinate = 2; },
    (value) => { value.fragmentIndex = 1; },
    (value) => { value.holderKind = 'participant'; },
    (value) => { value.shareDigest.objectType = 'payload-fragment'; },
    (value) => { value.shareLength = 9007199254740992; },
  ]) {
    const invalid = personalLeaf();
    mutate(invalid);
    assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'merkleLeafHash', sourceBytes: jsonBytes(invalid) }), /coordinate|fragment index|exactly one matching branch|expected const|safe integer|maximum/);
  }
});

test('ParticipantSet extraction enforces unsigned-byte roster order and unique authentication keys', () => {
  const source = participantSet();
  const extracted = extractV3PreimageSource({ contract, preimageId: 'participantSetId', sourceBytes: jsonBytes(source) });
  assert.match(extracted.digestValue, /^[0-9a-f]{128}$/);

  const reversed = participantSet();
  reversed.participants.reverse();
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'participantSetId', sourceBytes: jsonBytes(reversed) }), /strictly unsigned-byte sorted/);

  const duplicateKey = participantSet();
  duplicateKey.participants[1].authenticationKeyRef = clone(duplicateKey.participants[0].authenticationKeyRef);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'participantSetId', sourceBytes: jsonBytes(duplicateKey) }), /authentication key references must be unique/);
});

test('CeremonyResult and CustodyCohort semantic joins fail before framing', () => {
  const ceremony = ceremonyResult();
  assert.match(extractV3PreimageSource({ contract, preimageId: 'ceremonyResultId', sourceBytes: jsonBytes(ceremony) }).digestValue, /^[0-9a-f]{128}$/);
  for (const mutate of [
    (value) => { value.sessionNonce = value.distributionNonce; },
    (value) => { value.fragmentCount = 4; },
    (value) => { value.shareThreshold = 3; },
  ]) {
    const invalid = ceremonyResult();
    mutate(invalid);
    assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'ceremonyResultId', sourceBytes: jsonBytes(invalid) }), /nonces must differ|cardinalities must agree|threshold must be less/);
  }
  const rebind = ceremonyResult();
  rebind.ceremonyKind = 'state-rebind';
  rebind.predecessorCohortRef = ref('custody-cohort', 'a7');
  rebind.predecessorShareEpoch = 3;
  rebind.shareEpoch = 2;
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'ceremonyResultId', sourceBytes: jsonBytes(rebind) }), /epoch must equal/);

  const cohort = personalCohort();
  assert.match(extractV3PreimageSource({ contract, preimageId: 'cohortId', sourceBytes: jsonBytes(cohort) }).digestValue, /^[0-9a-f]{128}$/);
  cohort.fragmentCount = 4;
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'cohortId', sourceBytes: jsonBytes(cohort) }), /cardinalities must agree/);
  const halfRostered = personalCohort();
  halfRostered.participantSetRef = ref('participant-set', 'a8');
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'cohortId', sourceBytes: jsonBytes(halfRostered) }), /exactly one matching branch/);
});

test('RecoveryRoute extraction is closed and alias-free', () => {
  const route = {
    archiveId: '11'.repeat(32),
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    routeNonce: '12'.repeat(32),
    schema: 'quantum-vault-recovery-route/v3',
    thresholdSlotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
    version: 3,
  };
  assert.match(extractV3PreimageSource({ contract, preimageId: 'recoveryRouteId', sourceBytes: jsonBytes(route) }).digestValue, /^[0-9a-f]{128}$/);
  const alias = { ...route, thresholdSlotSuiteId: 'threshold-32-kmac256-aes-kw' };
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'recoveryRouteId', sourceBytes: jsonBytes(alias) }), /expected const/);
});

test('build-artifact extraction requires the separate bounded artifact input exactly once', () => {
  const source = { artifactProfileId: 'QV-BUILD-ARTIFACT-BYTES-v1' };
  const empty = extractV3PreimageSource({ contract, preimageId: 'buildArtifactId', sourceBytes: jsonBytes(source), artifactBytes: Buffer.alloc(0) });
  const one = extractV3PreimageSource({ contract, preimageId: 'buildArtifactId', sourceBytes: jsonBytes(source), artifactBytes: Buffer.from([0]) });
  assert.notEqual(empty.digestValue, one.digestValue);
  assert.equal(empty.fields[1].encodedValueHex, '');
  const maximum = extractV3PreimageSource({
    artifactBytes: Buffer.alloc(16777216),
    contract,
    preimageId: 'buildArtifactId',
    sourceBytes: jsonBytes(source),
  });
  assert.equal(maximum.fields[1].encodedValueHex.length, 33554432);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'buildArtifactId', sourceBytes: jsonBytes(source) }), /requires artifact bytes/);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'buildArtifactId', sourceBytes: jsonBytes({ ...source, artifactBytes: '00' }), artifactBytes: Buffer.from([0]) }), /additional property/);
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'buildArtifactId', sourceBytes: jsonBytes(source), artifactBytes: Buffer.alloc(16777217) }), /outside the implementation bound/);
});

test('representation-entry extraction binds its domain, exact UINT64 length, and every entry byte', () => {
  const artifactBytes = Buffer.from([0x00, 0x80, 0xff]);
  const extracted = extractV3PreimageSource({
    artifactBytes,
    contract,
    preimageId: 'representationEntryId',
    sourceBytes: jsonBytes({ encodedLength: artifactBytes.byteLength }),
  });
  assert.equal(extracted.objectType, 'representation-entry');
  assert.equal(extracted.purpose, 'representation-entry-id/v1');
  assert.equal(Buffer.from(extracted.fields[0].encodedValueHex, 'hex').toString('ascii'), 'QV-REPRESENTATION-ENTRY-BYTES-v1');
  assert.equal(extracted.fields[1].encodedValueHex, '0000000000000003');
  assert.equal(extracted.fields[2].encodedValueHex, '0080ff');

  const empty = extractV3PreimageSource({
    artifactBytes: Buffer.alloc(0),
    contract,
    preimageId: 'representationEntryId',
    sourceBytes: jsonBytes({ encodedLength: 0 }),
  });
  assert.equal(empty.fields[1].encodedValueHex, '0000000000000000');
  assert.equal(empty.fields[2].encodedValueHex, '');

  const substituted = extractV3PreimageSource({
    artifactBytes: Buffer.from([0x00, 0x80, 0xfe]),
    contract,
    preimageId: 'representationEntryId',
    sourceBytes: jsonBytes({ encodedLength: 3 }),
  });
  assert.notEqual(substituted.digestValue, extracted.digestValue);

  assert.throws(
    () => extractV3PreimageSource({
      artifactBytes,
      contract,
      preimageId: 'representationEntryId',
      sourceBytes: jsonBytes({ encodedLength: 2 }),
    }),
    /encoded length differs from exact entry bytes/,
  );
  assert.throws(
    () => extractV3PreimageSource({
      contract,
      preimageId: 'representationEntryId',
      sourceBytes: jsonBytes({ encodedLength: 3 }),
    }),
    /encoded length differs from exact entry bytes/,
  );
  assert.throws(
    () => extractV3PreimageSource({
      artifactBytes: Buffer.alloc(0),
      contract,
      preimageId: 'representationEntryId',
      sourceBytes: jsonBytes({ encodedLength: 17179869184 }),
    }),
    /encoded length differs from exact entry bytes/,
  );
  assert.throws(
    () => extractV3PreimageSource({
      artifactBytes: Buffer.alloc(16 * 1024 * 1024 + 1),
      contract,
      preimageId: 'representationEntryId',
      sourceBytes: jsonBytes({ encodedLength: 16 * 1024 * 1024 + 1 }),
    }),
    /artifact exceeds the 16777216-byte groundwork-only copy limit/,
  );
  assert.throws(
    () => extractV3PreimageSource({
      artifactBytes: Buffer.alloc(0),
      contract,
      preimageId: 'representationEntryId',
      sourceBytes: Buffer.alloc(4097, 0x20),
    }),
    /source exceeds the 4096-byte groundwork-only copy limit/,
  );
  for (const source of [
    { encodedLength: 17179869185 },
    { encodedLength: '3' },
    { encodedLength: 3, entryBytes: '0080ff' },
  ]) {
    assert.throws(
      () => extractV3PreimageSource({
        artifactBytes,
        contract,
        preimageId: 'representationEntryId',
        sourceBytes: jsonBytes(source),
      }),
      /maximum|expected type|additional property/,
    );
  }
});

test('representation manifest enforces the frozen ASCII portability and complete QVRP bounds', async () => {
  const vector = JSON.parse(await readFile(
    'docs/schema/corpus/v3/preimages/representationManifestRef.source.json',
    'utf8',
  ));
  const extract = (source) => extractV3PreimageSource({
    contract,
    preimageId: 'representationManifestRef',
    sourceBytes: jsonBytes(source),
  });
  assert.equal(extract(vector.source).objectType, 'representation-manifest');

  const caseCollision = structuredClone(vector.source);
  caseCollision.entries[1].logicalName = 'A.TXT';
  assert.throws(() => extract(caseCollision), /unique under ASCII case folding/);

  const deviceName = structuredClone(vector.source);
  deviceName.entries[0].logicalName = 'CON.txt';
  assert.throws(() => extract(deviceName), /reserved device basename/);

  const tooManySegments = structuredClone(vector.source);
  tooManySegments.entries[0].logicalName = Array.from({ length: 33 }, () => 'a').join('/');
  assert.throws(() => extract(tooManySegments), /pattern|forbidden path segment/);

  const framingOverflow = structuredClone(vector.source);
  framingOverflow.entries = [structuredClone(framingOverflow.entries[0])];
  framingOverflow.entries[0].length = 17179869184;
  assert.throws(() => extract(framingOverflow), /stream framing exceeds/);

  const empty = structuredClone(vector.source);
  empty.entries = [];
  assert.throws(() => extract(empty), /minItems 1/);

  for (const logicalName of ['.hidden', 'name.', 'name ', 'a b.txt', 'a//b', 'a\\b', 'é.txt']) {
    const rejected = structuredClone(vector.source);
    rejected.entries = [structuredClone(rejected.entries[0])];
    rejected.entries[0].logicalName = logicalName;
    assert.throws(() => extract(rejected), /pattern|printable ASCII|forbidden path segment/);
  }
});

test('package-object dispatch validates the exact role schema before deriving either field', () => {
  const source = testEvidence();
  const extracted = extractV3PreimageSource({ contract, preimageId: 'packageObjectId', sourceBytes: jsonBytes(source) });
  assert.equal(Buffer.from(extracted.fields[0].encodedValueHex, 'hex').toString('ascii'), 'test-evidence');
  assert.equal(extracted.fields[1].encodedValueHex, Buffer.from(canonicalizeJsonToBytes(source)).toString('hex'));

  const unsupported = { ...source, objectType: 'local-capability-report' };
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'packageObjectId', sourceBytes: jsonBytes(unsupported) }), /source object type is unsupported/);
  const substituted = { ...source, objectType: 'audit-scope' };
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'packageObjectId', sourceBytes: jsonBytes(substituted) }), /missing required|additional property/);
  const injected = { ...source, packageObjectId: '00'.repeat(64) };
  assert.throws(() => extractV3PreimageSource({ contract, preimageId: 'packageObjectId', sourceBytes: jsonBytes(injected) }), /additional property/);
});

test('the G0 preimage contract has no guessed or residual frame', () => {
  assert.deepEqual(summarizeV3PreimageSourceContract(contract).residuals, []);
});

test('all nine formerly residual preimages reject structural substitution or change identity', async () => {
  const loadCase = async (id) => {
    const vector = JSON.parse(await readFile(`docs/schema/corpus/v3/preimages/${id}.source.json`, 'utf8'));
    return {
      artifactBytes: vector.artifactBytesHex === null ? undefined : Buffer.from(vector.artifactBytesHex, 'hex'),
      source: vector.source,
    };
  };
  const extract = (id, value) => extractV3PreimageSource({
    artifactBytes: value.artifactBytes,
    contract,
    preimageId: id,
    sourceBytes: jsonBytes(value.source),
  });

  const closure = await loadCase('closureCommitment');
  closure.source.dependencies.pop();
  assert.throws(() => extract('closureCommitment', closure), /absent from dependencies/);

  for (const id of ['envelopeId', 'payloadId']) {
    const framed = await loadCase(id);
    framed.artifactBytes = Buffer.concat([framed.artifactBytes, Buffer.from([0])]);
    assert.throws(() => extract(id, framed), /length mismatch|trailing bytes/);
  }

  const fragment = await loadCase('fragmentCommitment');
  fragment.source.encodedLength += 1;
  assert.throws(() => extract('fragmentCommitment', fragment), /encoded length differs/);

  for (const [offset, replacement, pattern] of [
    [0, 0, /QVFR magic/],
    [5, 2, /version or flags/],
    [7, 1, /version or flags/],
    [9, 2, /codec, field width, or reserved/],
    [10, 1, /index differs/],
    [11, 1, /recovery geometry/],
    [12, 2, /recovery geometry/],
    [13, 7, /codec, field width, or reserved/],
    [15, 1, /codec, field width, or reserved/],
    [19, 1, /symbol size/],
  ]) {
    const malformed = await loadCase('fragmentCommitment');
    malformed.artifactBytes[offset] = replacement;
    assert.throws(() => extract('fragmentCommitment', malformed), pattern);
  }

  const zeroOriginalLength = await loadCase('fragmentCommitment');
  zeroOriginalLength.artifactBytes.fill(0, 20, 28);
  assert.throws(() => extract('fragmentCommitment', zeroOriginalLength), /original length/);

  const wrongBlockCount = await loadCase('fragmentCommitment');
  wrongBlockCount.artifactBytes[35] = 2;
  assert.throws(() => extract('fragmentCommitment', wrongBlockCount), /block count or total geometry/);

  const snapshot = await loadCase('packageSnapshotId');
  snapshot.source.snapshotStage = 'post-acceptance';
  assert.throws(() => extract('packageSnapshotId', snapshot), /stage\/profile pair is unregistered/);

  const description = await loadCase('publicDescriptionRef');
  description.source.disclosureAcknowledged = false;
  assert.throws(() => extract('publicDescriptionRef', description), /expected const true/);

  const representation = await loadCase('representationManifestRef');
  representation.source.entries[0].logicalName = '../escape';
  assert.throws(
    () => extract('representationManifestRef', representation),
    /does not match pattern|forbidden path segment/,
  );

  const share = await loadCase('shareCommitment');
  share.artifactBytes[8] = 2;
  assert.throws(() => extract('shareCommitment', share), /body coordinate differs/);

  const request = await loadCase('signatureRequestMatchingDigest');
  const originalRequest = extract('signatureRequestMatchingDigest', request);
  request.source.purpose = 'archive-state-approval';
  const substitutedRequest = extract('signatureRequestMatchingDigest', request);
  assert.notEqual(substitutedRequest.digestValue, originalRequest.digestValue);
});


test('closure source extraction rejects private inventory and the obsolete profile', async () => {
  const { source } = JSON.parse(await readFile(
    'docs/schema/corpus/v3/preimages/closureCommitment.source.json', 'utf8',
  ));
  const extract = (value) => extractV3PreimageSource({
    contract, preimageId: 'closureCommitment', sourceBytes: jsonBytes(value),
  });
  assert.equal(source.requiredRoots.length, 4);
  assert.doesNotThrow(() => extract(source));
  for (const objectType of ['representation-manifest', 'representation-entry']) {
    const injected = structuredClone(source);
    injected.dependencies.push({
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue: 'ab'.repeat(64), objectType,
    });
    injected.dependencies.sort((a, b) => a.objectType < b.objectType ? -1 : 1);
    assert.throws(() => extract(injected), /cannot inventory.*private representation objects/);
  }
  assert.throws(() => extract({ ...source,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1',
  }));
});
