import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import {
  runRegistryCheck,
  verifyRegistryDocuments,
} from '../../scripts/verify-registries.mjs';
import { createSchemaRegistry } from '../../scripts/lib/json-schema-lite.mjs';

const registryDir = resolve('docs/schema/v3/registry');

async function loadDocuments() {
  const readJson = async (name) => JSON.parse(await readFile(resolve(registryDir, name), 'utf8'));
  return {
    algorithms: await readJson('algorithms.json'),
    objectTypes: await readJson('object-types.json'),
    preimages: await readJson('preimages.json'),
    errorCodes: await readJson('error-codes.json'),
    signaturePurposes: await readJson('signature-purposes.json'),
    schemas: {
      archiveState: await readJson('../archive-state.schema.json'),
      custodyCohort: await readJson('../custody-cohort.schema.json'),
      commonTypes: await readJson('../common-types.schema.json'),
    },
  };
}

test('v3 candidate registries are closed and cross-consistent', async () => {
  const report = await runRegistryCheck();
  assert.equal(report.algorithms, 8);
  assert.equal(report.profiles, 5);
  assert.equal(report.objectTypes, 52);
  assert.equal(report.preimages, 23);
  assert.equal(report.signatureRows, 19);
});

test('payload and QVFR preimages use their exact distinct frame bounds', async () => {
  const documents = await loadDocuments();
  const maximumPayloadFrameBytes = (16 * 1024 * 1024 * 1024)
    + (16_384 * (8 + 16))
    + (1024 * 1024)
    + 24;
  assert.equal(maximumPayloadFrameBytes, 17_181_311_000);
  const payloadField = documents.preimages.entries.find((entry) => entry.id === 'payloadId')
    .fields.find((field) => field.source?.kind === 'external-artifact-bytes');
  assert.equal(payloadField.source.maximumBytes, maximumPayloadFrameBytes);
  const fragmentField = documents.preimages.entries.find((entry) => entry.id === 'fragmentCommitment')
    .fields.find((field) => field.source?.kind === 'external-artifact-bytes');
  assert.deepEqual(fragmentField.source, {
    kind: 'external-artifact-bytes',
    maximumBytes: 8_590_659_620,
    minimumBytes: 4_132,
  });

  const mutation = await loadDocuments();
  mutation.preimages.entries.find((entry) => entry.id === 'payloadId')
    .fields.find((field) => field.source?.kind === 'external-artifact-bytes')
    .source.maximumBytes += 1;
  assert.throws(
    () => verifyRegistryDocuments(mutation),
    /payloadId must use the exact maximum payload-frame length/,
  );
});

test('coordinated core promotion requires every active preimage contract to remain complete', async () => {
  const documents = await loadDocuments();
  assert.throws(
    () => verifyRegistryDocuments(documents, { validationMode: 'accepted-disabled' }),
    /status is invalid for accepted-disabled/,
  );

  for (const registry of [documents.algorithms, documents.objectTypes, documents.preimages, documents.errorCodes, documents.signaturePurposes]) {
    registry.status = 'accepted-disabled';
  }
  for (const entry of [
    ...documents.algorithms.algorithms,
    ...documents.algorithms.profiles,
    ...documents.objectTypes.objectTypes,
    ...documents.preimages.entries,
    ...documents.signaturePurposes.purposes,
  ]) {
    if (entry.eligibility === 'proposed-disabled') entry.eligibility = 'accepted-disabled';
  }
  assert.doesNotThrow(
    () => verifyRegistryDocuments(documents, { validationMode: 'accepted-disabled' }),
  );

  documents.preimages.entries.find((entry) => entry.id === 'payloadId').conformanceVector = null;
  assert.throws(
    () => verifyRegistryDocuments(documents, { validationMode: 'accepted-disabled' }),
    /conformanceVector must be an object/,
  );
});

test('core registry rejects the retired NESTED_FRAME type in proposed groundwork', async () => {
  const documents = await loadDocuments();
  documents.preimages.entries.find((entry) => entry.id === 'buildArtifactId').fields[0].type = 'NESTED_FRAME';
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /unknown field type NESTED_FRAME/,
  );
});

test('registry pins preserve candidate promotion while accepted-disabled mode rejects residual proposed entries', async () => {
  const documents = await loadDocuments();
  for (const registry of [documents.algorithms, documents.objectTypes, documents.preimages, documents.errorCodes, documents.signaturePurposes]) {
    registry.status = 'accepted-disabled';
  }
  for (const entry of [
    ...documents.algorithms.algorithms,
    ...documents.algorithms.profiles,
    ...documents.objectTypes.objectTypes,
    ...documents.preimages.entries,
    ...documents.signaturePurposes.purposes,
  ]) {
    if (entry.eligibility === 'proposed-disabled') entry.eligibility = 'accepted-disabled';
  }
  verifyRegistryDocuments(documents, { validationMode: 'progress' });
  documents.algorithms.algorithms[0].eligibility = 'proposed-disabled';
  assert.throws(
    () => verifyRegistryDocuments(documents, { validationMode: 'accepted-disabled' }),
    /phase/,
  );

  const reservationMutation = await loadDocuments();
  reservationMutation.algorithms.algorithms[0].eligibility = 'reserved-disabled';
  assert.throws(
    () => verifyRegistryDocuments(reservationMutation, { validationMode: 'progress' }),
    /algorithms transition-invariant registry contract digest mismatch/,
  );
});

test('v3 registry gives release-evidence roles one typed package-object identity family', async () => {
  const documents = await loadDocuments();
  const evidenceType = documents.objectTypes.objectTypes.find(
    (entry) => entry.id === 'implementation-manifest',
  );
  evidenceType.identityFamily = 'build-artifact';
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /identity family purpose mismatch|identity purpose is not owned by its family/,
  );

  const missing = await loadDocuments();
  missing.objectTypes.objectTypes = missing.objectTypes.objectTypes.filter(
    (entry) => entry.id !== 'release-evidence-snapshot',
  );
  assert.throws(
    () => verifyRegistryDocuments(missing),
    /release-evidence object type release-evidence-snapshot must be owned by ADR 015/,
  );
});

test('v3 registry closes the Merkle profile and frame references', async () => {
  const documents = await loadDocuments();
  documents.algorithms.profiles = documents.algorithms.profiles.filter(
    (entry) => entry.id !== 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
  );
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /Merkle tree profile must have ADR 002 as its single owner/,
  );
});

test('v3 registry rejects removal of the ML-KEM acceptance-key commitment', async () => {
  const documents = await loadDocuments();
  const slot = documents.algorithms.profiles.find((entry) => entry.id === 'ml-kem-recipient');
  slot.requiredMembers = slot.requiredMembers.filter((member) => member !== 'recipientAcceptanceKeyRef');
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /ML-KEM slot must bind recipientAcceptanceKeyRef/,
  );
});

test('v3 registry pins Merkle splitting and contiguous capsule coordinates', async () => {
  const mutations = [
    {
      expected: /algorithms transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.algorithms.profiles.find(
          (entry) => entry.id === 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
        ).splitRule = 'duplicate-last-leaf';
      },
    },
    {
      expected: /algorithms transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.algorithms.profiles.find(
          (entry) => entry.id === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
        ).mapping.shareCoordinate = 'capsuleIndex';
      },
    },
  ];
  for (const { expected, mutate } of mutations) {
    const documents = await loadDocuments();
    mutate(documents);
    assert.throws(() => verifyRegistryDocuments(documents), expected);
  }
});

test('v3 registry pins the complete ML-KEM slot member contract', async () => {
  for (const mutateMembers of [
    (members) => members.filter((member) => member !== 'wrappedDEK'),
    (members) => members.map((member) => (member === 'wrappedDEK' ? 'wrappedKey' : member)).sort(),
  ]) {
    const documents = await loadDocuments();
    const slot = documents.algorithms.profiles.find((entry) => entry.id === 'ml-kem-recipient');
    slot.requiredMembers = mutateMembers(slot.requiredMembers);
    assert.throws(
      () => verifyRegistryDocuments(documents),
      /algorithms transition-invariant registry contract digest mismatch/,
    );
  }
});

test('v3 registry pins nested object-type, preimage, signature-purpose, and error semantics', async () => {
  const mutations = [
    {
      expected: /objectTypes transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.objectTypes.objectTypes.find((entry) => entry.id === 'public-description')
          .ownerAdr = '006';
      },
    },
    {
      expected: /preimages transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.preimages.entries.find((entry) => entry.id === 'merkleRoot')
          .fields[3].semantic = 'exact 32-byte recursive tree hash';
      },
    },
    {
      expected: /signaturePurposes transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.signaturePurposes.purposes.find(
          (entry) => entry.purpose === 'archive-state-approval',
        ).enablementAdrs = ['100'];
      },
    },
    {
      expected: /errorCodes transition-invariant registry contract digest mismatch/,
      mutate(documents) {
        documents.errorCodes.errorCodes.find((entry) => entry.id === 'context-mismatch')
          .ownerAdr = '010';
      },
    },
  ];
  for (const { expected, mutate } of mutations) {
    const documents = await loadDocuments();
    mutate(documents);
    assert.throws(() => verifyRegistryDocuments(documents), expected);
  }
});

test('v3 registry rejects inventory-only snapshot identity and ObjectBag promotion', async () => {
  const documents = await loadDocuments();
  documents.preimages.entries.find((entry) => entry.id === 'packageSnapshotId').forbiddenIdentity = null;
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /inventory-only package identity must be forbidden/,
  );

  const second = await loadDocuments();
  second.objectTypes.objectBagPolicy.claimEligible = true;
  assert.throws(
    () => verifyRegistryDocuments(second),
    /ObjectBag must be claim-ineligible/,
  );
});

test('v3 registry rejects a preimage cycle', async () => {
  const documents = await loadDocuments();
  documents.preimages.entries.find((entry) => entry.id === 'payloadId').dependsOn = ['stateId'];
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /preimage dependency cycle/,
  );
});

test('v3 candidate schemas accept exact personal state/cohort shapes and reject widening', async () => {
  const { schemas } = await loadDocuments();
  const schemaRegistry = createSchemaRegistry([
    { uri: schemas.commonTypes.$id, schema: schemas.commonTypes },
    { uri: schemas.archiveState.$id, schema: schemas.archiveState },
    { uri: schemas.custodyCohort.$id, schema: schemas.custodyCohort },
  ]);
  const digestValue = '00'.repeat(64);
  const ref = (objectType) => ({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue,
    objectType,
  });
  const state = {
    archiveApprovalPolicyRef: null,
    archiveId: '00'.repeat(32),
    archiveStateProfileId: 'QV-ARCHIVE-STATE-v1',
    canonicalizationProfileId: 'QV-JSON-RFC8785-v1',
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    disclosurePolicyId: 'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1',
    envelopeRef: ref('envelope'),
    formatGeneration: 3,
    governanceRootRef: null,
    minimumDisclosureProfileId: 'QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1',
    operatingProfileId: 'QV-OPERATING-PERSONAL-BACKUP-v1',
    payloadRef: ref('immutable-payload'),
    publicDescriptionRef: null,
    representationManifestRef: ref('representation-manifest'),
    representationProfileId: 'QV-PRIVATE-REPRESENTATION-v1',
    schema: 'quantum-vault-archive-state/v3',
    version: 3,
  };
  const cohort = {
    archiveId: state.archiveId,
    ceremonyResultRef: null,
    custodySchemeId: 'dealer-shamir',
    distributionNonce: '01'.repeat(32),
    fragmentCount: 3,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount: 2,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 3,
    participantSetRef: null,
    recoveryRouteRef: ref('recovery-route'),
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 3,
      root: digestValue,
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount: 3,
    shareEpoch: 0,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    shareThreshold: 2,
    stateRef: ref('archive-state'),
    version: 3,
  };

  schemaRegistry.validate(schemas.archiveState.$id, state);
  for (const field of ['cryptoSuiteId', 'representationProfileId']) {
    for (const value of ['UNKNOWN-v1', state[field === 'cryptoSuiteId' ? 'representationProfileId' : 'cryptoSuiteId']]) {
      assert.throws(() => schemaRegistry.validate(schemas.archiveState.$id, { ...state, [field]: value }));
    }
  }
  schemaRegistry.validate(schemas.archiveState.$id, {
    ...state,
    archiveApprovalPolicyRef: ref('archive-approval-policy'),
    governanceRootRef: ref('governance-root'),
    operatingProfileId: 'QV-OPERATING-AUDITED-ARCHIVE-v1',
  });
  schemaRegistry.validate(schemas.custodyCohort.$id, cohort);
  assert.throws(
    () => schemaRegistry.validate(schemas.archiveState.$id, { ...state, predecessorRef: null }),
    /additional property predecessorRef/,
  );
  assert.throws(
    () => schemaRegistry.validate(schemas.archiveState.$id, {
      ...state,
      governanceRootRef: ref('governance-root'),
    }),
    /expected exactly one matching branch/,
  );
  assert.throws(
    () => schemaRegistry.validate(schemas.custodyCohort.$id, { ...cohort, participantSetRef: ref('participant-set') }),
    /expected exactly one matching branch/,
  );
});

test('v3 registry rejects widening the personal profile to permit null governance for long-term archives', async () => {
  const documents = await loadDocuments();
  documents.schemas.archiveState.allOf[0].oneOf[0].properties.operatingProfileId = {
    enum: [
      'QV-OPERATING-LONG-TERM-ARCHIVE-v1',
      'QV-OPERATING-PERSONAL-BACKUP-v1',
    ],
  };
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /personal profile branch.*operatingProfileId|operating profile mismatch/,
  );
});

test('v3 registry rejects a mis-typed custody reference definition', async () => {
  const documents = await loadDocuments();
  documents.schemas.custodyCohort.$defs.ceremonyResultRef
    .allOf[1].properties.objectType.const = 'participant-set';
  assert.throws(
    () => verifyRegistryDocuments(documents),
    /ceremonyResultRef must constrain objectType to custody-ceremony-result/,
  );
});

test('v3 registry pins the complete authoritative control-schema contract and resource bounds', async () => {
  const mutations = [
    (documents) => {
      documents.schemas.archiveState.properties.archiveId.$ref = 'common-types.schema.json#/$defs/asciiId';
    },
    (documents) => {
      documents.schemas.custodyCohort.properties.shareThreshold.minimum = 0;
    },
    (documents) => {
      documents.schemas.commonTypes.$defs.asciiId.maxLength = 1024;
    },
  ];
  for (const mutate of mutations) {
    const documents = await loadDocuments();
    mutate(documents);
    assert.throws(
      () => verifyRegistryDocuments(documents),
      /authoritative schema contract digest mismatch/,
    );
  }
});
