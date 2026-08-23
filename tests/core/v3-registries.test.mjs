import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import {
  runV3RegistryCheck,
  verifyV3RegistryDocuments,
} from '../../scripts/verify-v3-registries.mjs';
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
  const report = await runV3RegistryCheck();
  assert.equal(report.algorithms, 6);
  assert.equal(report.preimages, 22);
  assert.equal(report.signatureRows, 18);
});

test('v3 registry rejects removal of the ML-KEM acceptance-key commitment', async () => {
  const documents = await loadDocuments();
  const slot = documents.algorithms.profiles.find((entry) => entry.id === 'ml-kem-recipient');
  slot.requiredMembers = slot.requiredMembers.filter((member) => member !== 'recipientAcceptanceKeyRef');
  assert.throws(
    () => verifyV3RegistryDocuments(documents),
    /ML-KEM slot must bind recipientAcceptanceKeyRef/,
  );
});

test('v3 registry rejects inventory-only snapshot identity and ObjectBag promotion', async () => {
  const documents = await loadDocuments();
  documents.preimages.entries.find((entry) => entry.id === 'packageSnapshotId').forbiddenIdentity = null;
  assert.throws(
    () => verifyV3RegistryDocuments(documents),
    /inventory-only package identity must be forbidden/,
  );

  const second = await loadDocuments();
  second.objectTypes.objectBagPolicy.claimEligible = true;
  assert.throws(
    () => verifyV3RegistryDocuments(second),
    /ObjectBag must be claim-ineligible/,
  );
});

test('v3 registry rejects a preimage cycle', async () => {
  const documents = await loadDocuments();
  documents.preimages.entries.find((entry) => entry.id === 'payloadId').dependsOn = ['stateId'];
  assert.throws(
    () => verifyV3RegistryDocuments(documents),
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
    representationProfileId: 'candidate-representation',
    schema: 'quantum-vault-archive-state/v3',
    version: 3,
  };
  const cohort = {
    archiveId: state.archiveId,
    ceremonyResultRef: null,
    custodySchemeId: 'dealer-shamir',
    distributionNonce: '01'.repeat(32),
    fragmentCount: 1,
    fragmentProfileId: 'candidate-fragment',
    fragmentRecoveryCount: 1,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 1,
    participantSetRef: null,
    recoveryRouteRef: ref('recovery-route'),
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: {
      hashAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
      leafCount: 1,
      root: digestValue,
      treeProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    },
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount: 1,
    shareEpoch: 0,
    shareProfileId: 'candidate-share',
    shareThreshold: 1,
    stateRef: ref('archive-state'),
    version: 3,
  };

  schemaRegistry.validate(schemas.archiveState.$id, state);
  schemaRegistry.validate(schemas.custodyCohort.$id, cohort);
  assert.throws(
    () => schemaRegistry.validate(schemas.archiveState.$id, { ...state, predecessorRef: null }),
    /additional property predecessorRef/,
  );
  assert.throws(
    () => schemaRegistry.validate(schemas.custodyCohort.$id, { ...cohort, participantSetRef: ref('participant-set') }),
    /expected exactly one matching branch/,
  );
});
