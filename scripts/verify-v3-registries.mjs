import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ELIGIBILITY = new Set(['proposed-disabled', 'reserved-disabled']);
const VALUE_TYPES = new Set(['ASCII_ID', 'BOOLEAN', 'CANONICAL_JCS', 'NESTED_FRAME', 'NULL', 'OCTETS', 'UINT64']);
const OWNER_ADR = /^\d{3}$/;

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

function indexUniqueSorted(entries, keyFor, label) {
  assert(Array.isArray(entries), `${label} must be an array`);
  const keys = entries.map(keyFor);
  assert(keys.every((key) => typeof key === 'string' && key.length > 0), `${label} contains an invalid key`);
  assert(new Set(keys).size === keys.length, `${label} contains duplicate keys`);
  assert(sameJson(keys, [...keys].sort(compareText)), `${label} must be sorted by key`);
  return new Map(entries.map((entry, index) => [keys[index], entry]));
}

function validateOwnedEntries(entries, label) {
  for (const entry of entries) {
    assert(OWNER_ADR.test(entry.ownerAdr), `${label} ${entry.id || entry.purpose} has invalid ownerAdr`);
    assert(ELIGIBILITY.has(entry.eligibility), `${label} ${entry.id || entry.purpose} has invalid eligibility`);
  }
}

function validateClosedMembers(entry, label) {
  if (entry.requiredMembers == null) return;
  assert(Array.isArray(entry.requiredMembers) && entry.requiredMembers.length > 0, `${label} requiredMembers must be nonempty`);
  assert(new Set(entry.requiredMembers).size === entry.requiredMembers.length, `${label} requiredMembers contain duplicates`);
  assert(sameJson(entry.requiredMembers, [...entry.requiredMembers].sort(compareText)), `${label} requiredMembers must use canonical JCS order`);
}

function findCycle(entries) {
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  const states = new Map();
  const stack = [];

  function visit(id) {
    states.set(id, 'visiting');
    stack.push(id);
    for (const dependency of byId.get(id).dependsOn) {
      if (states.get(dependency) === 'visiting') {
        const start = stack.indexOf(dependency);
        return [...stack.slice(start), dependency];
      }
      if (states.get(dependency) !== 'visited') {
        const cycle = visit(dependency);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    states.set(id, 'visited');
    return null;
  }

  for (const id of [...byId.keys()].sort(compareText)) {
    if (!states.has(id)) {
      const cycle = visit(id);
      if (cycle) return cycle;
    }
  }
  return null;
}

export function verifyV3RegistryDocuments({ algorithms, objectTypes, preimages, errorCodes, signaturePurposes, schemas }) {
  assert(algorithms.format === 'quantum-vault-v3-algorithm-registry/v1', 'algorithm registry format mismatch');
  assert(objectTypes.format === 'quantum-vault-v3-object-type-registry/v1', 'object-type registry format mismatch');
  assert(preimages.format === 'quantum-vault-v3-preimage-registry/v1', 'preimage registry format mismatch');
  assert(errorCodes.format === 'quantum-vault-v3-error-code-registry/v1', 'error-code registry format mismatch');
  assert(signaturePurposes.format === 'quantum-vault-v3-signature-purpose-registry/v1', 'signature-purpose registry format mismatch');
  for (const document of [algorithms, objectTypes, preimages, errorCodes, signaturePurposes]) {
    assert(document.status === 'proposed', `${document.format} must remain proposed`);
  }

  const algorithmIndex = indexUniqueSorted(algorithms.algorithms, (entry) => entry.id, 'algorithms');
  const profileIndex = indexUniqueSorted(algorithms.profiles, (entry) => entry.id, 'profiles');
  validateOwnedEntries(algorithms.algorithms, 'algorithm');
  validateOwnedEntries(algorithms.profiles, 'profile');
  for (const profile of algorithms.profiles) validateClosedMembers(profile, `profile ${profile.id}`);
  assert(algorithmIndex.get('QV-DIGEST-SHA3-512-v1')?.outputBytes === 64, 'core digest must be the exact 64-byte SHA3-512 profile');

  const mlKemSlot = profileIndex.get('ml-kem-recipient');
  assert(mlKemSlot, 'ml-kem-recipient slot profile is missing');
  assert(mlKemSlot.requiredMembers.includes('recipientKeyRef'), 'ML-KEM slot must bind recipientKeyRef');
  assert(mlKemSlot.requiredMembers.includes('recipientAcceptanceKeyRef'), 'ML-KEM slot must bind recipientAcceptanceKeyRef');
  assert(mlKemSlot.forbiddenMembers.includes('recoveryRouteRef'), 'ML-KEM slot must reject recoveryRouteRef');
  const thresholdSlot = profileIndex.get('threshold-recovery');
  assert(thresholdSlot?.requiredMembers.includes('recoveryRouteRef'), 'threshold slot must bind recoveryRouteRef');
  assert(thresholdSlot.forbiddenMembers.includes('recipientAcceptanceKeyRef'), 'threshold slot must reject recipientAcceptanceKeyRef');
  assert(profileIndex.get('QV-CONTIGUOUS-CAPSULE-INDEX-v1')?.ownerAdr === '006', 'index profile must have ADR 006 as its single owner');

  const objectTypeIndex = indexUniqueSorted(objectTypes.objectTypes, (entry) => entry.id, 'objectTypes');
  validateOwnedEntries(objectTypes.objectTypes, 'object type');
  for (const objectType of objectTypes.objectTypes) validateClosedMembers(objectType, `object type ${objectType.id}`);
  assert(objectTypes.objectBagPolicy?.isObjectType === false, 'ObjectBag must not be an object type');
  assert(objectTypes.objectBagPolicy?.identityPurpose === null, 'ObjectBag must have no identity purpose');
  assert(objectTypes.objectBagPolicy?.claimEligible === false, 'ObjectBag must be claim-ineligible');
  assert(objectTypes.objectBagPolicy?.ownerAdr === '006', 'ObjectBag policy must have ADR 006 as its single owner');
  assert(objectTypeIndex.get('archive-state')?.requiredMembers.length === 17, 'ArchiveState must have exactly 17 members');
  assert(objectTypeIndex.get('custody-cohort')?.requiredMembers.length === 20, 'CustodyCohort must have exactly 20 members');
  assert(objectTypeIndex.get('custody-cohort')?.fixedIndexProfileId === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1', 'CustodyCohort must bind the fixed index profile');

  assert(schemas && typeof schemas === 'object', 'candidate control schemas are required');
  const stateSchema = schemas.archiveState;
  const cohortSchema = schemas.custodyCohort;
  const commonSchema = schemas.commonTypes;
  assert(commonSchema?.$defs?.typedReference?.additionalProperties === false, 'TypedReference schema must be closed');
  assert(sameJson(commonSchema?.$defs?.typedReference?.required, ['digestAlgorithm', 'digestValue', 'objectType']), 'TypedReference must contain exactly three required members');
  for (const [schema, objectTypeId, label] of [
    [stateSchema, 'archive-state', 'ArchiveState'],
    [cohortSchema, 'custody-cohort', 'CustodyCohort'],
  ]) {
    const registryType = objectTypeIndex.get(objectTypeId);
    assert(schema?.additionalProperties === false, `${label} schema must be closed`);
    assert(sameJson(schema?.required, registryType.requiredMembers), `${label} schema required members differ from the registry`);
    assert(sameJson(Object.keys(schema?.properties || {}).sort(compareText), registryType.requiredMembers), `${label} schema properties differ from the registry`);
  }
  assert(stateSchema.properties.schema.const === 'quantum-vault-archive-state/v3', 'ArchiveState schema identifier mismatch');
  assert(stateSchema.properties.formatGeneration.const === 3 && stateSchema.properties.version.const === 3, 'ArchiveState generation/version must both be 3');
  assert(cohortSchema.properties.schema.const === 'quantum-vault-custody-cohort/v3', 'CustodyCohort schema identifier mismatch');
  assert(cohortSchema.properties.indexProfileId.const === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1', 'CustodyCohort schema must freeze the index profile');

  const preimageIndex = indexUniqueSorted(preimages.entries, (entry) => entry.id, 'preimages');
  validateOwnedEntries(preimages.entries, 'preimage');
  assert(preimages.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1', 'preimages must use the core SHA3-512 digest identifier');
  assert(preimages.preimageProfile === 'qv-hash-frame-v1', 'preimages must name the candidate hash-frame profile');
  assert(algorithmIndex.has(preimages.digestAlgorithm), 'preimage digest algorithm is not registered');
  const purposeToObjectType = new Map();
  for (const entry of preimages.entries) {
    assert(objectTypeIndex.has(entry.objectType), `preimage ${entry.id} references unknown object type ${entry.objectType}`);
    assert(!purposeToObjectType.has(entry.purpose), `duplicate preimage purpose ${entry.purpose}`);
    purposeToObjectType.set(entry.purpose, entry.objectType);
    assert(Array.isArray(entry.dependsOn), `preimage ${entry.id} dependsOn must be an array`);
    assert(new Set(entry.dependsOn).size === entry.dependsOn.length, `preimage ${entry.id} has duplicate dependencies`);
    assert(sameJson(entry.dependsOn, [...entry.dependsOn].sort(compareText)), `preimage ${entry.id} dependencies must be sorted`);
    for (const dependency of entry.dependsOn) {
      assert(preimageIndex.has(dependency), `preimage ${entry.id} depends on missing ${dependency}`);
      assert(dependency !== entry.id, `preimage ${entry.id} depends on itself`);
    }
    if (entry.fields !== null) {
      assert(Array.isArray(entry.fields) && entry.fields.length > 0, `preimage ${entry.id} fields must be null or nonempty`);
      let previous = 0;
      for (const field of entry.fields) {
        assert(Number.isInteger(field.id) && field.id > previous, `preimage ${entry.id} field IDs must be positive and increasing`);
        assert(VALUE_TYPES.has(field.type), `preimage ${entry.id} has unknown field type ${field.type}`);
        previous = field.id;
      }
    }
  }
  const cycle = findCycle(preimages.entries);
  assert(!cycle, `preimage dependency cycle: ${cycle?.join(' -> ')}`);

  for (const objectType of objectTypes.objectTypes) {
    if (objectType.identityPurpose == null) continue;
    assert(purposeToObjectType.get(objectType.identityPurpose) === objectType.id, `object type ${objectType.id} identity purpose is missing or mapped to another type`);
  }
  for (const id of ['stateId', 'cohortId', 'participantSetId', 'ceremonyResultId', 'recoveryRouteId']) {
    assert(sameJson(preimageIndex.get(id)?.fields, [{
      id: 1,
      type: 'CANONICAL_JCS',
      semantic: preimageIndex.get(id)?.fields?.[0]?.semantic,
    }]), `${id} must have one CANONICAL_JCS field`);
  }
  const packageSnapshot = preimageIndex.get('packageSnapshotId');
  assert(sameJson(packageSnapshot?.canonicalManifestMembers, [
    'criticalRoots', 'inventory', 'predecessorSnapshotRef', 'schema', 'snapshotProfileId', 'snapshotStage', 'version',
  ]), 'package snapshot identity must cover the complete canonical base manifest');
  assert(packageSnapshot?.forbiddenIdentity === 'inventory-only', 'inventory-only package identity must be forbidden');
  assert(packageSnapshot?.excludesOwnReference === true, 'package snapshot must exclude its own reference');

  const errorCodeIndex = indexUniqueSorted(errorCodes.errorCodes, (entry) => entry.id, 'errorCodes');
  for (const entry of errorCodes.errorCodes) {
    assert(OWNER_ADR.test(entry.ownerAdr), `error code ${entry.id} has invalid ownerAdr`);
    assert(entry.plaintextRelease === false, `error code ${entry.id} must prohibit plaintext release`);
  }
  for (const id of ['format-invalid', 'unsupported-suite', 'context-mismatch', 'slot-not-opened', 'slot-authentication-failed', 'conflicting-dek', 'payload-authentication-failed', 'fixity-failed', 'policy-ineligible', 'resource-limit']) {
    assert(errorCodeIndex.has(id), `minimum normalized error code ${id} is missing`);
  }

  assert(signaturePurposes.ownerAdr === '010', 'signature purpose registry must have ADR 010 as its single owner');
  const purposeIndex = indexUniqueSorted(
    signaturePurposes.purposes,
    (entry) => `${entry.purpose}\u0000${entry.contextMode}`,
    'signature purposes',
  );
  for (const entry of signaturePurposes.purposes) {
    assert(ELIGIBILITY.has(entry.eligibility), `signature purpose ${entry.purpose}/${entry.contextMode} has invalid eligibility`);
    assert(objectTypeIndex.has(entry.targetObjectType), `signature purpose ${entry.purpose}/${entry.contextMode} has unknown target type`);
    for (const field of ['actionContextRef', 'policyRef', 'governanceRootRef']) {
      const value = entry[field];
      assert(value === null || value === 'same-target' || objectTypeIndex.has(value), `signature purpose ${entry.purpose}/${entry.contextMode} has unknown ${field}`);
    }
    assert(Array.isArray(entry.enablementAdrs) && entry.enablementAdrs.every((id) => OWNER_ADR.test(id)), `signature purpose ${entry.purpose}/${entry.contextMode} has invalid enablement ADRs`);
  }
  assert(purposeIndex.size === 18, 'signature purpose registry must contain all 18 ADR 010 context rows');

  return {
    algorithms: algorithmIndex.size,
    profiles: profileIndex.size,
    objectTypes: objectTypeIndex.size,
    preimages: preimageIndex.size,
    preimageEdges: preimages.entries.reduce((count, entry) => count + entry.dependsOn.length, 0),
    errorCodes: errorCodeIndex.size,
    signatureRows: purposeIndex.size,
  };
}

export async function runV3RegistryCheck({ registryDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const readJson = async (name) => JSON.parse(await readFile(resolve(resolvedRegistryDir, name), 'utf8'));
  return verifyV3RegistryDocuments({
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
  });
}

async function main() {
  const report = await runV3RegistryCheck();
  console.log(`V3 registries: PASS (${report.algorithms} algorithms, ${report.profiles} profiles, ${report.objectTypes} object types, ${report.preimages} preimages/${report.preimageEdges} edges, ${report.errorCodes} errors, ${report.signatureRows} signature rows)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 registries: FAIL: ${error.message}`);
    process.exit(1);
  });
}
