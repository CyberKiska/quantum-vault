import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCHEMA_FILES = [
  'audit-scope.schema.json',
  'common.schema.json',
  'implementation-manifest.schema.json',
  'local-capability-report.schema.json',
  'provenance.schema.json',
  'reproduction.schema.json',
  'sbom-envelope.schema.json',
];
const PROFILE_FIELDS = new Map([
  ['audit-scope', 'auditScopeProfile'],
  ['implementation-manifest', 'manifestProfile'],
  ['local-capability-report', 'localCapabilityProfile'],
  ['provenance', 'provenanceProfile'],
  ['reproduction', 'reproductionProfile'],
  ['sbom-envelope', 'sbomEnvelopeProfile'],
]);
const REPRODUCTION_STEPS = [
  'verify-inventory-without-execution',
  'provision-isolated-empty-roots',
  'install-only-preserved-inputs-in-locked-mode',
  'apply-closed-environment-and-path-mapping',
  'build-declared-subjects',
  'run-corpus-provider-resource-architecture-tests',
  'compare-byte-lengths-and-build-artifact-identities',
  'sanitize-and-preserve-logs-and-byproducts',
];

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

function assertSortedUnique(values, label) {
  assert(Array.isArray(values), `${label} must be an array`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

function assertClosedSchemaNode(node, path) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'object') {
    assert(node.additionalProperties === false, `${path} object schema must be closed`);
    if (node.properties) {
      const properties = Object.keys(node.properties).sort(compareText);
      assertSortedUnique(node.required || [], `${path}.required`);
      assert(sameJson([...node.required].sort(compareText), properties), `${path} must require every declared property exactly once`);
    }
  }
  if (node.type === 'array') {
    assert(Number.isSafeInteger(node.maxItems) && node.maxItems >= 0, `${path} array must have a finite maxItems`);
  }
  if (node.type === 'integer') {
    assert(Number.isSafeInteger(node.maximum), `${path} integer must have a safe maximum`);
  }
  if (node.pattern) new RegExp(node.pattern);
  for (const [key, value] of Object.entries(node)) {
    if (key === 'properties' || key === '$defs') {
      for (const [name, child] of Object.entries(value)) assertClosedSchemaNode(child, `${path}.${key}.${name}`);
    } else if (key === 'items') {
      assertClosedSchemaNode(value, `${path}.items`);
    } else if (['allOf', 'anyOf', 'oneOf'].includes(key)) {
      value.forEach((child, index) => assertClosedSchemaNode(child, `${path}.${key}.${index}`));
    }
  }
}

function collectRefs(node, refs = []) {
  if (!node || typeof node !== 'object') return refs;
  if (typeof node.$ref === 'string') refs.push(node.$ref);
  for (const value of Object.values(node)) collectRefs(value, refs);
  return refs;
}

export function verifyV3ReleaseEvidenceDocuments({ registry, schemas, inventory, plan, lockfile, wireDocuments }) {
  assert(registry.format === 'quantum-vault-v3-release-evidence-registry/v1', 'release-evidence registry format mismatch');
  assert(registry.status === 'proposed-disabled', 'release-evidence registry must remain disabled');
  assert(registry.ownerAdr === '015', 'release-evidence registry must be owned by ADR 015');
  const profileIds = registry.profiles.map((entry) => entry.id);
  assertSortedUnique(profileIds, 'release-evidence profile IDs');
  assert(registry.profiles.every((entry) => entry.eligibility === 'proposed-disabled'), 'release-evidence profiles must remain disabled');
  const objectTypes = registry.profiles.map((entry) => entry.objectType);
  assertSortedUnique([...objectTypes].sort(compareText), 'release-evidence object types');
  const sbomIds = registry.sbomDocumentProfiles.map((entry) => entry.id);
  assertSortedUnique(sbomIds, 'SBOM document profile IDs');
  assert(registry.sbomDocumentProfiles.every((entry) => entry.eligibility === 'reserved-disabled'), 'SBOM alternatives must remain reserved-disabled');
  assertSortedUnique(registry.resultLanes, 'release result lanes');
  assert(registry.resultLanes.length === 14, 'release result lane count mismatch');
  const orderingPaths = registry.orderingRules.map((entry) => entry.path);
  assertSortedUnique(orderingPaths, 'release ordering-rule paths');
  assert(registry.developmentCaps.manifestBytes === 1048576, 'candidate manifest development cap mismatch');
  assert(registry.claimLimits.some((entry) => entry.includes('not accepted release maxima')), 'development cap claim limit is missing');

  assert(Object.keys(schemas).sort(compareText).length === SCHEMA_FILES.length, 'release schema file count mismatch');
  for (const profile of registry.profiles) {
    const schema = schemas[profile.schema];
    assert(schema, `${profile.id} references missing schema ${profile.schema}`);
    assert(schema.$schema === 'https://json-schema.org/draft/2020-12/schema', `${profile.schema} must use JSON Schema 2020-12`);
    assert(schema.type === 'object' && schema.additionalProperties === false, `${profile.schema} root must be closed`);
    const profileField = PROFILE_FIELDS.get(profile.objectType);
    assert(schema.properties?.objectType?.const === profile.objectType, `${profile.schema} objectType mismatch`);
    assert(schema.properties?.[profileField]?.const === profile.id, `${profile.schema} profile identifier mismatch`);
  }
  for (const [name, schema] of Object.entries(schemas)) {
    assertClosedSchemaNode(schema, name);
    for (const reference of collectRefs(schema)) {
      if (reference.startsWith('#')) continue;
      const [fileName, fragment] = reference.split('#');
      assert(schemas[fileName], `${name} references missing schema ${fileName}`);
      if (fragment) assert(fragment.startsWith('/$defs/'), `${name} has unsupported reference fragment ${reference}`);
    }
  }

  const implementation = schemas['implementation-manifest.schema.json'];
  assert(sameJson(implementation.required, [
    'auditScope', 'buildInvocation', 'cryptoProviders', 'dependencyGraphs', 'environmentProfile',
    'generation', 'manifestProfile', 'normativeInputs', 'objectType', 'offlineArchiveRef', 'outputs',
    'provenanceRefs', 'reproduction', 'runtimeToolchains', 'sbomRefs', 'source', 'testEvidence',
    'vulnerabilitySnapshotRefs',
  ]), 'ImplementationManifest top-level member set mismatch');
  assert(implementation.properties.outputs.maxItems === registry.developmentCaps.outputCount, 'output development cap differs from registry');
  assert(schemas['common.schema.json'].$defs.portablePath.maxLength === registry.developmentCaps.pathBytes, 'portable path development cap differs from registry');
  assert(sameJson(schemas['sbom-envelope.schema.json'].properties.sbomDocumentProfile.enum, sbomIds), 'SBOM schema alternatives differ from registry');

  const localCapability = schemas['local-capability-report.schema.json'];
  assert(!localCapability.required.includes('generation'), 'LocalCapabilityReport must not be a generation-bound release object');
  const persistence = localCapability.properties.persistencePolicy.properties;
  assert(persistence.contentAddressed.const === false, 'LocalCapabilityReport must not be content-addressed');
  assert(persistence.persistedByDefault.const === false, 'LocalCapabilityReport must not persist by default');
  assert(persistence.exportedByDefault.const === false, 'LocalCapabilityReport must not export by default');

  assert(inventory.format === 'quantum-vault-v3-offline-input-inventory/v1', 'offline inventory format mismatch');
  assert(inventory.status === 'incomplete-no-preserved-archives', 'offline inventory must remain incomplete');
  assert(inventory.ownerAdr === '015', 'offline inventory owner mismatch');
  assert(inventory.lockfileClosure.path === 'package-lock.json', 'offline inventory must bind package-lock.json');
  const lockEntries = Object.entries(lockfile.packages || {}).filter(([path]) => path);
  assert(lockEntries.length === inventory.lockfileClosure.expectedEntryCount, 'offline inventory lockfile entry count mismatch');
  for (const [path, entry] of lockEntries) {
    assert(/^node_modules\//.test(path), `unexpected lockfile package path ${path}`);
    assert(typeof entry.version === 'string' && /^\d+\.\d+\.\d+/.test(entry.version), `${path} lacks an exact version`);
    assert(typeof entry.integrity === 'string' && entry.integrity.startsWith('sha512-'), `${path} lacks sha512 integrity evidence`);
  }
  assert(inventory.lockfileClosure.preservedArchiveCount === 0, 'inventory must not claim uncommitted package archives');
  assert(inventory.lockfileClosure.preservationStatus === 'not-established', 'package archive preservation must remain not-established');
  assertSortedUnique(inventory.requiredInputClasses.map((entry) => entry.id), 'offline input classes');
  assert(inventory.requiredInputClasses.every((entry) => entry.preservationStatus !== 'preserved'), 'offline inventory must not claim closure without archives');
  assert(sameJson(inventory.networkDependencies, []), 'offline inventory must not require a network dependency');
  assert(inventory.closureResult === 'not-established', 'offline archive closure must remain not-established');

  assert(plan.format === 'quantum-vault-v3-reproducibility-plan/v1', 'reproducibility plan format mismatch');
  assert(plan.status === 'planned-no-builds', 'reproducibility plan must remain planned');
  assert(plan.ownerAdr === '015', 'reproducibility plan owner mismatch');
  assert(plan.targetTuple.nodeCandidate === 'v24.19.0', 'reproducibility Node candidate mismatch');
  assert(plan.builderRuns.length === 2, 'reproducibility plan must have exactly two builder runs');
  assertSortedUnique(plan.builderRuns.map((entry) => entry.id), 'reproducibility builder IDs');
  for (const run of plan.builderRuns) {
    assert(run.initialRoot === 'empty', `${run.id} must start empty`);
    assert(run.networking === 'denied', `${run.id} must deny networking`);
    assert(run.sharedMutableCache === false, `${run.id} must not share a mutable cache`);
    assert(run.publishingEnvironment === false, `${run.id} must be separate from publishing`);
    assert(run.result === 'not-run', `${run.id} must not claim an unperformed build`);
  }
  assert(sameJson(plan.orderedSteps, REPRODUCTION_STEPS), 'reproducibility step order mismatch');
  assertSortedUnique(plan.requiredPerturbations, 'reproducibility perturbations');
  assert(sameJson(plan.subjectPaths, []), 'reproduction subjects must remain empty until the target tuple is frozen');
  assert(plan.finalResult === 'not-established', 'reproduction result must remain not-established');

  const forbiddenWireTerms = [
    'auditScope', 'cryptoProviders', 'implementation-manifest', 'local-capability-report',
    'offlineArchiveRef', 'provenanceRefs', 'runtimeToolchains', 'sbomRefs', 'vulnerabilitySnapshotRefs',
  ];
  for (const [name, document] of Object.entries(wireDocuments)) {
    const serialized = JSON.stringify(document);
    for (const term of forbiddenWireTerms) assert(!serialized.includes(term), `${name} contains release-evidence term ${term}`);
  }

  return {
    schemas: SCHEMA_FILES.length,
    profiles: registry.profiles.length,
    resultLanes: registry.resultLanes.length,
    lockfileEntries: lockEntries.length,
    preservedArchives: inventory.lockfileClosure.preservedArchiveCount,
    rebuildsPlanned: plan.builderRuns.length,
  };
}

export async function runV3ReleaseEvidenceCheck({ evidenceDir, rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedEvidenceDir = evidenceDir || resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));
  const schemas = {};
  for (const name of SCHEMA_FILES) schemas[name] = await readJson(resolve(resolvedEvidenceDir, name));
  return verifyV3ReleaseEvidenceDocuments({
    registry: await readJson(resolve(resolvedEvidenceDir, 'registry.json')),
    schemas,
    inventory: await readJson(resolve(resolvedEvidenceDir, 'offline-input-inventory.json')),
    plan: await readJson(resolve(resolvedEvidenceDir, 'reproducibility-plan.json')),
    lockfile: await readJson(resolve(resolvedRoot, 'package-lock.json')),
    wireDocuments: {
      archiveState: await readJson(resolve(resolvedRoot, 'docs/schema/v3/archive-state.schema.json')),
      custodyCohort: await readJson(resolve(resolvedRoot, 'docs/schema/v3/custody-cohort.schema.json')),
      preimages: await readJson(resolve(resolvedRoot, 'docs/schema/v3/registry/preimages.json')),
    },
  });
}

async function main() {
  const report = await runV3ReleaseEvidenceCheck();
  console.log(`V3 release evidence: PASS (${report.schemas} closed schemas, ${report.profiles} disabled profiles, ${report.resultLanes} result lanes, ${report.lockfileEntries} lockfile inputs/${report.preservedArchives} preserved archives, ${report.rebuildsPlanned} rebuilds planned)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 release evidence: FAIL: ${error.message}`);
    process.exit(1);
  });
}
