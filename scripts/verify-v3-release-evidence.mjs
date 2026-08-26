import { createHash } from 'node:crypto';
import { readdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase } from './lib/v3-phase.mjs';
import {
  V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES,
  V3_RELEASE_EVIDENCE_ORDERING_RULES,
  V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES,
} from './lib/v3-release-evidence-graph.mjs';

const SCHEMA_FILES = [
  'audit-scope.schema.json',
  'carrier-manifest.schema.json',
  'common.schema.json',
  'implementation-manifest.schema.json',
  'local-capability-report.schema.json',
  'offline-input-archive.schema.json',
  'provenance.schema.json',
  'release-evidence-snapshot.schema.json',
  'release-preservation-inventory.schema.json',
  'reproduction.schema.json',
  'sbom-envelope.schema.json',
  'test-evidence.schema.json',
  'vulnerability-snapshot.schema.json',
];
const AUTHORITATIVE_RELEASE_SCHEMA_SHA3_512 = Object.freeze({
  'audit-scope.schema.json': '1adcf17debdcdd97d284869c87b0e7adc1f741ef10bc9b9f36e88f4afc81a077f9d25fc8cd4eda638e9409f5701dafce6c34efe11793b91fec15fcac05382830',
  'carrier-manifest.schema.json': 'a93ee81ca7c1cea346f1372101ebea84978312ef60092b66d40809aa594200a36bc0c2a6c0da60328ac659ad57e27767b454d2fc649c808530509c3e01fa91d0',
  'common.schema.json': 'ee2a31f76be2cab6f6021c03b2401dffbaa6c70a6fd00771f412c91b73aa86c2925753dc77ee4e278cff225971e52fb472b67335025c760c85986b6d7b7b750f',
  'implementation-manifest.schema.json': '440b07e6575232fb868cf064426c6ebd39aedf7f1eb046dc49a64734d6050e492a2a0935975d2b8301200552aa3327004c3955c28eb7dde02deeaa5a23d78e8f',
  'local-capability-report.schema.json': 'e51722303f70294835d31a9f677a916ebf87057c0ad177afb4e73e9dcd8ec430c676f2f0ae99fa738328b8f65b251c6c9e737de66439830b46f116402b999a12',
  'offline-input-archive.schema.json': 'dcc0bf28d986094b00cbec715034433d33eb90ad44a56d3ff99ca2485e99d584bf02bb97342f4c2e4266cc77944208794e9a3faddb992a1721acc98f64e10cc2',
  'provenance.schema.json': '9a60e1c41ba07ef4ba2cd75edfca0218d6a589889e679fea20e9024e8af343d949ddb03d0c1087e002e192ccb5923116916b2d07e3f3b8b6798f81a073ff0cfa',
  'release-evidence-snapshot.schema.json': 'fc2825b6b4ddae2145659d12bc423a6a6275b9c206dce5ebc49e0c94582915a2b02279356854414b626ecab53c6e2aa24466666f45b1cae938cd3cbc511878ce',
  'release-preservation-inventory.schema.json': 'c986d6dbf4e179acf426ace947cfde2d04ac29927627f517cc1d7140214243f18dbdfe1f1d9a3065b382e1e01d8c19e351e5a8fd19b9d93892f5b35515408da2',
  'reproduction.schema.json': 'deab503940c9b4ad3c83afc31ea9c8d3dddf07d83832a5f4cf16746f09178644bbf9d4fb923ca5679b825cbc1a2138b6f5647f1fbb566249ee8ad64f2f141423',
  'sbom-envelope.schema.json': '75746a9466fdaa5da053e5a89291cecc8ba27f2c6486949a1ff7d1d65fabaa07aff4eb9e6792355845d7a953225da6191274c60a00b5fb3c8aa0e8e5dd594bd6',
  'test-evidence.schema.json': '1b78adb6b399fdcfa333e6cd2cd2670387277877a8d4fc22046620fdd95b7b4079c5cc9cc6ba0476febb7a787bd1630114adedaa75436e032f2b31ea0605caa7',
  'vulnerability-snapshot.schema.json': '06cc7f3ea377142c680f1542d3bf837f2d099355bfd892610e2af25d898cc967dedc2158d482c48bd71aadf3d04bb6b98fff67c80c2dcfdac7c2ad3e299e183a',
});
const ROLE_SCHEMA_CONTRACTS = new Map(Object.entries({
  'audit-scope': { id: 'QV-AUDIT-SCOPE-CANDIDATE-v1', profileField: 'auditScopeProfile', schema: 'audit-scope.schema.json', required: ['auditScopeProfile', 'dependencyRefs', 'excludedPaths', 'findingLedgerRef', 'findings', 'generation', 'implementationManifestRef', 'includedPaths', 'invariantIds', 'normativeInputRefs', 'objectType', 'reproductionReportRef', 'result', 'reviewerClaims', 'runtimeProviderRefs', 'sourceRef'] },
  'implementation-manifest': { id: 'QV-IMPLEMENTATION-MANIFEST-CANDIDATE-v1', profileField: 'manifestProfile', schema: 'implementation-manifest.schema.json', required: ['buildInvocation', 'cryptoProviders', 'dependencyGraphs', 'environmentProfile', 'generation', 'manifestProfile', 'normativeInputs', 'objectType', 'offlineInputArchiveRef', 'outputs', 'runtimeToolchains', 'source'] },
  'local-capability-report': { id: 'QV-LOCAL-CAPABILITY-REPORT-CANDIDATE-v1', profileField: 'localCapabilityProfile', schema: 'local-capability-report.schema.json', required: ['generatedAt', 'localCapabilityProfile', 'objectType', 'operationResults', 'persistencePolicy', 'runtime', 'status'] },
  'offline-input-archive': { id: 'QV-OFFLINE-INPUT-ARCHIVE-CANDIDATE-v1', profileField: 'offlineInputArchiveProfile', schema: 'offline-input-archive.schema.json', required: ['archiveEntries', 'closureResult', 'generation', 'inputClassCoverage', 'lockfileRef', 'networkRequiredForRestore', 'objectType', 'offlineInputArchiveProfile', 'restoreVerificationResult'] },
  provenance: { id: 'QV-PROVENANCE-LOCAL-CANDIDATE-v1', profileField: 'provenanceProfile', schema: 'provenance.schema.json', required: ['attestationRef', 'buildRecipeType', 'builder', 'byproductRefs', 'completionResult', 'environmentProfileRef', 'generation', 'implementationManifestRef', 'invocationRef', 'materialRefs', 'objectType', 'provenanceProfile', 'providerReportRefs', 'subjectRefs'] },
  'release-evidence-snapshot': { id: 'QV-RELEASE-EVIDENCE-SNAPSHOT-CANDIDATE-v1', profileField: 'snapshotProfile', schema: 'release-evidence-snapshot.schema.json', required: ['auditScopeRefs', 'generation', 'implementationManifestRef', 'objectType', 'preservationInventoryRef', 'provenanceRefs', 'reproductionReportRefs', 'sbomRefs', 'snapshotProfile', 'testEvidenceRefs', 'vulnerabilitySnapshotRefs'] },
  'release-preservation-inventory': { id: 'QV-RELEASE-PRESERVATION-INVENTORY-CANDIDATE-v1', profileField: 'preservationInventoryProfile', schema: 'release-preservation-inventory.schema.json', required: ['carrierExcluded', 'generation', 'inventoryEntries', 'objectType', 'preservationInventoryProfile', 'snapshotExcluded', 'verificationResult'] },
  reproduction: { id: 'QV-REPRODUCTION-TWICE-CANDIDATE-v1', profileField: 'reproductionProfile', schema: 'reproduction.schema.json', required: ['builderRuns', 'candidateSubjectRefs', 'comparisons', 'exclusions', 'finalResult', 'generation', 'implementationManifestRef', 'objectType', 'reproductionProfile'] },
  'sbom-envelope': { id: 'QV-SBOM-ENVELOPE-CANDIDATE-v1', profileField: 'sbomEnvelopeProfile', schema: 'sbom-envelope.schema.json', required: ['closureComparisonResult', 'componentCount', 'dependencyEdgeCount', 'generation', 'implementationManifestRef', 'objectType', 'sbomDocumentProfile', 'sbomDocumentRef', 'sbomEnvelopeProfile', 'subjectRefs'] },
  'test-evidence': { id: 'QV-TEST-EVIDENCE-CANDIDATE-v1', profileField: 'testEvidenceProfile', schema: 'test-evidence.schema.json', required: ['corpusIndexRef', 'generation', 'implementationManifestRef', 'objectType', 'providerQualificationRefs', 'result', 'runnerRefs', 'suites', 'testEvidenceProfile'] },
  'vulnerability-snapshot': { id: 'QV-VULNERABILITY-SNAPSHOT-CANDIDATE-v1', profileField: 'vulnerabilitySnapshotProfile', schema: 'vulnerability-snapshot.schema.json', required: ['advisoryDataCutoff', 'advisoryDatabaseRefs', 'assessmentResult', 'findings', 'generation', 'implementationManifestRef', 'objectType', 'scannerExecutionNetworking', 'scannerRefs', 'subjectRefs', 'vulnerabilitySnapshotProfile'] },
}));
const COMPLETE_REFERENCE_DAG_NODES = [
  'audit-scope',
  'implementation-manifest',
  'offline-input-archive',
  'provenance',
  'release-evidence-snapshot',
  'release-preservation-inventory',
  'reproduction',
  'sbom-envelope',
  'test-evidence',
  'vulnerability-snapshot',
];
const MAX_REFERENCE_SEMANTIC_ALTERNATIVES = 256;
export const V3_RELEASE_EVIDENCE_COMPLETE_ROLE_GRAPH_STATE = 'complete-portable-carrier-transitive-resource-closure-proposed-disabled';
const COMPLETE_ROLE_GRAPH_STATE = V3_RELEASE_EVIDENCE_COMPLETE_ROLE_GRAPH_STATE;
const PORTABLE_PATH_PATTERN = '^(?!.*(?:^|/)\\.{1,2}(?:/|$))(?!.*(?:^|/)[^/]*\\.(?:/|$))(?!.*(?:^|/)(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][1-9]|[Ll][Pp][Tt][1-9])(?:\\.[^/]*)?(?:/|$))[A-Za-z0-9_@+.-]+(?:/[A-Za-z0-9_@+.-]+)*$';
const RELEASE_REGISTRY_INVARIANT_SHA3_512 = '444489848e46bdd7c6d02d29e28108bc68e38b53b63d9447d9bd932a93da0fa1a586f6e9ab64c9c96c34b30f29d96ff98e5dee59a053a503e7d08ccb06b08d54';
const OFFLINE_INPUT_INVENTORY_SHA3_512 = '42b2c0f85eb687bdbe08cacf97f9427a7da6397731d4354dc39d0122ecfb108dfc2a0cceb3a3734c94ecea9f727a52863e369940739600cb7dd6457bd70657ae';
const REPRODUCIBILITY_PLAN_SHA3_512 = '1ef230273755a30529c9c7d462853cbddb7ce1dbe5fbf152721ef8610cfffcd8152c9e14634ca8ca3108987c15ef977b7a4c1681dbf58779fa738b16981a8c33';
const REFERENCE_DAG_EDGES = [
  { from: 'audit-scope', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'audit-scope', to: 'reproduction', field: 'reproductionReportRef' },
  { from: 'implementation-manifest', to: 'offline-input-archive', field: 'offlineInputArchiveRef' },
  { from: 'provenance', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'release-evidence-snapshot', to: 'audit-scope', field: 'auditScopeRefs' },
  { from: 'release-evidence-snapshot', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'release-evidence-snapshot', to: 'provenance', field: 'provenanceRefs' },
  { from: 'release-evidence-snapshot', to: 'release-preservation-inventory', field: 'preservationInventoryRef' },
  { from: 'release-evidence-snapshot', to: 'reproduction', field: 'reproductionReportRefs' },
  { from: 'release-evidence-snapshot', to: 'sbom-envelope', field: 'sbomRefs' },
  { from: 'release-evidence-snapshot', to: 'test-evidence', field: 'testEvidenceRefs' },
  { from: 'release-evidence-snapshot', to: 'vulnerability-snapshot', field: 'vulnerabilitySnapshotRefs' },
  { from: 'release-preservation-inventory', to: 'audit-scope', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'implementation-manifest', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'offline-input-archive', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'provenance', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'reproduction', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'sbom-envelope', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'test-evidence', field: 'inventoryEntries' },
  { from: 'release-preservation-inventory', to: 'vulnerability-snapshot', field: 'inventoryEntries' },
  { from: 'reproduction', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'sbom-envelope', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'test-evidence', to: 'implementation-manifest', field: 'implementationManifestRef' },
  { from: 'vulnerability-snapshot', to: 'implementation-manifest', field: 'implementationManifestRef' },
];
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

const RELEASE_IDENTITY_CONTRACTS = Object.freeze({
  buildArtifact: Object.freeze({
    artifactProfileId: 'QV-BUILD-ARTIFACT-BYTES-v1',
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    objectType: 'build-artifact',
    preimageId: 'buildArtifactId',
    preimageProfile: 'qv-hash-frame-v1',
    purpose: 'build-artifact-id/v1',
  }),
  packageObject: Object.freeze({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    identityFamily: 'package-object',
    preimageId: 'packageObjectId',
    preimageProfile: 'qv-hash-frame-v1',
    purpose: 'package-object-id/v1',
  }),
});

function verifyReleaseIdentityContracts(identityContracts) {
  assert(sameJson(identityContracts, RELEASE_IDENTITY_CONTRACTS), 'release-evidence identity contracts differ from the exact candidate SHA3-512 preimage contract');
}

function verifyReleaseRegistryInvariants(registry) {
  assert(sameJson(Object.keys(registry || {}).sort(compareText), [
    'carrier', 'claimLimits', 'developmentCaps', 'format', 'identityContracts', 'orderingRules', 'ownerAdr', 'profiles',
    'referenceDag', 'resultLanes', 'sbomDocumentProfiles', 'status',
  ]), 'release-evidence registry has an invalid top-level member set');
  assert(sameJson(Object.keys(registry.referenceDag || {}).sort(compareText), [
    'carrierExcludedFromPreservationInventory', 'completeness', 'edges', 'nodes',
    'omittedObjectTypes', 'snapshotExcludedFromPreservationInventory',
  ]), 'release-evidence reference DAG has an invalid member set');
  assertSortedUnique(registry.profiles.map((entry) => entry.id), 'release-evidence profile IDs');
  for (const profile of registry.profiles) {
    assert(sameJson(Object.keys(profile || {}).sort(compareText), [
      'eligibility', 'id', 'objectType', 'schema',
    ]), `release-evidence profile ${profile?.id || '<unknown>'} has an invalid member set`);
  }
  for (const edge of registry.referenceDag.edges || []) {
    assert(sameJson(Object.keys(edge || {}).sort(compareText), ['field', 'from', 'to']), 'release-evidence DAG edge has an invalid member set');
  }
  verifyReleaseIdentityContracts(registry.identityContracts);
  assert(sameJson(registry.carrier, {
    entryOrder: 'strict-portable-path-byte-order-with-case-fold-alias-rejection',
    format: 'QVRE-u16be-v1-u16be-zero-flags-u32be-manifest-length-u32be-entry-count-u64be-payload-length-manifest-then-entry-bytes',
    manifestProfile: 'quantum-vault-v3-release-evidence-carrier-manifest/v1',
    networkRequired: false,
    payloadLayout: 'exact-entry-bytes-in-canonical-manifest-order-no-padding-no-trailing-bytes',
    profileId: 'QV-RELEASE-EVIDENCE-CARRIER-v1',
    rootObjectType: 'release-evidence-snapshot',
    schema: 'carrier-manifest.schema.json',
    selfReferenceAllowed: false,
    status: 'proposed-disabled',
  }), 'release-evidence portable carrier contract mismatch');
  assert(sameJson(registry.orderingRules, V3_RELEASE_EVIDENCE_ORDERING_RULES), 'release-evidence ordering rules differ from the executable semantic-order contract');
  assert(registry.developmentCaps?.artifactBytes === V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES, 'release-evidence artifact byte cap differs from the executable identity bound');
  assert(registry.developmentCaps?.packageObjectBytes === V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES, 'release-evidence package-object byte cap differs from the executable identity bound');
  const invariantProjection = {
    carrier: registry.carrier,
    claimLimits: registry.claimLimits,
    developmentCaps: registry.developmentCaps,
    format: registry.format,
    identityContracts: registry.identityContracts,
    orderingRules: registry.orderingRules,
    ownerAdr: registry.ownerAdr,
    referenceDag: {
      carrierExcludedFromPreservationInventory: registry.referenceDag.carrierExcludedFromPreservationInventory,
      snapshotExcludedFromPreservationInventory: registry.referenceDag.snapshotExcludedFromPreservationInventory,
    },
    resultLanes: registry.resultLanes,
    sbomDocumentProfiles: registry.sbomDocumentProfiles,
  };
  const digest = createHash('sha3-512')
    .update(canonicalizeJsonToBytes(invariantProjection))
    .digest('hex');
  assert(digest === RELEASE_REGISTRY_INVARIANT_SHA3_512, 'release-evidence registry fixed invariant contract digest mismatch');
}

function verifyAuthoritativeReleaseSchemas(schemas) {
  assert(sameJson(Object.keys(AUTHORITATIVE_RELEASE_SCHEMA_SHA3_512).sort(compareText), SCHEMA_FILES), 'authoritative release-evidence schema digest inventory is invalid');
  assert(schemas && typeof schemas === 'object' && !Array.isArray(schemas), 'release-evidence schemas are missing');
  assert(sameJson(Object.keys(schemas).sort(compareText), SCHEMA_FILES), 'release-evidence schema inventory differs from the authoritative candidate set');
  for (const name of SCHEMA_FILES) {
    const schema = schemas[name];
    assert(schema && typeof schema === 'object' && !Array.isArray(schema), `${name} is not a JSON schema object`);
    const digest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(schema))
      .digest('hex');
    assert(digest === AUTHORITATIVE_RELEASE_SCHEMA_SHA3_512[name], `${name} authoritative JCS SHA3-512 digest mismatch`);
  }
}

function assertClosedSchemaNode(node, path, constraintOverlay = false) {
  if (!node || typeof node !== 'object') return;
  const hasProperties = node.properties && typeof node.properties === 'object';
  const hasRequired = Object.hasOwn(node, 'required');
  const hasAdditionalProperties = Object.hasOwn(node, 'additionalProperties');
  if (hasProperties && node.type !== undefined) {
    assert(node.type === 'object', `${path} declares properties but is not an object schema`);
  }
  if (!constraintOverlay && hasProperties) {
    assert(node.type === 'object', `${path} object schema must explicitly declare type object`);
  }
  if (hasRequired || hasAdditionalProperties) {
    assert(node.type === 'object', `${path} object keywords require an explicit object type`);
  }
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
  if (node.type === 'string' && node.const === undefined && node.enum === undefined) {
    assert(Number.isSafeInteger(node.maxLength) && node.maxLength >= 0, `${path} string must have a finite maxLength`);
  }
  if (node.pattern) new RegExp(node.pattern);
  for (const [key, value] of Object.entries(node)) {
    if (key === 'properties' || key === '$defs') {
      for (const [name, child] of Object.entries(value)) assertClosedSchemaNode(child, `${path}.${key}.${name}`, constraintOverlay);
    } else if (key === 'items') {
      assertClosedSchemaNode(value, `${path}.items`, constraintOverlay);
    } else if (key === 'prefixItems') {
      value.forEach((child, index) => assertClosedSchemaNode(child, `${path}.prefixItems.${index}`, constraintOverlay));
    } else if (['allOf', 'anyOf', 'oneOf'].includes(key)) {
      value.forEach((child, index) => assertClosedSchemaNode(child, `${path}.${key}.${index}`, true));
    }
  }
}

function verifyCommonSchemaContract(common, pathBytes, artifactBytes) {
  const portablePath = common?.$defs?.portablePath;
  assert(portablePath?.type === 'string', 'portable path must have string type');
  assert(portablePath.minLength === 1 && portablePath.maxLength === pathBytes, 'portable path development bounds differ from registry');
  assert(portablePath.pattern === PORTABLE_PATH_PATTERN, 'portable path canonical grammar mismatch');
  assert(common?.$defs?.subject?.properties?.byteLength?.maximum === artifactBytes, 'subject byte-length bound differs from the executable artifact cap');
}

export function verifyPortablePathCollection(paths, label = 'portable path collection') {
  assert(Array.isArray(paths), `${label} must be an array`);
  const normalized = new Map();
  for (let index = 0; index < paths.length; index += 1) {
    const path = paths[index];
    assert(typeof path === 'string' && path.length >= 1 && path.length <= 1024
      && new RegExp(PORTABLE_PATH_PATTERN).test(path), `${label}[${index}] is not a canonical portable path`);
    const caseFolded = path.toLowerCase();
    assert(!normalized.has(caseFolded), `${label} contains case-fold alias paths ${normalized.get(caseFolded)} and ${path}`);
    normalized.set(caseFolded, path);
  }
}

function collectRefs(node, refs = []) {
  if (!node || typeof node !== 'object') return refs;
  if (typeof node.$ref === 'string') refs.push(node.$ref);
  for (const value of Object.values(node)) collectRefs(value, refs);
  return refs;
}

function decodeJsonPointerToken(token) {
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

function resolveSchemaReference(reference, sourceName, schemas) {
  assert(typeof reference === 'string' && !reference.includes('\\'), `${sourceName} has an invalid schema reference`);
  const hashIndex = reference.indexOf('#');
  const fileName = hashIndex === -1 ? reference : reference.slice(0, hashIndex);
  const fragment = hashIndex === -1 ? '' : reference.slice(hashIndex + 1);
  const targetName = fileName || sourceName;
  assert(targetName === sourceName || targetName === 'common.schema.json', `${sourceName} references unsupported schema ${reference}`);
  const targetSchema = schemas[targetName];
  assert(targetSchema, `${sourceName} references missing schema ${targetName}`);
  if (fragment === '') return { fragment, target: targetSchema, targetName };
  assert(fragment.startsWith('/'), `${sourceName} has unsupported reference fragment ${reference}`);
  let target = targetSchema;
  for (const rawToken of fragment.slice(1).split('/')) {
    const token = decodeJsonPointerToken(rawToken);
    assert(target && typeof target === 'object' && Object.hasOwn(target, token), `${sourceName} has dangling schema reference ${reference}`);
    target = target[token];
  }
  return { fragment, target, targetName };
}

function validateSchemaReferenceTargets(node, sourceName, schemas) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.$ref === 'string') resolveSchemaReference(node.$ref, sourceName, schemas);
  for (const value of Object.values(node)) validateSchemaReferenceTargets(value, sourceName, schemas);
}

function verifyRoleSchemaContract(objectType, schema) {
  const contract = ROLE_SCHEMA_CONTRACTS.get(objectType);
  assert(contract, `${objectType} has no closed role-schema contract`);
  assert(schema, `${objectType} references missing schema ${contract.schema}`);
  assert(schema.$schema === 'https://json-schema.org/draft/2020-12/schema', `${contract.schema} must use JSON Schema 2020-12`);
  assert(schema.type === 'object' && schema.additionalProperties === false, `${contract.schema} root must be closed`);
  assert(schema.properties?.objectType?.const === objectType, `${contract.schema} objectType mismatch`);
  assert(schema.properties?.[contract.profileField]?.const === contract.id, `${contract.schema} profile identifier mismatch`);
  assert(sameJson(schema.required, contract.required), `${contract.schema} does not implement its substantive required-member contract`);
  assert(Object.keys(schema.properties || {}).length === contract.required.length, `${contract.schema} has an unexpected top-level member`);
  if (objectType !== 'local-capability-report') assert(schema.properties.generation?.const === 3, `${contract.schema} must bind generation 3`);
  if (objectType === 'offline-input-archive') {
    assert(schema.properties.networkRequiredForRestore?.const === false, `${contract.schema} must deny a restore-time network dependency`);
    assert(schema.properties.archiveEntries?.minItems === 1 && schema.properties.archiveEntries?.maxItems === 65535, `${contract.schema} archive-entry bounds mismatch`);
    assert(sameJson(schema.properties.archiveEntries?.items?.required, ['artifactRef', 'byteLength', 'inputClass', 'path', 'upstreamIntegrity']), `${contract.schema} archive-entry contract mismatch`);
    assert(schema.properties.archiveEntries?.items?.properties?.artifactRef?.$ref?.endsWith('/buildArtifactReference'), `${contract.schema} must type every preserved input artifact`);
    assert(schema.properties.archiveEntries?.items?.properties?.byteLength?.maximum === V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES, `${contract.schema} artifact byte-length bound mismatch`);
    const upstreamIntegrity = schema.properties.archiveEntries?.items?.properties?.upstreamIntegrity;
    assert(upstreamIntegrity?.type === 'array' && upstreamIntegrity.maxItems === 16, `${contract.schema} must bound upstream integrity evidence independently of QV identity`);
    assert(upstreamIntegrity.items?.oneOf?.length === 5, `${contract.schema} must bind every upstream integrity encoding to its algorithm`);
    assert(sameJson(upstreamIntegrity.items?.properties?.algorithm?.enum, ['SHA-256', 'SHA-512', 'SRI-SHA-256', 'SRI-SHA-384', 'SRI-SHA-512']), `${contract.schema} upstream integrity algorithm set mismatch`);
    assert(upstreamIntegrity.items?.properties?.originProfile?.$ref?.endsWith('/asciiId'), `${contract.schema} upstream integrity must identify its origin profile`);
    assert(schema.oneOf?.length === 2, `${contract.schema} must condition a complete closure claim`);
    assert(schema.oneOf[0]?.properties?.closureResult?.const === 'complete', `${contract.schema} complete closure branch mismatch`);
    assert(schema.oneOf[0]?.properties?.restoreVerificationResult?.const === 'succeeded', `${contract.schema} complete closure must require successful restore verification`);
    assert(schema.oneOf[0]?.properties?.inputClassCoverage?.items?.properties?.result?.const === 'complete', `${contract.schema} complete closure must require complete input-class coverage`);
  } else if (objectType === 'release-preservation-inventory') {
    assert(schema.properties.carrierExcluded?.const === true && schema.properties.snapshotExcluded?.const === true, `${contract.schema} must break carrier/snapshot identity cycles`);
    assert(schema.properties.inventoryEntries?.minItems === 1 && schema.properties.inventoryEntries?.maxItems === 65535, `${contract.schema} inventory-entry bounds mismatch`);
    assert(schema.properties.inventoryEntries?.items?.properties?.byteLength?.maximum === V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES, `${contract.schema} package-object byte-length bound mismatch`);
    assert(schema.properties.inventoryEntries?.items?.properties?.objectRef?.oneOf?.length === 8, `${contract.schema} must enumerate every preservable evidence role exactly`);
  } else if (objectType === 'test-evidence') {
    assert(schema.properties.implementationManifestRef?.$ref?.endsWith('/implementationManifestReference'), `${contract.schema} must bind the implementation under test`);
    assert(schema.properties.providerQualificationRefs?.minItems === 1
      && schema.properties.runnerRefs?.minItems === 1 && schema.properties.suites?.minItems === 1, `${contract.schema} must require provider, runner, and suite evidence`);
    assert(schema.oneOf?.length === 2, `${contract.schema} must condition a succeeded result`);
    assert(schema.oneOf[0]?.properties?.result?.const === 'succeeded', `${contract.schema} succeeded result branch mismatch`);
    assert(schema.oneOf[0]?.properties?.suites?.items?.properties?.failed?.const === 0, `${contract.schema} succeeded result must forbid failed tests`);
    assert(schema.oneOf[0]?.properties?.suites?.items?.properties?.passed?.minimum === 1, `${contract.schema} succeeded result must require a passed test per suite`);
  } else if (objectType === 'vulnerability-snapshot') {
    assert(schema.properties.implementationManifestRef?.$ref?.endsWith('/implementationManifestReference'), `${contract.schema} must bind the assessed implementation`);
    assert(schema.properties.scannerExecutionNetworking?.const === 'denied', `${contract.schema} must preserve an offline scanner execution claim`);
    for (const field of ['advisoryDatabaseRefs', 'scannerRefs', 'subjectRefs']) {
      assert(schema.properties[field]?.minItems === 1, `${contract.schema}.${field} must be nonempty`);
    }
    assert(schema.properties.advisoryDataCutoff?.format === 'date-time'
      && schema.properties.advisoryDataCutoff?.maxLength === 64, `${contract.schema} advisory cutoff must be bounded RFC 3339 date-time`);
    assert(schema.oneOf?.length === 2, `${contract.schema} must condition a no-known-applicable-vulnerabilities result`);
    assert(schema.oneOf[0]?.properties?.assessmentResult?.const === 'no-known-applicable-vulnerabilities', `${contract.schema} no-known-vulnerability branch mismatch`);
    assert(sameJson(schema.oneOf[0]?.properties?.findings?.items?.properties?.disposition?.enum, ['false-positive', 'fixed', 'not-applicable']), `${contract.schema} no-known-vulnerability result retains an applicable finding disposition`);
  } else if (objectType === 'implementation-manifest') {
    assert(schema.properties.environmentProfile?.properties?.deterministicEpoch?.format === 'date-time'
      && schema.properties.environmentProfile?.properties?.deterministicEpoch?.maxLength === 64, `${contract.schema} deterministic epoch must be bounded RFC 3339 date-time`);
    assert(schema.properties.cryptoProviders?.minItems === 1, `${contract.schema} must identify at least one runtime crypto provider tuple`);
    assert(!Object.hasOwn(schema.properties.cryptoProviders?.items?.properties || {}, 'qualificationReportRef'), `${contract.schema} must not place descendant qualification reports in the ancestor manifest`);
    assert(schema.properties.source?.properties?.byteLength?.maximum === V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES, `${contract.schema} source byte-length bound mismatch`);
  } else if (objectType === 'local-capability-report') {
    assert(schema.properties.generatedAt?.format === 'date-time'
      && schema.properties.generatedAt?.maxLength === 64, `${contract.schema} generation time must be bounded RFC 3339 date-time`);
  }
  return contract;
}

function findReferenceCycle(nodes, edges) {
  const outgoing = new Map(nodes.map((node) => [node, []]));
  for (const edge of edges) outgoing.get(edge.from)?.push(edge.to);
  const states = new Map();
  const stack = [];

  function visit(node) {
    states.set(node, 'visiting');
    stack.push(node);
    for (const target of outgoing.get(node)) {
      if (states.get(target) === 'visiting') {
        return [...stack.slice(stack.indexOf(target)), target];
      }
      if (states.get(target) !== 'visited') {
        const cycle = visit(target);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    states.set(node, 'visited');
    return null;
  }

  for (const node of nodes) {
    if (!states.has(node)) {
      const cycle = visit(node);
      if (cycle) return cycle;
    }
  }
  return null;
}

function referenceConstraint(node) {
  const objectType = node?.properties?.objectType;
  if (typeof objectType?.const === 'string') return new Set([objectType.const]);
  if (Array.isArray(objectType?.enum) && objectType.enum.every((entry) => typeof entry === 'string')) {
    return new Set(objectType.enum);
  }
  return null;
}

function looksLikeInlineTypedReference(node) {
  if (node?.type !== 'object' || !node.properties || !Array.isArray(node.required)) return false;
  const required = new Set(node.required);
  return ['digestAlgorithm', 'digestValue', 'objectType'].every((member) => (
    required.has(member) && Object.hasOwn(node.properties, member)
  ));
}

function combineReferenceAlternatives(left, right, label) {
  let objectTypes = null;
  if (left.objectTypes && right.objectTypes) {
    objectTypes = new Set([...left.objectTypes].filter((entry) => right.objectTypes.has(entry)));
    assert(objectTypes.size > 0, `${label} has conflicting objectType constraints`);
  } else if (left.objectTypes || right.objectTypes) {
    objectTypes = new Set(left.objectTypes || right.objectTypes);
  }
  return {
    hasReference: left.hasReference || right.hasReference,
    invalidInlineReference: left.invalidInlineReference || right.invalidInlineReference,
    objectTypes,
  };
}

function combineReferenceAlternativeSets(left, right, label) {
  assert(left.length * right.length <= MAX_REFERENCE_SEMANTIC_ALTERNATIVES, `${label} exceeds the reference-semantic alternative limit`);
  const combined = [];
  for (const leftEntry of left) {
    for (const rightEntry of right) {
      combined.push(combineReferenceAlternatives(leftEntry, rightEntry, label));
    }
  }
  return combined;
}

function analyzeReferenceSemantics(node, sourceName, schemas, activeReferences = new Set()) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) {
    return [{ hasReference: false, invalidInlineReference: false, objectTypes: null }];
  }
  const commonTypedReference = schemas['common.schema.json']?.$defs?.typedReference;
  if (looksLikeInlineTypedReference(node)) {
    return [{
      hasReference: true,
      invalidInlineReference: !sameJson(node, commonTypedReference),
      objectTypes: referenceConstraint(node),
    }];
  }
  let alternatives = [{
    hasReference: false,
    invalidInlineReference: false,
    objectTypes: referenceConstraint(node),
  }];
  if (typeof node.$ref === 'string') {
    const resolved = resolveSchemaReference(node.$ref, sourceName, schemas);
    let referenced;
    if (resolved.targetName === 'common.schema.json' && resolved.fragment === '/$defs/typedReference') {
      referenced = [{ hasReference: true, invalidInlineReference: false, objectTypes: null }];
    } else {
      const identity = `${resolved.targetName}#${resolved.fragment}`;
      assert(!activeReferences.has(identity), `${sourceName} has a cyclic schema reference through ${node.$ref}`);
      activeReferences.add(identity);
      try {
        referenced = analyzeReferenceSemantics(resolved.target, resolved.targetName, schemas, activeReferences);
      } finally {
        activeReferences.delete(identity);
      }
    }
    alternatives = combineReferenceAlternativeSets(alternatives, referenced, `${sourceName}:${node.$ref}`);
  }
  for (const child of node.allOf || []) {
    alternatives = combineReferenceAlternativeSets(
      alternatives,
      analyzeReferenceSemantics(child, sourceName, schemas, activeReferences),
      `${sourceName}:allOf`,
    );
  }
  for (const keyword of ['oneOf', 'anyOf']) {
    if (Array.isArray(node[keyword])) {
      const branches = node[keyword].flatMap((child) => (
        analyzeReferenceSemantics(child, sourceName, schemas, activeReferences)
      ));
      alternatives = combineReferenceAlternativeSets(alternatives, branches, `${sourceName}:${keyword}`);
    }
  }
  if (node.items && typeof node.items === 'object') {
    alternatives = combineReferenceAlternativeSets(
      alternatives,
      analyzeReferenceSemantics(node.items, sourceName, schemas, activeReferences),
      `${sourceName}:items`,
    );
  }
  if (Array.isArray(node.prefixItems)) {
    const itemAlternatives = node.prefixItems.flatMap((child) => (
      analyzeReferenceSemantics(child, sourceName, schemas, activeReferences)
    ));
    alternatives = combineReferenceAlternativeSets(alternatives, itemAlternatives, `${sourceName}:prefixItems`);
  }
  return alternatives;
}

function exactTypedReferenceObjectType(definition, schemas) {
  const alternatives = analyzeReferenceSemantics(
    schemas['common.schema.json']?.$defs?.[definition],
    'common.schema.json',
    schemas,
  ).filter((entry) => entry.hasReference);
  if (alternatives.length !== 1
    || alternatives[0].invalidInlineReference
    || alternatives[0].objectTypes?.size !== 1) return null;
  return [...alternatives[0].objectTypes][0];
}

function collectTopLevelReferenceRoles(node, sourceName, schemas, from, field, out, activeContainers = new Set()) {
  if (!node || typeof node !== 'object') return;
  const referenceAlternatives = analyzeReferenceSemantics(node, sourceName, schemas)
    .filter((entry) => entry.hasReference);
  if (referenceAlternatives.length > 0) {
    for (const alternative of referenceAlternatives) {
      const exactObjectType = alternative.objectTypes?.size === 1
        ? [...alternative.objectTypes][0]
        : null;
      out.push({
        field,
        from,
        invalidInlineReference: alternative.invalidInlineReference,
        objectType: exactObjectType,
      });
    }
    return;
  }
  if (typeof node.$ref === 'string') {
    const resolved = resolveSchemaReference(node.$ref, sourceName, schemas);
    const identity = `${resolved.targetName}#${resolved.fragment}`;
    assert(!activeContainers.has(identity), `${sourceName} has a cyclic non-reference schema alias through ${node.$ref}`);
    activeContainers.add(identity);
    try {
      collectTopLevelReferenceRoles(resolved.target, resolved.targetName, schemas, from, field, out, activeContainers);
    } finally {
      activeContainers.delete(identity);
    }
  }
  if (node.properties && typeof node.properties === 'object') {
    for (const [name, child] of Object.entries(node.properties)) {
      collectTopLevelReferenceRoles(child, sourceName, schemas, from, field || name, out, activeContainers);
    }
  }
  if (node.items && typeof node.items === 'object') {
    collectTopLevelReferenceRoles(node.items, sourceName, schemas, from, field, out, activeContainers);
  }
  for (const keyword of ['allOf', 'anyOf', 'oneOf', 'prefixItems']) {
    if (Array.isArray(node[keyword])) {
      for (const child of node[keyword]) {
        collectTopLevelReferenceRoles(child, sourceName, schemas, from, field, out, activeContainers);
      }
    }
  }
}

function referenceKey(reference) {
  return `${reference?.objectType || ''}\u0000${reference?.digestAlgorithm || ''}\u0000${reference?.digestValue || ''}`;
}

/**
 * JSON Schema cannot express the cross-array joins needed for a truthful
 * reproducibility claim. Keep those joins in one fail-closed semantic check.
 */
export function verifyReproducedClaim(record) {
  if (record.finalResult !== 'reproduced') return;
  assert(Array.isArray(record.builderRuns) && record.builderRuns.length === 2, 'reproduced claim requires exactly two builder runs');
  assert(new Set(record.builderRuns.map((run) => run.runId)).size === 2, 'reproduced claim requires distinct builder run IDs');
  for (const run of record.builderRuns) {
    assert(run.result === 'succeeded', `reproduced claim requires successful builder run ${run.runId}`);
    assert(run.networking === 'denied' && run.mutableCacheShared === false, `reproduced claim requires isolated offline builder run ${run.runId}`);
    assert(Array.isArray(run.outputRefs) && run.outputRefs.length > 0, `reproduced claim requires outputs from builder run ${run.runId}`);
    assert(new Set(run.outputRefs.map(referenceKey)).size === run.outputRefs.length, `builder run ${run.runId} contains duplicate output references`);
  }
  assert(Array.isArray(record.candidateSubjectRefs) && record.candidateSubjectRefs.length > 0, 'reproduced claim requires candidate subjects');
  const candidateKeys = record.candidateSubjectRefs.map(referenceKey);
  assert(new Set(candidateKeys).size === candidateKeys.length, 'reproduced claim contains duplicate candidate subjects');
  assert(Array.isArray(record.comparisons) && record.comparisons.length === candidateKeys.length, 'reproduced claim requires exactly one comparison per candidate subject');
  const comparisonCandidates = record.comparisons.map((comparison) => referenceKey(comparison.candidateRef));
  assert(new Set(comparisonCandidates).size === comparisonCandidates.length, 'reproduced claim compares a candidate more than once');
  assert(sameJson([...comparisonCandidates].sort(compareText), [...candidateKeys].sort(compareText)), 'reproduced comparisons do not exactly cover the candidate subjects');
  const firstOutputs = new Set(record.builderRuns[0].outputRefs.map(referenceKey));
  const secondOutputs = new Set(record.builderRuns[1].outputRefs.map(referenceKey));
  verifyPortablePathCollection(record.comparisons.map((comparison) => comparison.subjectPath), 'reproduced subject paths');
  for (const comparison of record.comparisons) {
    assert(comparison.result === 'identical', `reproduced comparison ${comparison.subjectPath} is not identical`);
    assert(firstOutputs.has(referenceKey(comparison.firstBuildRef)), `comparison ${comparison.subjectPath} firstBuildRef is not an output of the first builder run`);
    assert(secondOutputs.has(referenceKey(comparison.secondBuildRef)), `comparison ${comparison.subjectPath} secondBuildRef is not an output of the second builder run`);
    assert(referenceKey(comparison.candidateRef) === referenceKey(comparison.firstBuildRef)
      && referenceKey(comparison.candidateRef) === referenceKey(comparison.secondBuildRef), `comparison ${comparison.subjectPath} does not reproduce the exact candidate identity`);
  }
  assert(sameJson([...firstOutputs].sort(compareText), [...comparisonCandidates].sort(compareText)), 'first builder outputs include artifacts outside the reproduced candidate closure');
  assert(sameJson([...secondOutputs].sort(compareText), [...comparisonCandidates].sort(compareText)), 'second builder outputs include artifacts outside the reproduced candidate closure');
}

export function verifyV3ReleasePreparationDocuments({ inventory, plan, lockfile }) {
  assert(inventory && plan && lockfile, 'release preparation documents are incomplete');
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
  assert(plan.targetTuple.nodeCandidate === 'v24.20.0', 'reproducibility Node candidate mismatch');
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

  const inventoryDigest = createHash('sha3-512').update(canonicalizeJsonToBytes(inventory)).digest('hex');
  const planDigest = createHash('sha3-512').update(canonicalizeJsonToBytes(plan)).digest('hex');
  assert(inventoryDigest === OFFLINE_INPUT_INVENTORY_SHA3_512, 'offline inventory differs from the authoritative G0 candidate contract');
  assert(planDigest === REPRODUCIBILITY_PLAN_SHA3_512, 'reproducibility plan differs from the authoritative G0 candidate contract');
  return { lockEntries: lockEntries.length };
}

export function verifyV3ReleaseEvidenceDocuments({ registry, schemas, inventory, plan, lockfile, wireDocuments }) {
  verifyV3ReleasePreparationDocuments({ inventory, plan, lockfile });
  verifyReleaseRegistryInvariants(registry);
  verifyAuthoritativeReleaseSchemas(schemas);
  assert(registry.format === 'quantum-vault-v3-release-evidence-registry/v1', 'release-evidence registry format mismatch');
  assert(registry.status === 'proposed-disabled', 'groundwork release-evidence registry must remain proposed-disabled');
  assert(registry.ownerAdr === '015', 'release-evidence registry must be owned by ADR 015');
  const profileIds = registry.profiles.map((entry) => entry.id);
  assertSortedUnique(profileIds, 'release-evidence profile IDs');
  assert(registry.profiles.every((entry) => entry.eligibility === 'proposed-disabled'), 'groundwork release-evidence profiles must remain proposed-disabled');
  const objectTypes = registry.profiles.map((entry) => entry.objectType);
  assertSortedUnique([...objectTypes].sort(compareText), 'release-evidence object types');
  const primarySbomCandidates = registry.sbomDocumentProfiles
    .filter((entry) => entry.role === 'primary-candidate');

  assert(registry.referenceDag?.completeness === COMPLETE_ROLE_GRAPH_STATE, 'release-evidence package-object DAG, portable carrier, and transitive-resource closure must match the exact proposed-disabled contract');
  assert(sameJson(registry.referenceDag?.omittedObjectTypes, []), 'complete release-evidence package-object role DAG must omit no role');
  assert(sameJson(registry.referenceDag?.nodes, COMPLETE_REFERENCE_DAG_NODES), 'release-evidence DAG node set mismatch');
  const edgeKeys = registry.referenceDag.edges.map((edge) => `${edge.from}\u0000${edge.to}\u0000${edge.field}`);
  assert(new Set(edgeKeys).size === edgeKeys.length, 'release-evidence DAG edges contain duplicates');
  for (const edge of registry.referenceDag.edges) {
    assert(registry.referenceDag.nodes.includes(edge.from), `release-evidence DAG has unknown source ${edge.from}`);
    assert(registry.referenceDag.nodes.includes(edge.to), `release-evidence DAG has unknown target ${edge.to}`);
    assert(edge.from !== edge.to, `release-evidence DAG has self-edge ${edge.from}`);
  }
  const referenceCycle = findReferenceCycle(registry.referenceDag.nodes, registry.referenceDag.edges);
  assert(!referenceCycle, `release-evidence dependency cycle: ${referenceCycle?.join(' -> ')}`);
  assertSortedUnique(edgeKeys, 'release-evidence DAG edges');
  assert(sameJson(registry.referenceDag.edges, REFERENCE_DAG_EDGES), 'release-evidence DAG edge set mismatch');

  assert(sameJson(Object.keys(schemas).sort(compareText), SCHEMA_FILES), 'release schema file inventory mismatch');
  for (const profile of registry.profiles) {
    const contract = verifyRoleSchemaContract(profile.objectType, schemas[profile.schema]);
    assert(profile.schema === contract.schema && profile.id === contract.id, `${profile.objectType} registry profile differs from its schema contract`);
  }
  for (const [objectType, contract] of ROLE_SCHEMA_CONTRACTS) verifyRoleSchemaContract(objectType, schemas[contract.schema]);
  for (const [name, schema] of Object.entries(schemas)) {
    assertClosedSchemaNode(schema, name);
    validateSchemaReferenceTargets(schema, name, schemas);
  }

  const implementation = schemas['implementation-manifest.schema.json'];
  assert(sameJson(implementation.required, [
    'buildInvocation', 'cryptoProviders', 'dependencyGraphs', 'environmentProfile', 'generation',
    'manifestProfile', 'normativeInputs', 'objectType', 'offlineInputArchiveRef', 'outputs',
    'runtimeToolchains', 'source',
  ]), 'ImplementationManifest top-level member set mismatch');
  for (const forbidden of [
    'auditScope', 'provenanceRefs', 'reproduction', 'sbomRefs', 'testEvidence',
    'vulnerabilitySnapshotRefs',
  ]) {
    assert(!Object.hasOwn(implementation.properties, forbidden), `ImplementationManifest contains descendant evidence field ${forbidden}`);
  }
  assert(implementation.properties.outputs.maxItems === registry.developmentCaps.outputCount, 'output development cap differs from registry');
  const common = schemas['common.schema.json'];
  verifyCommonSchemaContract(common, registry.developmentCaps.pathBytes, registry.developmentCaps.artifactBytes);
  for (const [definition, objectType] of [
    ['auditScopeReference', 'audit-scope'],
    ['buildArtifactReference', 'build-artifact'],
    ['implementationManifestReference', 'implementation-manifest'],
    ['offlineInputArchiveReference', 'offline-input-archive'],
    ['provenanceReference', 'provenance'],
    ['releasePreservationInventoryReference', 'release-preservation-inventory'],
    ['reproductionReference', 'reproduction'],
    ['sbomEnvelopeReference', 'sbom-envelope'],
    ['testEvidenceReference', 'test-evidence'],
    ['vulnerabilitySnapshotReference', 'vulnerability-snapshot'],
  ]) {
    assert(exactTypedReferenceObjectType(definition, schemas) === objectType, `${definition} must constrain objectType to ${objectType}`);
  }
  assert(primarySbomCandidates.length === 1
    && primarySbomCandidates[0].id === 'cyclonedx-json-1.7'
    && primarySbomCandidates[0].eligibility === 'proposed-disabled', 'release-evidence registry must retain exactly one proposed-disabled primary SBOM document candidate');
  assert(schemas['sbom-envelope.schema.json'].properties.sbomDocumentProfile.const === primarySbomCandidates[0].id, 'SBOM envelope schema profile differs from the exact primary candidate');

  const snapshot = schemas['release-evidence-snapshot.schema.json'];
  assert(snapshot.properties.implementationManifestRef.$ref.endsWith('/implementationManifestReference'), 'ReleaseEvidenceSnapshot must reference the ancestor manifest by exact type');
  assert(snapshot.properties.preservationInventoryRef.$ref.endsWith('/releasePreservationInventoryReference'), 'ReleaseEvidenceSnapshot must reference an exact preservation inventory type');
  assert(snapshot.properties.testEvidenceRefs.items.$ref.endsWith('/testEvidenceReference'), 'ReleaseEvidenceSnapshot must constrain test-evidence references by role');
  assert(snapshot.properties.vulnerabilitySnapshotRefs.items.$ref.endsWith('/vulnerabilitySnapshotReference'), 'ReleaseEvidenceSnapshot must constrain vulnerability-snapshot references by role');

  const audit = schemas['audit-scope.schema.json'];
  assert(new RegExp(audit.properties.invariantIds.items.pattern).test('INV-PROVIDER-AUDIT-001'), 'audit invariant syntax must permit compound invariant identifiers');

  const reproduction = schemas['reproduction.schema.json'];
  assert(reproduction.oneOf?.length === 2, 'Reproduction must condition a reproduced result on successful evidence');
  assert(reproduction.oneOf[0].properties.builderRuns.items.properties.result.const === 'succeeded', 'reproduced result must require both builders to succeed');
  assert(reproduction.oneOf[0].properties.builderRuns.items.properties.outputRefs.minItems === 1, 'reproduced result must require outputs from both builders');
  assert(reproduction.oneOf[0].properties.candidateSubjectRefs.minItems === 1, 'reproduced result must cover at least one candidate subject');
  assert(reproduction.oneOf[0].properties.comparisons.items.properties.result.const === 'identical', 'reproduced result must require identical comparisons');

  const localCapability = schemas['local-capability-report.schema.json'];
  assert(!localCapability.required.includes('generation'), 'LocalCapabilityReport must not be a generation-bound release object');
  const persistence = localCapability.properties.persistencePolicy.properties;
  assert(persistence.contentAddressed.const === false, 'LocalCapabilityReport must not be content-addressed');
  assert(persistence.persistedByDefault.const === false, 'LocalCapabilityReport must not persist by default');
  assert(persistence.exportedByDefault.const === false, 'LocalCapabilityReport must not export by default');
  assert(localCapability.properties.operationResults.items.oneOf?.[0]?.properties?.selfTestResult?.const === 'passed', 'supported local operations must require a passed self-test');
  assert(localCapability.oneOf?.[0]?.properties?.operationResults?.minItems === 1, 'complete local reports must contain operation results');
  assert(!localCapability.oneOf[0].properties.operationResults.items.properties.selfTestResult.enum.includes('incomplete'), 'complete local reports must not contain incomplete self-tests');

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
  assert(plan.targetTuple.nodeCandidate === 'v24.20.0', 'reproducibility Node candidate mismatch');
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
    'offlineInputArchiveRef', 'provenanceRefs', 'release-evidence-snapshot', 'runtimeToolchains',
    'sbomRefs', 'vulnerabilitySnapshotRefs',
  ];
  for (const [name, document] of Object.entries(wireDocuments)) {
    const serialized = JSON.stringify(document);
    for (const term of forbiddenWireTerms) assert(!serialized.includes(term), `${name} contains release-evidence term ${term}`);
  }

  const graph = verifyV3ReleaseEvidenceSemanticGraph({ registry, schemas });

  return {
    nodes: graph.nodes,
    schemas: SCHEMA_FILES.length,
    profiles: registry.profiles.length,
    resultLanes: registry.resultLanes.length,
    lockfileEntries: lockEntries.length,
    preservedArchives: inventory.lockfileClosure.preservedArchiveCount,
    rebuildsPlanned: plan.builderRuns.length,
  };
}

/**
 * Transition-neutral structural validation for ADR 015 review. Synthetic
 * partial graphs remain testable, while complete mode requires every exact
 * content-addressed role and accepted-disabled profile without enabling a
 * creator or a release claim.
 */
export function verifyV3ReleaseEvidenceSemanticGraph({ registry, schemas, requireComplete = false }) {
  assert(registry.format === 'quantum-vault-v3-release-evidence-registry/v1', 'release-evidence registry format mismatch');
  assert(['proposed-disabled', 'accepted-disabled'].includes(registry.status), 'release-evidence progress status is invalid');
  assert(registry.ownerAdr === '015', 'release-evidence registry owner mismatch');
  verifyReleaseIdentityContracts(registry.identityContracts);
  const completeness = registry.referenceDag?.completeness;
  assert(['partial-blocking', COMPLETE_ROLE_GRAPH_STATE].includes(completeness), 'release-evidence reference DAG completeness is invalid');
  if (requireComplete) {
    assert(registry.status === 'accepted-disabled', 'complete semantics require an accepted-disabled release-evidence registry');
    assert(completeness === COMPLETE_ROLE_GRAPH_STATE, 'complete role-graph mechanics require the exact portable-carrier and transitive-resource closure state');
  }
  const omitted = registry.referenceDag?.omittedObjectTypes;
  assertSortedUnique(omitted, 'release-evidence omitted object types');
  assert(omitted.every((type) => COMPLETE_REFERENCE_DAG_NODES.includes(type)), 'release-evidence DAG omits an unknown object type');
  assert((completeness === COMPLETE_ROLE_GRAPH_STATE) === (omitted.length === 0), 'complete release-evidence package-object role DAG must have no role omissions');
  const expectedNodes = COMPLETE_REFERENCE_DAG_NODES.filter((type) => !omitted.includes(type));
  assert(sameJson(registry.referenceDag?.nodes, expectedNodes), 'release-evidence DAG nodes must exactly equal the complete role set minus explicit omissions');
  const profileTypes = registry.profiles.map((entry) => entry.objectType);
  const expectedProfileTypes = [...expectedNodes, 'local-capability-report'].sort(compareText);
  assert(sameJson([...profileTypes].sort(compareText), expectedProfileTypes), 'release-evidence profiles must exactly cover present DAG roles plus LocalCapabilityReport');
  assert(new Set(profileTypes).size === profileTypes.length, 'release-evidence profile object types contain duplicates');
  assert(new Set(registry.profiles.map((entry) => entry.id)).size === registry.profiles.length, 'release-evidence profile IDs contain duplicates');

  assert(sameJson(Object.keys(schemas).sort(compareText), SCHEMA_FILES), 'release-evidence schema inventory differs from the closed candidate role set');
  for (const [objectType, contract] of ROLE_SCHEMA_CONTRACTS) verifyRoleSchemaContract(objectType, schemas[contract.schema]);
  for (const profile of registry.profiles) {
    assert(['proposed-disabled', 'accepted-disabled'].includes(profile.eligibility), `${profile.id} eligibility is invalid`);
    if (requireComplete) assert(profile.eligibility === 'accepted-disabled', `${profile.id} must be accepted-disabled`);
    const contract = ROLE_SCHEMA_CONTRACTS.get(profile.objectType);
    assert(contract && profile.schema === contract.schema && profile.id === contract.id, `${profile.objectType} registry profile differs from its closed schema contract`);
  }
  for (const [name, schema] of Object.entries(schemas)) {
    assertClosedSchemaNode(schema, name);
    validateSchemaReferenceTargets(schema, name, schemas);
  }
  verifyCommonSchemaContract(schemas['common.schema.json'], registry.developmentCaps.pathBytes, registry.developmentCaps.artifactBytes);
  const edgeKeys = registry.referenceDag.edges.map((edge) => `${edge.from}\u0000${edge.to}\u0000${edge.field}`);
  assertSortedUnique(edgeKeys, 'release-evidence DAG edges');
  for (const edge of registry.referenceDag.edges) {
    assert(expectedNodes.includes(edge.from), `release-evidence DAG has unknown source ${edge.from}`);
    assert(expectedNodes.includes(edge.to), `release-evidence DAG has unknown target ${edge.to}`);
    assert(edge.from !== edge.to, `release-evidence DAG has self-edge ${edge.from}`);
    assert(typeof edge.field === 'string' && edge.field.length > 0, 'release-evidence DAG edge field is missing');
  }
  const cycle = findReferenceCycle(expectedNodes, registry.referenceDag.edges);
  assert(!cycle, `release-evidence dependency cycle: ${cycle?.join(' -> ')}`);
  if (completeness === COMPLETE_ROLE_GRAPH_STATE) {
    const roles = [];
    const profilesByType = new Map(registry.profiles.map((entry) => [entry.objectType, entry]));
    for (const from of COMPLETE_REFERENCE_DAG_NODES) {
      const profile = profilesByType.get(from);
      collectTopLevelReferenceRoles(schemas[profile.schema], profile.schema, schemas, from, null, roles);
    }
    const unsafeRoles = roles.filter((role) => role.invalidInlineReference || role.objectType === null);
    assert(unsafeRoles.length === 0, `complete release-evidence schemas retain unconstrained reference roles: ${unsafeRoles.map((role) => `${role.from}.${role.field}`).join(', ')}`);
    const localReferences = [];
    for (const from of COMPLETE_REFERENCE_DAG_NODES) {
      const profile = profilesByType.get(from);
      for (const reference of collectRefs(schemas[profile.schema])) {
        if (reference.startsWith('#')) localReferences.push(`${from}:${reference}`);
      }
    }
    assert(localReferences.length === 0, `complete release-evidence role schemas must not hide reference semantics behind local refs: ${localReferences.join(', ')}`);
    const derivedEdgeKeys = [...new Set(roles
      .filter((role) => COMPLETE_REFERENCE_DAG_NODES.includes(role.objectType))
      .map((role) => `${role.from}\u0000${role.objectType}\u0000${role.field}`))]
      .sort(compareText);
    assert(sameJson(edgeKeys, derivedEdgeKeys), 'declared release-evidence DAG edges differ from schema-constrained reference roles');
  }
  return {
    phase: requireComplete ? 'candidate-complete-role-graph' : 'g0-review',
    schemas: Object.keys(schemas).length,
    profiles: registry.profiles.length,
    nodes: expectedNodes.length,
  };
}

/**
 * Authoritative transition gate. The semantic helper above is exported only so
 * adversarial tests can exercise future graph shapes without pretending those
 * synthetic schemas are accepted candidates. Production callers must use this
 * wrapper, which exact-binds every schema before evaluating transition state.
 */
export function verifyV3ReleaseEvidenceProgress(inputs) {
  verifyReleaseRegistryInvariants(inputs?.registry);
  verifyAuthoritativeReleaseSchemas(inputs?.schemas);
  verifyV3ReleasePreparationDocuments(inputs);
  assert(inputs.registry.status === 'proposed-disabled', 'public release-evidence progress validation is restricted to proposed-disabled groundwork');
  assert(inputs.registry.profiles.every((profile) => profile.eligibility === 'proposed-disabled'), 'public release-evidence progress validation requires every profile to remain proposed-disabled');
  assert(inputs?.requireComplete !== true, 'accepted-disabled release-evidence transition must pass the phase-aware G0 readiness and authorization gate');
  return verifyV3ReleaseEvidenceSemanticGraph(inputs);
}

/**
 * Exact-bound candidate check used only while G0 recomputes its own readiness.
 * Passing this function proves that an already accepted-disabled registry has
 * complete package-object role mechanics; it neither changes status nor proves
 * authorization, portable-carrier closure, or transitive resource closure.
 */
export function verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate(inputs) {
  verifyReleaseRegistryInvariants(inputs?.registry);
  verifyAuthoritativeReleaseSchemas(inputs?.schemas);
  verifyV3ReleasePreparationDocuments(inputs);
  return verifyV3ReleaseEvidenceSemanticGraph({ ...inputs, requireComplete: true });
}

export async function runV3ReleaseEvidenceCheck({ evidenceDir, rootDir, phase } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedEvidenceDir = evidenceDir || resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  const readJson = async (path) => readJsonStrict(path);
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRoot, phase });
  if (!['g0-groundwork', 'm1-exploratory'].includes(resolvedPhase)) {
    const registry = await readJson(resolve(resolvedEvidenceDir, 'registry.json'));
    const schemaNames = (await readdir(resolvedEvidenceDir))
      .filter((name) => name.endsWith('.schema.json'))
      .sort(compareText);
    const schemas = {};
    for (const name of schemaNames) schemas[name] = await readJson(resolve(resolvedEvidenceDir, name));
    const inventory = await readJson(resolve(resolvedEvidenceDir, 'offline-input-inventory.json'));
    const plan = await readJson(resolve(resolvedEvidenceDir, 'reproducibility-plan.json'));
    const lockfile = await readJson(resolve(resolvedRoot, 'package-lock.json'));
    const progressInputs = {
      registry,
      schemas,
      inventory,
      plan,
      lockfile,
      requireComplete: resolvedPhase === 'm1-implementation',
    };
    if (resolvedPhase === 'm1-implementation') {
      const { runV3G0ReadinessCheck } = await import('./verify-v3-g0-readiness.mjs');
      const readiness = await runV3G0ReadinessCheck({ rootDir: resolvedRoot });
      assert(readiness.result === 'verified-ready', `M1 release-evidence validation is blocked by G0: ${readiness.blockers.map((blocker) => blocker.code).join(', ')}`);
      return {
        ...verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate(progressInputs),
        phase: 'm1-accepted',
      };
    }
    return verifyV3ReleaseEvidenceProgress(progressInputs);
  }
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
  if (report.phase) {
    console.log(`V3 release evidence: VALID ${report.phase.toUpperCase()} STATE (${report.schemas} closed schemas, ${report.profiles} profiles, ${report.nodes} graph nodes)`);
  } else {
    console.log(`V3 release evidence: VALID BLOCKED SNAPSHOT (${report.schemas} closed schemas, ${report.profiles} disabled profiles, ${report.resultLanes} result lanes, ${report.lockfileEntries} lockfile inputs/${report.preservedArchives} preserved archives, ${report.rebuildsPlanned} rebuilds planned)`);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 release evidence: FAIL: ${error.message}`);
    process.exit(1);
  });
}
