import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';

const AUTHORITATIVE_BROWSER_DOCUMENT_SHA3_512 = Object.freeze({
  inventorySchema: '569db6172cc1ee353a7c1db9b35c5da0639f1f9559cf0631ec7d129dac81b1c81cacbcc5db77fe5786343728d97bf114b050929af560fa53054a882efdb135fe',
  plan: '0353e9d8f4021b683a0b8a37f6605d99ab03e5ded7e60dd87c8e1da07c571afa20f30741e9ea3e59c87b6504e8357297021df517ad4916747946d86ebfcae8a3',
  sentinels: '56440b53e9a4cfac62bddebc16ea96e5d0556ce625493b302f412a19be39a7f7ab081ffdce0c081bd4b25166d37b70f968d40938ec04b8b637651560e3bf3c6e',
});

const EXPECTED_MODES = ['local-packaged-application', 'local-pwa', 'loopback-static'];
const EXPECTED_SURFACES = [
  'browser-session-restore',
  'cache-storage-service-worker',
  'cookies',
  'file-system-access',
  'form-state-restoration',
  'indexeddb',
  'local-storage',
  'opfs',
  'session-storage',
  'storage-buckets',
];
const EXPECTED_SENTINELS = [
  'dek',
  'kek',
  'kenc',
  'ml-kem-private-key',
  'ml-kem-shared-secret',
  'recipient-private-key',
  'recovery-secret',
  'share',
  'temporary-carrier-key',
];
const EXPECTED_NEGATIVES = [
  'aes-gcm-probe-failure',
  'aes-kw-probe-failure',
  'build-identity-mismatch',
  'changed-cache-or-build',
  'existing-install-only-pwa',
  'insecure-context',
  'initial-profile-origin-bound-key-handle',
  'missing-crypto-get-random-values',
  'missing-crypto-subtle',
  'network-required-installation',
  'non-final-persistent-write',
  'private-or-intermediate-secret-persisted',
  'secret-found-after-crash-restart',
  'secret-found-in-log-or-ui',
  'unclassified-new-writable-api',
  'unexpected-network-access',
  'unreviewed-file-origin',
  'unscannable-persistence-surface',
  'wrong-origin',
  'wrong-port',
  'wrong-scheme',
  'wrong-scope',
];
const EXPECTED_STAGES = [
  'network-deny-boundary-asserted',
  'clean-profile-created-from-empty-root',
  'exact-preserved-bundle-provisioned-locally',
  'locally-supplied-build-identity-verified',
  'secure-context-and-capabilities-probed',
  'per-surface-write-spies-installed',
  'fixed-test-secret-sentinels-loaded',
  'cold-create-attempted',
  'browser-crashed-or-closed',
  'browser-restarted-with-network-denied',
  'cold-restore-attempted',
  'complete-profile-log-and-ui-scanned',
  'final-artifact-transactions-audited',
  'tuple-classification-recorded',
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

function assertAuthoritativeBrowserDocument(name, value) {
  const digest = createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
  assert(digest === AUTHORITATIVE_BROWSER_DOCUMENT_SHA3_512[name], `${name} differs from the authoritative G0 candidate contract`);
}

export function verifyV3BrowserContract({ plan, inventorySchema, sentinels, reviewInvariants, providerCandidates, localCapabilitySchema }) {
  assert(plan.format === 'quantum-vault-v3-browser-execution-qualification-plan/v1', 'browser qualification plan format mismatch');
  assert(plan.status === 'planned-no-qualified-tuples', 'browser plan must remain unqualified');
  assertSortedUnique(plan.ownerAdrs, 'ownerAdrs');
  assert(sameJson(plan.ownerAdrs, ['005', '014', '015']), 'browser contract owner ADRs mismatch');
  assertSortedUnique(plan.requiredInvariants, 'requiredInvariants');
  assert(plan.requiredInvariants.every((id) => reviewInvariants.invariants.includes(id)), 'browser contract cites an unregistered review invariant');
  assert(plan.requiredInvariants.includes('INV-BROWSER-EXEC-001') && plan.requiredInvariants.includes('INV-KEY-002'), 'browser execution and persistence invariants are required');
  assert(plan.inventorySchema === 'browser-persistence-surface-inventory.schema.json', 'inventory schema path mismatch');

  assert(inventorySchema.$id.endsWith('/browser-persistence-surface-inventory.schema.json'), 'inventory schema ID mismatch');
  assert(inventorySchema.type === 'object' && inventorySchema.additionalProperties === false, 'inventory root must be a closed object');
  const requiredRootFields = Object.keys(inventorySchema.properties).sort(compareText);
  assert(sameJson([...inventorySchema.required].sort(compareText), requiredRootFields), 'inventory schema must require every root field');
  assert(inventorySchema.properties.networkBoundary.properties.externalDeniedBeforeProvisioning.const === true, 'inventory must prove networking denied before provisioning');
  assert(inventorySchema.properties.networkBoundary.properties.proofBeforeApplicationCode.const === true, 'network boundary proof must precede application code');
  assert(inventorySchema.properties.networkBoundary.properties.unexpectedRequests.const === 0, 'unexpected network request allowance must be zero');
  assert(inventorySchema.properties.surfaces.items.additionalProperties === false, 'surface records must be closed');
  assert(inventorySchema.properties.surfaces.items.properties.writeSpyInstalled.const === true, 'every inventory surface requires a write spy');
  assert(inventorySchema.properties.surfaces.items.properties.crashRestartScanCovered.const === true, 'every surface requires crash/restart scanning');
  assert(sameJson(inventorySchema.properties.surfaces.items.properties.id.enum, EXPECTED_SURFACES), 'surface schema must use the exact registered ID set');
  assert(inventorySchema.properties.finalArtifactTransactions.items.properties.privateOrIntermediateSecretPresent.const === false, 'inventory cannot authorize secret output');
  assert(inventorySchema.properties.tuple.properties.bundleRef.$ref.endsWith('/buildArtifactReference'), 'browser bundle must use an exact build-artifact reference');
  assert(inventorySchema.properties.tuple.properties.implementationManifestRef.$ref.endsWith('/implementationManifestReference'), 'browser tuple must use an exact implementation-manifest reference');
  const qualifiedBranch = inventorySchema.oneOf?.find((branch) => branch.properties?.qualified?.const === true);
  assert(qualifiedBranch, 'inventory schema must define the qualified-result branch');
  assert(qualifiedBranch.properties.status.const === 'qualified', 'qualified=true must require qualified status');
  assert(qualifiedBranch.properties.surfaces.minItems === EXPECTED_SURFACES.length && qualifiedBranch.properties.surfaces.maxItems === EXPECTED_SURFACES.length, 'qualified inventory must cover the exact registered surface count');
  assert(sameJson(
    qualifiedBranch.properties.surfaces.prefixItems?.map((entry) => entry.properties?.id?.const),
    EXPECTED_SURFACES,
  ), 'qualified inventory must contain each registered persistence surface exactly once in canonical order');
  assert(qualifiedBranch.properties.surfaces.items === false, 'qualified inventory must reject persistence surfaces beyond the closed set');
  assert(qualifiedBranch.properties.workflow.properties.coldCreateResult.const === 'passed', 'qualified inventory must require cold creation');
  assert(qualifiedBranch.properties.workflow.properties.coldRestoreResult.const === 'passed', 'qualified inventory must require cold restore');
  assert(qualifiedBranch.properties.workflow.properties.crashRestartCompleted.const === true, 'qualified inventory must require crash/restart completion');

  assert(plan.buildIdentityContract.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1', 'build identity digest profile mismatch');
  assert(plan.buildIdentityContract.verifiedBeforeSecretInput === true, 'build identity must verify before secret input');
  assertSortedUnique(plan.buildIdentityContract.requiredInputs, 'buildIdentityContract.requiredInputs');
  assert(plan.buildIdentityContract.requiredInputs.includes('exact-preserved-bundle-reference'), 'exact preserved bundle reference is required');
  assert(plan.buildIdentityContract.requiredInputs.includes('locally-supplied-build-identity'), 'locally supplied build identity is required');

  const modeIds = plan.candidateDistributionModes.map((entry) => entry.id);
  assert(sameJson(modeIds, EXPECTED_MODES), 'browser distribution mode set mismatch');
  for (const mode of plan.candidateDistributionModes) {
    assert(mode.eligibility === 'proposed-disabled', `${mode.id} must remain disabled`);
    assert(mode.exactOrigin === null && mode.exactScope === null, `${mode.id} must not invent an accepted origin or scope`);
    assert(mode.exactBundleRef === null && mode.exactImplementationManifestRef === null, `${mode.id} must not invent build identity inputs`);
    assertSortedUnique(mode.requiredOriginFields, `${mode.id}.requiredOriginFields`);
  }
  assert(plan.networkBoundary.externalNetworkingDeniedBeforeProvisioning === true, 'external networking must be denied before provisioning');
  assert(plan.networkBoundary.proofRequiredBeforeApplicationCode === true, 'network deny proof must precede application code');
  assert(sameJson(plan.networkBoundary.permittedDestinations, ['exact-named-local-provisioning-origin-only']), 'network destination policy must be local and exact');
  assert(plan.networkBoundary.unexpectedRequestPolicy === 'fail-before-secrets', 'unexpected requests must fail before secrets');

  assertSortedUnique(plan.requiredCapabilityProbes, 'requiredCapabilityProbes');
  assert(sameJson(plan.requiredCapabilityProbes, ['aes-256-gcm', 'aes-256-kw', 'bound-crypto-get-random-values', 'crypto-subtle', 'secure-context']), 'required browser capability probes mismatch');
  assertSortedUnique(plan.cleanProfileAbsentState, 'cleanProfileAbsentState');
  for (const requiredState of ['application-installation', 'browser-session-restore-state', 'cache-storage', 'extension-state', 'origin-site-data', 'persisted-permissions', 'service-workers']) {
    assert(plan.cleanProfileAbsentState.includes(requiredState), `cleanProfile omission: ${requiredState}`);
  }
  assert(sameJson(plan.persistenceSurfaceIds, EXPECTED_SURFACES), 'persistence surface inventory mismatch');
  assert(plan.surfaceContract.classification === 'exact-per-runtime-tuple', 'surface inventory must be exact to the runtime tuple');
  assert(plan.surfaceContract.unknownOrUnclassifiedPolicy === 'unsupported', 'unknown surfaces must make the tuple unsupported');
  assert(plan.surfaceContract.unscannablePolicy === 'unsupported', 'unscannable surfaces must make the tuple unsupported');
  assert(plan.surfaceContract.writeApiSpyRequiredPerSurface === true, 'write spies are required per surface');
  assert(plan.surfaceContract.crashRestartFullProfileScanRequired === true, 'crash/restart full-profile scanning is required');
  assert(plan.surfaceContract.secretMatchLimit === 0 && plan.surfaceContract.unauthorizedWriteLimit === 0, 'persistence failure allowances must be zero');

  assert(plan.allowedPersistentTransactions.length === 1, 'only one persistent transaction class may exist');
  const output = plan.allowedPersistentTransactions[0];
  assert(output.id === 'final-artifact-output' && output.status === 'candidate-disabled', 'final artifact transaction must remain candidate-disabled');
  assert(output.authorization === 'explicit-user-action', 'persistent output requires explicit user authorization');
  assert(output.content === 'final-encrypted-artifact-only', 'persistent output must contain final encrypted artifacts only');
  assert(output.privateOrIntermediateSecretAllowed === false && output.recipientPrivateKeyHandleAllowed === false, 'persistent output cannot contain secrets or private-key handles');
  assert(sameJson(plan.orderedExecutionStages, EXPECTED_STAGES), 'browser execution stage order mismatch');

  const negativeIds = plan.negativeCases.map((entry) => entry.id);
  assert(sameJson(negativeIds, EXPECTED_NEGATIVES), 'browser execution negative-case set mismatch');
  for (const negative of plan.negativeCases) {
    assert(['PROVIDER-BROWSER-EXECUTION', 'PROVIDER-BROWSER-NO-PERSIST'].includes(negative.gate), `${negative.id} has an unknown gate`);
    assert(['before-secret-input', 'qualification-failure-after-sentinel-workflow'].includes(negative.failureBoundary), `${negative.id} has an invalid failure boundary`);
    assert(negative.expectedQualification === 'fail', `${negative.id} must fail qualification`);
  }
  assert(Array.isArray(plan.qualifiedTuples) && plan.qualifiedTuples.length === 0, 'no browser tuple may be qualified by groundwork');

  assert(sentinels.format === 'quantum-vault-v3-browser-persistence-sentinel-set/v1', 'sentinel set format mismatch');
  assert(sentinels.id === 'V3-BROWSER-PERSISTENCE-SENTINELS-CANDIDATE-v1', 'sentinel set ID mismatch');
  assert(sentinels.status === 'test-only-fixed-public-values', 'sentinels must remain public test-only values');
  assert(sentinels.derivation.algorithm === 'SHA3-512', 'sentinel derivation mismatch');
  const sentinelLabels = sentinels.sentinels.map((entry) => entry.label);
  assert(sameJson(sentinelLabels, EXPECTED_SENTINELS), 'secret sentinel class set mismatch');
  const sentinelValues = new Set();
  for (const sentinel of sentinels.sentinels) {
    assert(sentinel.byteLength === 64 && /^[0-9a-f]{128}$/.test(sentinel.hex), `${sentinel.label} sentinel must be exactly 64 bytes`);
    const expected = createHash('sha3-512')
      .update(`${sentinels.derivation.domain}\0${sentinel.label}`)
      .digest('hex');
    assert(sentinel.hex === expected, `${sentinel.label} sentinel derivation mismatch`);
    sentinelValues.add(sentinel.hex);
  }
  assert(sentinelValues.size === sentinels.sentinels.length, 'secret sentinel values must be unique');

  const browserProviders = providerCandidates.providers.filter((entry) => entry.runtimeKind === 'browser');
  assert(browserProviders.length > 0, 'browser provider candidates are missing');
  assert(browserProviders.every((entry) => entry.qualification !== 'pass' && entry.releaseDisposition === 'unsupported-for-release'), 'browser provider became qualified before execution/persistence evidence');
  const persistencePolicy = localCapabilitySchema.properties.persistencePolicy.properties;
  assert(persistencePolicy.contentAddressed.const === false, 'LocalCapabilityReport must not be content addressed');
  assert(persistencePolicy.exportedByDefault.const === false, 'LocalCapabilityReport must not be exported by default');
  assert(persistencePolicy.persistedByDefault.const === false, 'LocalCapabilityReport must not be persisted by default');

  assertAuthoritativeBrowserDocument('plan', plan);
  assertAuthoritativeBrowserDocument('inventorySchema', inventorySchema);
  assertAuthoritativeBrowserDocument('sentinels', sentinels);

  return {
    modes: modeIds.length,
    surfaces: plan.persistenceSurfaceIds.length,
    negativeCases: negativeIds.length,
    sentinels: sentinelLabels.length,
    qualifiedTuples: plan.qualifiedTuples.length,
    enabledModes: plan.candidateDistributionModes.filter((entry) => entry.eligibility !== 'proposed-disabled').length,
  };
}

export async function runV3BrowserContractCheck({ browserDir, registryDir, releaseEvidenceDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedBrowserDir = browserDir || resolve(scriptDir, '../docs/schema/v3/browser-execution');
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const resolvedReleaseEvidenceDir = releaseEvidenceDir || resolve(scriptDir, '../docs/schema/v3/release-evidence');
  const readJson = async (directory, name) => readJsonStrict(resolve(directory, name));
  return verifyV3BrowserContract({
    plan: await readJson(resolvedBrowserDir, 'qualification-plan.json'),
    inventorySchema: await readJson(resolvedBrowserDir, 'browser-persistence-surface-inventory.schema.json'),
    sentinels: await readJson(resolvedBrowserDir, 'sentinels.json'),
    reviewInvariants: await readJson(resolvedRegistryDir, 'review-invariants.json'),
    providerCandidates: await readJson(resolvedRegistryDir, 'provider-candidates.json'),
    localCapabilitySchema: await readJson(resolvedReleaseEvidenceDir, 'local-capability-report.schema.json'),
  });
}

async function main() {
  const report = await runV3BrowserContractCheck();
  console.log(`V3 browser contract: VALID BLOCKED SNAPSHOT (${report.modes} disabled modes, ${report.surfaces} persistence surfaces, ${report.negativeCases} negative cases, ${report.sentinels} fixed test sentinels, ${report.qualifiedTuples} qualified tuples)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 browser contract: FAIL: ${error.message}`);
    process.exit(1);
  });
}
