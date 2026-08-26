import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { webcrypto } from 'node:crypto';
import { createBrowserBundledExploratoryAdapters } from '../src/core/crypto/v3/providers/browser-bundled.js';
import { createBrowserWebCryptoExploratoryAdapter } from '../src/core/crypto/v3/providers/browser-webcrypto.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';
import { createNodeNativeExploratoryAdapter } from '../src/core/crypto/v3/providers/node-native.js';
import { createNodeWebCryptoExploratoryAdapter } from '../src/core/crypto/v3/providers/node-webcrypto.js';
import { V3_EXPLORATORY_REQUIRED_OPERATION_IDS } from '../src/core/crypto/v3/providers/plan-builder.js';
import { executeExploratoryProviderPublicTestPlan } from '../src/core/crypto/v3/providers/public-test-plan.js';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

async function readJson(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}

function assertExactArray(actual, expected, label) {
  assert(JSON.stringify(actual) === JSON.stringify(expected), `${label} differs from the registered contract`);
}

async function verifyProviderSourceBoundary(root) {
  const providerRoot = resolve(root, 'src/core/crypto/v3/providers');
  const files = (await readdir(providerRoot)).filter((name) => name.endsWith('.js')).sort(compareText);
  const forbiddenNetworkOrPersistence = /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|localStorage|sessionStorage|indexedDB|caches)\b/;
  for (const file of files) {
    const source = await readFile(resolve(providerRoot, file), 'utf8');
    const nodeImport = source.includes("from 'node:crypto'");
    const nobleImport = source.includes("from '@noble/");
    assert(!nodeImport || file === 'node-v3-plan.js', `direct node:crypto import escapes the Node plan boundary: ${file}`);
    assert(!nobleImport || file === 'browser-bundled.js', `direct bundled-provider import escapes browser-bundled.js: ${file}`);
    assert(!forbiddenNetworkOrPersistence.test(source), `network or persistence surface appears in V3 provider boundary: ${file}`);
  }
  return files.length;
}

export async function runV3CryptoProviderBoundaryCheck({ root = process.cwd() } = {}) {
  const registryRoot = resolve(root, 'docs/schema/v3/registry');
  const [auditRegistry, candidateRegistry, operationRegistry] = await Promise.all([
    readJson(resolve(registryRoot, 'provider-audit-scopes.json')),
    readJson(resolve(registryRoot, 'provider-candidates.json')),
    readJson(resolve(registryRoot, 'provider-operations.json')),
  ]);
  assert(candidateRegistry.status === 'proposed-disabled', 'provider candidates must remain proposed-disabled');
  assert(operationRegistry.status === 'proposed-disabled', 'provider operations must remain proposed-disabled');
  assert(auditRegistry.status === 'proposed-blocker-ledger', 'provider audit scopes must retain their blocker ledger');

  const adapters = [
    createBrowserWebCryptoExploratoryAdapter({ runtimeCrypto: webcrypto }),
    ...createBrowserBundledExploratoryAdapters(),
    createNodeNativeExploratoryAdapter(),
    createNodeWebCryptoExploratoryAdapter(),
  ];
  const candidates = new Map(candidateRegistry.providers.map((provider) => [provider.id, provider]));
  const audits = new Map(auditRegistry.records.map((record) => [record.id, record]));
  let bundledAuditBlockedAdapters = 0;
  for (const adapter of adapters) {
    const candidate = candidates.get(adapter.descriptor.id);
    assert(candidate, `runtime adapter has no registered provider candidate: ${adapter.descriptor.id}`);
    assert(candidate.runtimeKind === adapter.descriptor.runtimeKind, `runtime kind mismatch for ${candidate.id}`);
    assert(candidate.releaseDisposition === 'unsupported-for-release', `provider adapter is prematurely release-eligible: ${candidate.id}`);
    const audit = audits.get(candidate.auditScopeId);
    assert(audit?.providerId === candidate.id
      && audit.releaseDisposition === 'unsupported-for-release', `provider audit binding is incomplete: ${candidate.id}`);
    if (candidate.providerKind === 'bundled-library') {
      assert(audit.hardPredicateApplies === true
        && candidate.qualification === 'fail'
        && audit.findingDispositionStatus === 'incomplete', `bundled provider audit gap was bypassed: ${candidate.id}`);
      bundledAuditBlockedAdapters += 1;
    }
    assertExactArray(adapter.descriptor.operationIds, candidate.operationIds, `${candidate.id} operation inventory`);
    assert(adapter.status === 'exploratory-disabled'
      && adapter.descriptor.productionEligible === false
      && adapter.descriptor.releaseEligible === false
      && adapter.descriptor.conformingBytesEnabled === false, `provider adapter is prematurely enabled: ${candidate.id}`);
  }

  const operations = new Map(operationRegistry.operations.map((operation) => [operation.id, operation]));
  for (const operationId of V3_EXPLORATORY_REQUIRED_OPERATION_IDS) {
    assert(operations.get(operationId)?.status === 'proposed-disabled', `required operation is not proposed-disabled: ${operationId}`);
  }
  const browser = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  assert(browser.plan.status === 'resolved-disabled'
    && browser.plan.assignments.length === V3_EXPLORATORY_REQUIRED_OPERATION_IDS.length, 'browser module API-shape plan did not resolve disabled');
  const publicTests = await executeExploratoryProviderPublicTestPlan({
    adapters: browser.adapters,
    plan: browser.plan,
  });
  assert(publicTests.status === 'passed-nonqualifying'
    && publicTests.results.length === V3_EXPLORATORY_REQUIRED_OPERATION_IDS.length, 'browser module public-test plan is incomplete');
  const sourceFileCount = await verifyProviderSourceBoundary(root);
  return Object.freeze({
    browserPublicTests: publicTests.results.length,
    bundledAuditBlockedAdapters,
    enabledOperations: 0,
    registeredAdapters: adapters.length,
    requiredOperations: V3_EXPLORATORY_REQUIRED_OPERATION_IDS.length,
    sourceFileCount,
    status: 'exploratory-disabled',
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runV3CryptoProviderBoundaryCheck().then((report) => {
    console.log(`V3 crypto provider boundary: VALID DISABLED (${report.registeredAdapters} adapters, ${report.requiredOperations} required operations, ${report.browserPublicTests} public tests, ${report.enabledOperations} enabled)`);
  }).catch((error) => {
    console.error(`V3 crypto provider boundary: FAIL: ${error.message}`);
    process.exit(1);
  });
}
