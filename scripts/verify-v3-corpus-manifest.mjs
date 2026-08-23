import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REQUIRED_LANES = ['positive', 'boundary', 'negative'];
const REQUIRED_CRITICAL_COVERAGE = [
  'browser-execution',
  'capsule-receipt-snapshot-join',
  'cohort-frame',
  'cohort-one-field-substitution',
  'cohort-route-join',
  'continuity-descendant-cycle',
  'local-report-distinction',
  'package-cycle',
  'package-field-substitution',
  'package-objectbag-substitution',
  'provider-audit-qualification',
  'route-receipt-snapshot-join',
  'signature-purpose-context-eligibility',
  'slot-acceptance-key-signer',
  'state-frame',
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

export function extractReviewInvariantIds(markdown) {
  return [...new Set(markdown.match(/INV-[A-Z]+(?:-[A-Z]+)*-\d{3}/g) || [])].sort(compareText);
}

export function verifyV3CorpusManifest(index, reviewInvariantIds) {
  assert(index.format === 'quantum-vault-v3-corpus-index/v1', 'v3 corpus manifest format mismatch');
  assert(index.status === 'planned-no-vectors', 'v3 corpus manifest must remain planned until vectors exist');

  const profileIds = Object.keys(index.expectationProfiles || {}).sort(compareText);
  assert(sameJson(profileIds, ['accept-parity', 'boundary-parity', 'reject-parity']), 'expectation profiles must be the closed three-lane set');
  for (const id of profileIds) {
    const profile = index.expectationProfiles[id];
    assert(typeof profile.javascript === 'string' && profile.javascript.length > 0, `${id} lacks a JavaScript expectation`);
    assert(typeof profile.rust === 'string' && profile.rust.length > 0, `${id} lacks a Rust expectation`);
  }

  assert(Array.isArray(index.invariants), 'invariants must be an array');
  const invariantIds = index.invariants.map((entry) => entry.id);
  assert(new Set(invariantIds).size === invariantIds.length, 'invariant IDs must be unique');
  assert(sameJson(invariantIds, [...invariantIds].sort(compareText)), 'invariants must be sorted by ID');
  assert(sameJson(invariantIds, reviewInvariantIds), `corpus invariants differ from review brief: corpus=${invariantIds.join(',')}; review=${reviewInvariantIds.join(',')}`);

  const caseIds = new Set();
  for (const invariant of index.invariants) {
    assert(invariant.cases && typeof invariant.cases === 'object', `${invariant.id} has no cases`);
    assert(sameJson(Object.keys(invariant.cases).sort(compareText), [...REQUIRED_LANES].sort(compareText)), `${invariant.id} must name positive, boundary, and negative cases`);
    for (const lane of REQUIRED_LANES) {
      const tuple = invariant.cases[lane];
      assert(Array.isArray(tuple) && tuple.length === 2, `${invariant.id}/${lane} must be [caseId, expectationProfile]`);
      const [caseId, profileId] = tuple;
      assert(typeof caseId === 'string' && caseId.length > 0, `${invariant.id}/${lane} has invalid case ID`);
      assert(!caseIds.has(caseId), `duplicate corpus case ID ${caseId}`);
      caseIds.add(caseId);
      assert(index.expectationProfiles[profileId], `${invariant.id}/${lane} references unknown expectation profile ${profileId}`);
    }
  }

  assert(Array.isArray(index.criticalCases), 'criticalCases must be an array');
  const criticalIds = index.criticalCases.map((entry) => entry.id);
  assert(new Set(criticalIds).size === criticalIds.length, 'critical case IDs must be unique');
  assert(sameJson(criticalIds, [...criticalIds].sort(compareText)), 'critical cases must be sorted by ID');
  const invariantSet = new Set(invariantIds);
  for (const criticalCase of index.criticalCases) {
    assert(invariantSet.has(criticalCase.invariant), `${criticalCase.id} references unknown invariant`);
    assert(criticalCase.availability === 'planned', `${criticalCase.id} must not claim vector availability`);
    assert(typeof criticalCase.javascript === 'string' && criticalCase.javascript.length > 0, `${criticalCase.id} lacks a JavaScript expectation`);
    assert(typeof criticalCase.rust === 'string' && criticalCase.rust.length > 0, `${criticalCase.id} lacks a Rust expectation`);
  }
  const criticalCoverage = [...new Set(index.criticalCases.map((entry) => entry.requirement))].sort(compareText);
  assert(sameJson(criticalCoverage, REQUIRED_CRITICAL_COVERAGE), `critical corpus coverage mismatch: found ${criticalCoverage.join(',')}`);

  const cohortFrameKinds = index.criticalCases
    .filter((entry) => entry.requirement === 'cohort-frame')
    .map((entry) => entry.kind)
    .sort(compareText);
  assert(sameJson(cohortFrameKinds, ['boundary', 'positive']), 'cohort frame coverage must name positive and boundary expectations');

  return {
    invariants: invariantIds.length,
    plannedCases: caseIds.size,
    criticalCases: criticalIds.length,
  };
}

export async function runV3CorpusManifestCheck({
  indexPath,
  invariantRegistryPath,
  internalReviewBriefPath,
} = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const resolvedIndexPath = indexPath || resolve(rootDir, 'docs/schema/corpus/v3/index.json');
  const resolvedRegistryPath = invariantRegistryPath || resolve(rootDir, 'docs/schema/v3/registry/review-invariants.json');
  const index = JSON.parse(await readFile(resolvedIndexPath, 'utf8'));
  const registry = JSON.parse(await readFile(resolvedRegistryPath, 'utf8'));
  assert(registry.format === 'quantum-vault-v3-review-invariant-registry/v1', 'review invariant registry format mismatch');
  assert(registry.status === 'proposed', 'review invariant registry must remain proposed');
  assert(Array.isArray(registry.invariants), 'review invariant registry must contain an invariants array');
  assert(new Set(registry.invariants).size === registry.invariants.length, 'review invariant registry contains duplicate IDs');
  assert(sameJson(registry.invariants, [...registry.invariants].sort(compareText)), 'review invariant registry must be sorted by ID');

  const report = verifyV3CorpusManifest(index, registry.invariants);
  report.internalVerified = false;
  if (internalReviewBriefPath) {
    const reviewBrief = await readFile(internalReviewBriefPath, 'utf8');
    const internalInvariantIds = extractReviewInvariantIds(reviewBrief);
    assert(
      sameJson(internalInvariantIds, registry.invariants),
      `internal review invariants differ from the checked-in registry: internal=${internalInvariantIds.join(',')}; registry=${registry.invariants.join(',')}`,
    );
    report.internalVerified = true;
  }
  return report;
}

async function main() {
  const verifyInternal = process.argv.slice(2).includes('--internal');
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const report = await runV3CorpusManifestCheck(verifyInternal ? {
    internalReviewBriefPath: resolve(rootDir, 'docs/internal/rework-v3/review-brief.md'),
  } : undefined);
  console.log(`V3 corpus manifest: PASS (${report.invariants} invariants, ${report.plannedCases} lane cases, ${report.criticalCases} critical cases; vectors remain planned; internal=${report.internalVerified ? 'verified' : 'not-requested'})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 corpus manifest: FAIL: ${error.message}`);
    process.exit(1);
  });
}
