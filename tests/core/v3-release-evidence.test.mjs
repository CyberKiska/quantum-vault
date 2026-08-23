import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3ReleaseEvidenceCheck,
  verifyV3ReleaseEvidenceDocuments,
} from '../../scripts/verify-v3-release-evidence.mjs';

const schemaNames = [
  'audit-scope.schema.json',
  'common.schema.json',
  'implementation-manifest.schema.json',
  'local-capability-report.schema.json',
  'provenance.schema.json',
  'reproduction.schema.json',
  'sbom-envelope.schema.json',
];

async function loadInputs() {
  const directory = 'docs/schema/v3/release-evidence';
  const schemas = {};
  for (const name of schemaNames) schemas[name] = JSON.parse(await readFile(`${directory}/${name}`, 'utf8'));
  return {
    registry: JSON.parse(await readFile(`${directory}/registry.json`, 'utf8')),
    schemas,
    inventory: JSON.parse(await readFile(`${directory}/offline-input-inventory.json`, 'utf8')),
    plan: JSON.parse(await readFile(`${directory}/reproducibility-plan.json`, 'utf8')),
    lockfile: JSON.parse(await readFile('package-lock.json', 'utf8')),
    wireDocuments: {
      archiveState: JSON.parse(await readFile('docs/schema/v3/archive-state.schema.json', 'utf8')),
      custodyCohort: JSON.parse(await readFile('docs/schema/v3/custody-cohort.schema.json', 'utf8')),
      preimages: JSON.parse(await readFile('docs/schema/v3/registry/preimages.json', 'utf8')),
    },
  };
}

test('v3 release-evidence candidates are closed, offline-scoped, and honestly incomplete', async () => {
  const report = await runV3ReleaseEvidenceCheck();
  assert.deepEqual(report, {
    schemas: 7,
    profiles: 6,
    resultLanes: 14,
    lockfileEntries: 36,
    preservedArchives: 0,
    rebuildsPlanned: 2,
  });
});

test('release-evidence verification rejects an unknown manifest field', async () => {
  const inputs = await loadInputs();
  const schema = inputs.schemas['implementation-manifest.schema.json'];
  schema.properties.latest = { type: 'boolean' };
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /must require every declared property exactly once/,
  );
});

test('release-evidence verification rejects premature SBOM profile promotion', async () => {
  const inputs = await loadInputs();
  inputs.registry.sbomDocumentProfiles[0].eligibility = 'accepted';
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /SBOM alternatives must remain reserved-disabled/,
  );
});

test('release-evidence verification rejects a claimed package archive without preserved bytes', async () => {
  const inputs = await loadInputs();
  inputs.inventory.lockfileClosure.preservedArchiveCount = 36;
  inputs.inventory.lockfileClosure.preservationStatus = 'preserved';
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /must not claim uncommitted package archives/,
  );
});

test('release-evidence verification requires two isolated network-denied rebuilds', async () => {
  const inputs = await loadInputs();
  inputs.plan.builderRuns[1].sharedMutableCache = true;
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /must not share a mutable cache/,
  );
});

test('release-evidence terms cannot enter candidate archive wire schemas', async () => {
  const inputs = await loadInputs();
  inputs.wireDocuments.archiveState.properties.cryptoProviders = { type: 'array' };
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /contains release-evidence term cryptoProviders/,
  );
});
