import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_DEEP_ARCHIVE_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID, V3_PERSONAL_THRESHOLD_PROFILE_ID } from '../src/core/crypto/v3/archive-objects/archive-state.js';
import { verifyExploratoryV3Qvic } from '../src/core/crypto/v3/m2/qvic.js';
import { exportExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';

assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const root = 'docs/schema/corpus/v3';
const mode = process.argv[2];
if (process.argv.length > 3 || ![undefined, '--personal-threshold', '--multi-entry', '--inventory'].includes(mode)) throw new Error('unknown corpus option');
const personal = mode === '--personal-threshold', multi = mode === '--multi-entry', inventory = mode === '--inventory';
if (inventory) {
  await generateInventory();
  process.exit(0);
}
const directory = root + '/m2/' + (multi ? 'multi-entry' : personal ? 'personal-threshold' : 'deep-archive');
const profileId = multi ? V3_PERSONAL_MULTI_ENTRY_PROFILE_ID : personal ? V3_PERSONAL_THRESHOLD_PROFILE_ID : V3_DEEP_ARCHIVE_PROFILE_ID;
const vectors = [];
const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
async function save(name, bytes) {
  await writeFile(directory + '/' + name, bytes);
  const negative = (name.startsWith('extra-slot-') || name.startsWith('unequal-')) && name.endsWith('.qvct');
  vectors.push({ file: name, sha3_512: digest(bytes), outcome: negative ? 'negative' : 'positive',
    ...(negative ? { firstFailingStage: 9, publicErrorClass: 'policy-ineligible', expectedSecretProviderCallCount: 0,
      expectedWorkCount: 17, workCountUnit: 'stage-9-join-attempts-through-first-refusal', allocationCeilingBytes: 1_050_268, expectedPlaintextCallbackCount: 0 } : {}) });
}
await mkdir(directory, { recursive: true });
for (const kind of personal || multi ? ['positive', 'unequal', 'extra-slot'] : ['positive', 'extra-slot']) {
  const fixture = await buildV3M2RecoveryFixture({ archiveStateProfileId: profileId,
    ...(personal ? { shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: kind === 'unequal' ? 2 : 3 } : {}),
    ...(multi ? { multiEntry: true, shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: kind === 'unequal' ? 2 : 3 } : {}),
    extraThresholdRoute: kind === 'extra-slot' });
  await save(kind + '-pin.json', exportExploratoryV3RecoveryIntent({
    expectedArchiveStateProfileId: profileId, expectedCohortRef: fixture.expectedCohortRef }));
  for (const [index, inner] of fixture.capsules.entries()) {
    // Frame both cases identically. The product writer must refuse the negative fixture.
    const prefix = Buffer.alloc(16);
    prefix.write('QVCT'); prefix.writeUInt16BE(3, 4); prefix.writeBigUInt64BE(BigInt(inner.length), 8);
    await save(kind + '-' + index + '.qvct', Buffer.concat([prefix, inner]));
  }
}
const format = multi ? 'quantum-vault-v31-multi-entry-corpus/v1' : personal ? 'quantum-vault-v31-personal-threshold-corpus/v1' : 'quantum-vault-v31-deep-archive-corpus/v1';
const status = 'exploratory-disabled';
const index = JSON.stringify({ format, status, vectors }, null, 2) + '\n';
await writeFile(directory + '/index.json', index);

// The auditable inventory: an intact 3-of-4 cohort, two corrupted lists, both one-sided profile pairings
// and two descriptors whose list and profile disagree.
async function generateInventory() {
  const directory = root + '/m2/inventory';
  const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
  const vectors = [];
  const kinds = {
    positive: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true },
    altered: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'altered', failure: ['fixity-failed', '20.4'] },
    reordered: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'reordered', failure: ['fixity-failed', '20.4'] },
    unlisted: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: false, failure: ['context-mismatch', '14.3'] },
    foreign: { state: V3_PERSONAL_THRESHOLD_PROFILE_ID, inventory: true, failure: ['context-mismatch', '14.3'] },
    unprofiled: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'unprofiled', failure: ['format-invalid', null] },
    missing: { state: V3_PERSONAL_INVENTORY_PROFILE_ID, inventory: true, inventoryTamper: 'missing', failure: ['format-invalid', null] },
  };
  await mkdir(directory, { recursive: true });
  let positiveTrace;
  for (const [kind, { state, inventory: listed, inventoryTamper, failure }] of Object.entries(kinds)) {
    const fixture = await buildV3M2RecoveryFixture({ archiveStateProfileId: state, listInventory: listed, inventoryTamper,
      shareCount: 4, shareThreshold: 3, fragmentRecoveryCount: 3 });
    if (kind === 'positive') {
      const verified = await verifyExploratoryV3Qvic({ bytes: fixture.capsules[0], digestProvider: fixture.digestProvider });
      positiveTrace = [...verified.orderedJoinTrace];
    }
    const pin = exportExploratoryV3RecoveryIntent({ expectedArchiveStateProfileId: state, expectedCohortRef: fixture.expectedCohortRef });
    await writeFile(directory + '/' + kind + '-pin.json', pin);
    vectors.push({ file: kind + '-pin.json', sha3_512: digest(pin), outcome: 'positive' });
    for (const [index, inner] of fixture.capsules.entries()) {
      const prefix = Buffer.alloc(16);
      prefix.write('QVCT'); prefix.writeUInt16BE(3, 4); prefix.writeBigUInt64BE(BigInt(inner.length), 8);
      const bytes = Buffer.concat([prefix, inner]);
      const file = kind + '-' + index + '.qvct';
      await writeFile(directory + '/' + file, bytes);
      vectors.push({ file, sha3_512: digest(bytes), outcome: failure ? 'negative' : 'positive',
        ...(failure ? { firstFailingStage: 9, ...(failure[1] ? { failingSubcheck: failure[1] } : {}), publicErrorClass: failure[0],
          expectedSecretProviderCallCount: 0, expectedWorkCount: failure[1] ? positiveTrace.indexOf(failure[1]) + 1 : 0, workCountUnit: 'stage-9-join-attempts-through-first-refusal',
          allocationCeilingBytes: 1_050_268, expectedPlaintextCallbackCount: 0 } : {}) });
    }
  }
  if (positiveTrace.at(-1) !== '20.4') throw new Error('inventory subcheck did not run');
  const index = JSON.stringify({ format: 'quantum-vault-v31-inventory-corpus/v1', status: 'exploratory-disabled', vectors }, null, 2) + '\n';
  await writeFile(directory + '/index.json', index);
}
