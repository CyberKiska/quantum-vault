import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { V3_DEEP_ARCHIVE_PROFILE_ID } from '../src/core/crypto/v3/archive-objects/archive-state.js';
import { exportExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { assertV3M2QualifiedFixtureRuntime } from './lib/v3-m2-qualified-runtime.mjs';
import { buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';

assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const root = 'docs/schema/corpus/v3';
const directory = root + '/m2/deep-archive';
const vectors = [];
const digest = (bytes) => createHash('sha3-512').update(bytes).digest('hex');
async function save(name, bytes) {
  await writeFile(directory + '/' + name, bytes);
  const negative = name.startsWith('extra-slot-') && name.endsWith('.qvct');
  vectors.push({ file: name, sha3_512: digest(bytes), outcome: negative ? 'negative' : 'positive',
    ...(negative ? { firstFailingStage: 9, publicErrorClass: 'policy-ineligible', expectedSecretProviderCallCount: 0,
      expectedWorkCount: 17, workCountUnit: 'stage-9-join-attempts-through-first-refusal', allocationCeilingBytes: 1_050_268, expectedPlaintextCallbackCount: 0 } : {}) });
}
await mkdir(directory, { recursive: true });
for (const kind of ['positive', 'extra-slot']) {
  const fixture = await buildV3M2RecoveryFixture({ archiveStateProfileId: V3_DEEP_ARCHIVE_PROFILE_ID,
    extraThresholdRoute: kind === 'extra-slot' });
  await save(kind + '-pin.json', exportExploratoryV3RecoveryIntent({
    expectedArchiveStateProfileId: V3_DEEP_ARCHIVE_PROFILE_ID, expectedCohortRef: fixture.expectedCohortRef }));
  for (const [index, inner] of fixture.capsules.entries()) {
    // Frame both cases identically. The product writer must refuse the negative fixture.
    const prefix = Buffer.alloc(16);
    prefix.write('QVCT'); prefix.writeUInt16BE(3, 4); prefix.writeBigUInt64BE(BigInt(inner.length), 8);
    await save(kind + '-' + index + '.qvct', Buffer.concat([prefix, inner]));
  }
}
const format = 'quantum-vault-v31-deep-archive-corpus/v1';
const status = 'exploratory-disabled';
const index = JSON.stringify({ format, status, vectors }, null, 2) + '\n';
await writeFile(directory + '/index.json', index);
