import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { exportExploratoryV3RecoveryIntent } from '../src/core/crypto/v3/m2/recovery-intent.js';
import { buildV3M2RecoveryFixture } from '../tests/helpers/v3-m2-recovery-fixture.mjs';
import { substituteOneV3RecoveryCapsule } from '../tests/helpers/v3-m2-admission-fixture.mjs';

const root = 'docs/schema/corpus/v3/m2/recovery-intent';
await mkdir(root, { recursive: true });
const original = await buildV3M2RecoveryFixture();
const replacement = await buildV3M2RecoveryFixture({ distributionNonce: '67'.repeat(32) });
assert.deepEqual(original.expectedStateRef, replacement.expectedStateRef);
assert.notDeepEqual(original.expectedCohortRef, replacement.expectedCohortRef);
const pin = { expectedCohortRef: original.expectedCohortRef };
const canonical = exportExploratoryV3RecoveryIntent(pin);
const json = new TextDecoder().decode(canonical);
const ref = JSON.stringify(original.expectedCohortRef);
const vectors = [];
async function write(id, bytes, kind, outcome = 'negative') {
  const file = `${id}.${kind === 'intent' ? 'json' : 'qvic'}`;
  await writeFile(`${root}/${file}`, bytes);
  vectors.push({
    allocationCeilingBytes: 1_048_576,
    expectedPlaintextCallbackCount: 0,
    expectedProviderCallCount: 0,
    expectedWorkCount: 0,
    file,
    firstFailingStage: outcome === 'negative' ? 10 : null,
    id, kind, outcome,
    publicErrorClass: outcome === 'negative' ? 'unanchored' : null,
    sealedPublicErrorClass: outcome === 'negative' ? 'unanchored' : null,
    sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  });
}
await write('original-pin', canonical, 'intent', 'positive');
await write('replacement-pin', exportExploratoryV3RecoveryIntent({
  expectedCohortRef: replacement.expectedCohortRef,
}), 'intent', 'positive');
const invalid = {
  missing: '{}',
  'old-state-pin': JSON.stringify({ expectedStateRef: original.expectedStateRef }),
  'extra-state-pin': new TextDecoder().decode(canonicalizeJsonToBytes({ ...pin,
    expectedStateRef: original.expectedStateRef })),
  'duplicate-pin': `{"expectedCohortRef":${ref},"expectedCohortRef":${ref}}`,
  'duplicate-reference-field': json.replace('"digestAlgorithm":',
    '"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestAlgorithm":'),
  'extra-reference-field': json.replace('"objectType":', '"label":"private","objectType":'),
  'wrong-type': json.replace('custody-cohort', 'archive-state'),
  'wrong-algorithm': json.replace('SHA3-512', 'SHA3-256'),
  'uppercase-digest': json.replace(original.expectedCohortRef.digestValue,
    original.expectedCohortRef.digestValue.toUpperCase()),
  'short-digest': json.replace(original.expectedCohortRef.digestValue, 'ab'),
  'whitespace': `${json}\n`,
  'noncanonical-order': `{"expectedCohortRef":{"objectType":"custody-cohort","digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"${original.expectedCohortRef.digestValue}"}}`,
  truncated: json.slice(0, -1),
  'at-cap-invalid': json.padEnd(4096, ' '),
  oversize: json.padEnd(4097, ' '),
};
for (const [id, value] of Object.entries(invalid)) {
  await write(id, new TextEncoder().encode(value), 'intent');
}
await write('invalid-utf8', Uint8Array.of(0xff), 'intent');
await write('substituted-share', await substituteOneV3RecoveryCapsule({
  bytes: original.capsules[0], digestProvider: original.digestProvider,
}), 'capsule');
for (const [index, bytes] of replacement.capsules.entries()) {
  await write(`replacement-capsule-${index}`, bytes, 'capsule', 'positive');
}
await writeFile(`${root}/index.json`, `${JSON.stringify({
  corpus: 'quantum-vault-v3-m2-recovery-intent/v1',
  expectedCohortRef: original.expectedCohortRef,
  expectedResult: { anchoredStateRef: original.expectedStateRef },
  replacementCohortRef: replacement.expectedCohortRef,
  maximumPortableBytes: 4096,
  networkResolutionCount: 0,
  status: 'exploratory-disabled',
  vectors,
}, null, 2)}\n`);
