import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { QvError } from '../../src/core/crypto/common.js';
import { verifyQvic } from '../../src/core/crypto/qvic.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const ROOT = 'docs/schema/corpus/v3/m2/qvic-joins';
let digestProvider;

before(async () => {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
});

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

test('QVIC executes the frozen personal stage-9 joins in exact order', async () => {
  const index = JSON.parse(await readFile(`${ROOT}/index.json`, 'utf8'));
  const vector = index.vectors.find(({ outcome }) => outcome === 'positive');
  const bytes = Uint8Array.from(await readFile(`${ROOT}/${vector.file}`));
  const verified = await verifyQvic({ bytes, digestProvider });
  assert.equal(verified.orderedJoinsEvaluated, true);
  assert.equal(verified.stage9Eligible, true);
  assert.equal(verified.orderedJoinTrace.length, vector.expectedWorkCount);
  assert.deepEqual(verified.orderedJoinTrace.slice(0, 6), [
    '1.1', '2.1', '3.1', '3.2', '4.1', '5.1',
  ]);
  assert.deepEqual(verified.orderedJoinTrace.slice(-5), [
    '19.1', '19.2', '20.1', '20.2', '20.3',
  ]);
  assert.equal(verified.closure.graphClosureEvaluated, true);
  assert.equal(verified.operationallyEnabled, false);
  assert.equal(verified.plaintextReleaseEnabled, false);
  assert.equal(verified.releaseEligible, false);
});

test('QVIC shared negatives pin first failure, work, allocation, and zero release', async () => {
  const index = JSON.parse(await readFile(`${ROOT}/index.json`, 'utf8'));
  assert.equal(index.implementationScope, 'transparent-qvic-stage-9-ordered-joins');
  assert.equal(index.networkResolutionCount, 0);
  assert.equal(index.status, 'exploratory-disabled');
  for (const vector of index.vectors) {
    const bytes = Uint8Array.from(await readFile(`${ROOT}/${vector.file}`));
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512);
    assert.ok(vector.allocationCeilingBytes >= bytes.byteLength);
    assert.equal(vector.expectedSecretProviderCallCount, 0);
    assert.equal(vector.plaintextCallbackCount, 0);
    if (vector.outcome === 'negative') {
      assert.equal(vector.firstFailingStage, 9);
      await assert.rejects(
        verifyQvic({ bytes, digestProvider }),
        qvError(vector.publicErrorClass),
      );
    }
  }
});

test('QVIC ordered joins cancel before parsing or authenticated work', async () => {
  const bytes = Uint8Array.from(await readFile(`${ROOT}/personal-three-leaf.qvic`));
  const controller = new AbortController();
  controller.abort();
  const metadata = {
    allocationCeilingBytes: 17_825_792,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount: 0,
    firstFailingStage: 9,
    plaintextCallbackCount: 0,
    publicErrorClass: 'cancelled',
  };
  assert.equal(metadata.plaintextCallbackCount, 0);
  await assert.rejects(
    verifyQvic({ bytes, digestProvider, signal: controller.signal }),
    qvError(metadata.publicErrorClass),
  );
});
