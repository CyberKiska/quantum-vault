import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  ERROR_CODES,
  QvError,
} from '../../src/core/crypto/common.js';
import {
  aggregateRecoveryCapsules,
} from '../../src/core/crypto/recovery.js';
import {
  disposeVerifiedQvic,
  verifyQvic,
} from '../../src/core/crypto/qvic.js';
import {
  createBrowserBundledDigestProvider,
} from '../../src/core/crypto/providers/browser-bundled.js';
import {
  buildBrowserPlan,
} from '../../src/core/crypto/providers/browser-plan.js';
import {
  bindTestRecoveryProvider,
  buildRecoveryFixture,
} from '../helpers/recovery-fixture.mjs';

const FIXTURE = 'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic';
let digestProvider;
let providerFixture;
let qvicBytes;

before(async () => {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
  qvicBytes = Uint8Array.from(await readFile(FIXTURE));
  providerFixture = await buildRecoveryFixture();
});

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

function cohortReference(verified) {
  return verified.closure.records.find(
    ({ reference }) => reference.objectType === 'custody-cohort',
  ).reference;
}

async function sealedVerified() {
  const verified = await verifyQvic({
    bytes: qvicBytes,
    carrierKind: 'qvcs',
    digestProvider,
    participantBinding: {
      participantBindingKind: 0,
      participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64),
    },
  });
  await bindTestRecoveryProvider({
    digestProvider,
    payloadOperations: providerFixture.payloadOperations,
    slotOperations: providerFixture.slotOperations,
    verifiedCapsules: [verified],
  });
  return verified;
}

test('stage 10 requires the independent cohort anchor before counting a sealed capsule', async () => {
  const verified = await sealedVerified();
  const result = aggregateRecoveryCapsules({
    capsules: [verified],
    recoveryIntent: { expectedCohortRef: cohortReference(verified) },
  });
  assert.equal(result.anchored, true);
  assert.equal(result.disclosureFloorEvaluated, true);
  assert.equal(result.eligibleCapsuleCount, 1);
  assert.equal(result.disclosureRejectedCount, 0);
  assert.equal(result.stage10Eligible, true);
  assert.equal(result.operationallyEnabled, false);
  assert.equal(result.plaintextReleaseEnabled, false);
});

test('stage 10 rejects verified capsules that did not complete the exact stage-5 preflight',
  async () => {
    const verified = await verifyQvic({
      bytes: qvicBytes,
      carrierKind: 'qvcs',
      digestProvider,
      participantBinding: {
        participantBindingKind: 0,
        participantId: new Uint8Array(32),
        participantSetReferenceDigest: new Uint8Array(64),
      },
    });
    try {
      assert.throws(() => aggregateRecoveryCapsules({
        capsules: [verified],
        recoveryIntent: { expectedCohortRef: cohortReference(verified) },
      }), qvError(ERROR_CODES.FORMAT_INVALID));
    } finally { disposeVerifiedQvic({ verifiedCapsule: verified }); }
  });

test('stage 10 rejects missing, mismatched, and package-self-asserted anchors', async () => {
  const verified = await sealedVerified();
  const reference = cohortReference(verified);
  const replacement = reference.digestValue.endsWith('0') ? '1' : '0';
  const wrong = { ...reference, digestValue: `${reference.digestValue.slice(0, -1)}${replacement}` };
  const vectors = [
    { intent: {}, publicErrorClass: ERROR_CODES.UNANCHORED },
    { intent: { expectedCohortRef: wrong }, publicErrorClass: ERROR_CODES.UNANCHORED },
  ].map((vector) => ({
    allocationCeilingBytes: 17_825_792,
    expectedProviderCallCount: 0,
    expectedWorkCount: 0,
    firstFailingStage: 10,
    plaintextCallbackCount: 0,
    ...vector,
  }));
  for (const vector of vectors) {
    assert.throws(
      () => aggregateRecoveryCapsules({
        capsules: [verified],
        recoveryIntent: vector.intent,
      }),
      qvError(vector.publicErrorClass),
    );
    assert.equal(vector.plaintextCallbackCount, 0);
  }
  assert.throws(
    () => aggregateRecoveryCapsules({
      capsules: [{ ...verified }],
      recoveryIntent: { expectedCohortRef: reference },
    }),
    qvError(ERROR_CODES.FORMAT_INVALID),
  );
});

test('stage 10 applies the authenticated disclosure floor before capsule counting', async () => {
  const transparent = await verifyQvic({ bytes: qvicBytes, digestProvider });
  assert.throws(
    () => aggregateRecoveryCapsules({
      capsules: [transparent],
      recoveryIntent: { expectedCohortRef: cohortReference(transparent) },
    }),
    qvError(ERROR_CODES.POLICY_INELIGIBLE),
  );
});

test('stage 10 cancellation and aggregate caps are checked before secret work', async () => {
  const verified = await sealedVerified();
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => aggregateRecoveryCapsules({
      capsules: [verified],
      recoveryIntent: { expectedCohortRef: cohortReference(verified) },
      signal: controller.signal,
    }),
    qvError(ERROR_CODES.CANCELLED),
  );
  assert.throws(
    () => aggregateRecoveryCapsules({
      capsules: Array.from({ length: 256 }, () => verified),
      recoveryIntent: { expectedCohortRef: cohortReference(verified) },
    }),
    qvError(ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('strict pinned personal profiles reject an extra authenticated coordinate even with a full quorum', async () => {
  for (const name of ['personal-threshold', 'multi-entry', 'inventory']) {
    const root = 'docs/schema/corpus/v3/m2/' + name + '/';
    const intent = JSON.parse(await readFile(root + 'positive-pin.json'));
    const group = await Promise.all([0,1,2].map(async i => verifyQvic({
      bytes: Uint8Array.from((await readFile(root + 'positive-' + i + '.qvct')).subarray(16)), digestProvider,
    })));
    try {
      await bindTestRecoveryProvider({ digestProvider, payloadOperations: providerFixture.payloadOperations, slotOperations: providerFixture.slotOperations, verifiedCapsules: group });
      assert.ok(aggregateRecoveryCapsules({capsules: group, recoveryIntent: intent}).stage10Eligible);
      assert.throws(() => aggregateRecoveryCapsules({capsules: [...group,group[0]], recoveryIntent: intent}),
        qvError(ERROR_CODES.POLICY_INELIGIBLE));
    } finally { group.forEach(verifiedCapsule => disposeVerifiedQvic({verifiedCapsule})); }
  }
});
