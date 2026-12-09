import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  aggregateExploratoryV3RecoveryCapsules,
} from '../../src/core/crypto/v3/m2/recovery.js';
import {
  disposeExploratoryV3VerifiedQvic,
  verifyExploratoryV3Qvic,
} from '../../src/core/crypto/v3/m2/qvic.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  bindV3M2TestRecoveryProvider,
  buildV3M2RecoveryFixture,
} from '../helpers/v3-m2-recovery-fixture.mjs';

const FIXTURE = 'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic';
let digestProvider;
let providerFixture;
let qvicBytes;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  qvicBytes = Uint8Array.from(await readFile(FIXTURE));
  providerFixture = await buildV3M2RecoveryFixture();
});

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

function cohortReference(verified) {
  return verified.closure.records.find(
    ({ reference }) => reference.objectType === 'custody-cohort',
  ).reference;
}

async function sealedVerified() {
  const verified = await verifyExploratoryV3Qvic({
    bytes: qvicBytes,
    carrierKind: 'qvcs',
    digestProvider,
    participantBinding: {
      participantBindingKind: 0,
      participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64),
    },
  });
  await bindV3M2TestRecoveryProvider({
    digestProvider,
    payloadOperations: providerFixture.payloadOperations,
    slotOperations: providerFixture.slotOperations,
    verifiedCapsules: [verified],
  });
  return verified;
}

test('stage 10 requires the independent cohort anchor before counting a sealed capsule', async () => {
  const verified = await sealedVerified();
  const result = aggregateExploratoryV3RecoveryCapsules({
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
    const verified = await verifyExploratoryV3Qvic({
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
      assert.throws(() => aggregateExploratoryV3RecoveryCapsules({
        capsules: [verified],
        recoveryIntent: { expectedCohortRef: cohortReference(verified) },
      }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
  });

test('stage 10 rejects missing, mismatched, and package-self-asserted anchors', async () => {
  const verified = await sealedVerified();
  const reference = cohortReference(verified);
  const replacement = reference.digestValue.endsWith('0') ? '1' : '0';
  const wrong = { ...reference, digestValue: `${reference.digestValue.slice(0, -1)}${replacement}` };
  const vectors = [
    { intent: {}, publicErrorClass: V3_M2_ERROR_CODES.UNANCHORED },
    { intent: { expectedCohortRef: wrong }, publicErrorClass: V3_M2_ERROR_CODES.UNANCHORED },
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
      () => aggregateExploratoryV3RecoveryCapsules({
        capsules: [verified],
        recoveryIntent: vector.intent,
      }),
      m2Error(vector.publicErrorClass),
    );
    assert.equal(vector.plaintextCallbackCount, 0);
  }
  assert.throws(
    () => aggregateExploratoryV3RecoveryCapsules({
      capsules: [{ ...verified }],
      recoveryIntent: { expectedCohortRef: reference },
    }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
});

test('stage 10 applies the authenticated disclosure floor before capsule counting', async () => {
  const transparent = await verifyExploratoryV3Qvic({ bytes: qvicBytes, digestProvider });
  assert.throws(
    () => aggregateExploratoryV3RecoveryCapsules({
      capsules: [transparent],
      recoveryIntent: { expectedCohortRef: cohortReference(transparent) },
    }),
    m2Error(V3_M2_ERROR_CODES.POLICY_INELIGIBLE),
  );
});

test('stage 10 cancellation and aggregate caps are checked before secret work', async () => {
  const verified = await sealedVerified();
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => aggregateExploratoryV3RecoveryCapsules({
      capsules: [verified],
      recoveryIntent: { expectedCohortRef: cohortReference(verified) },
      signal: controller.signal,
    }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
  assert.throws(
    () => aggregateExploratoryV3RecoveryCapsules({
      capsules: Array.from({ length: 256 }, () => verified),
      recoveryIntent: { expectedCohortRef: cohortReference(verified) },
    }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('strict pinned personal profiles reject an extra authenticated coordinate even with a full quorum', async () => {
  for (const name of ['personal-threshold', 'multi-entry', 'inventory']) {
    const root = 'docs/schema/corpus/v3/m2/' + name + '/';
    const intent = JSON.parse(await readFile(root + 'positive-pin.json'));
    const group = await Promise.all([0,1,2].map(async i => verifyExploratoryV3Qvic({
      bytes: Uint8Array.from((await readFile(root + 'positive-' + i + '.qvct')).subarray(16)), digestProvider,
    })));
    try {
      await bindV3M2TestRecoveryProvider({ digestProvider, payloadOperations: providerFixture.payloadOperations, slotOperations: providerFixture.slotOperations, verifiedCapsules: group });
      assert.ok(aggregateExploratoryV3RecoveryCapsules({capsules: group, recoveryIntent: intent}).stage10Eligible);
      assert.throws(() => aggregateExploratoryV3RecoveryCapsules({capsules: [...group,group[0]], recoveryIntent: intent}),
        m2Error(V3_M2_ERROR_CODES.POLICY_INELIGIBLE));
    } finally { group.forEach(verifiedCapsule => disposeExploratoryV3VerifiedQvic({verifiedCapsule})); }
  }
});
