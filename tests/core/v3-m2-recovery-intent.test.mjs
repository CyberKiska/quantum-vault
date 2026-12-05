import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  exportExploratoryV3RecoveryIntent as exportIntent,
  importExploratoryV3RecoveryIntent as importIntent,
  snapshotExploratoryV3RecoveryIntent as snapshotIntent,
} from '../../src/core/crypto/v3/m2/recovery-intent.js';
import {
  aggregateExploratoryV3RecoveryCapsules as admit,
  publicExploratoryV3RecoveryAdmissionError as publicError,
  publicExploratoryV3RecoveryAdmissionResult as publicResult,
  reconstructExploratoryV3Archive,
} from '../../src/core/crypto/v3/m2/recovery.js';
import { verifyExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { createExploratoryV3PersonalArchivePackage } from '../../src/core/crypto/v3/m2/archive-package.js';
import { V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import { bindV3M2TestRecoveryProvider, buildV3M2RecoveryFixture } from '../helpers/v3-m2-recovery-fixture.mjs';

const root = 'docs/schema/corpus/v3/m2/recovery-intent';
const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
const errorIs = (code) => (error) => error instanceof V3M2Error && error.code === code;
let fixture;
before(async () => { fixture = await buildV3M2RecoveryFixture(); });

async function verified(bytes, carrierKind = 'qvct') {
  const capsule = await verifyExploratoryV3Qvic({
    bytes, digestProvider: fixture.digestProvider, carrierKind,
    ...(carrierKind === 'qvcs' ? { participantBinding: {
      participantBindingKind: 0, participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64),
    } } : {}),
  });
  await bindV3M2TestRecoveryProvider({ ...fixture, verifiedCapsules: [capsule] });
  return capsule;
}

test('portable intent corpus rejects invalid inputs and exports exact canonical bytes', async () => {
  for (const vector of index.vectors.filter(({ kind }) => kind === 'intent')) {
    const bytes = Uint8Array.from(await readFile(`${root}/${vector.file}`));
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512);
    if (vector.outcome === 'positive') {
      const imported = importIntent(bytes);
      assert.ok(Object.isFrozen(imported) && Object.isFrozen(imported.expectedCohortRef));
      assert.deepEqual(exportIntent(imported), bytes, vector.id);
    } else {
      assert.throws(() => importIntent(bytes), errorIs('unanchored'), vector.id);
    }
  }
});

test('local snapshot rejects extra fields and accessors without invoking them', () => {
  let getterCalls = 0;
  const reference = fixture.expectedCohortRef;
  const accessor = {};
  Object.defineProperty(accessor, 'expectedCohortRef', {
    enumerable: true, get() { getterCalls += 1; return reference; },
  });
  for (const input of [undefined, null, [], {}, accessor,
    { expectedStateRef: fixture.expectedStateRef },
    { expectedCohortRef: reference, label: 'untrusted' },
    { expectedCohortRef: { ...reference, [Symbol('extra')]: true } },
    { expectedCohortRef: { ...reference, digestValue: 7 } },
    { expectedCohortRef: fixture.expectedStateRef },
  ]) assert.throws(() => snapshotIntent(input), errorIs('unanchored'));
  assert.equal(getterCalls, 0);
  assert.throws(() => importIntent(new Uint8Array(new SharedArrayBuffer(4096))),
    errorIs('unanchored'));
});

test('transaction snapshot survives caller, source-byte and export-byte mutation', async () => {
  const local = { expectedCohortRef: { ...fixture.expectedCohortRef } };
  const immutable = snapshotIntent(local);
  local.expectedCohortRef.digestValue = '00'.repeat(64);
  const bytes = exportIntent(immutable);
  const imported = importIntent(bytes);
  bytes.fill(0);
  assert.deepEqual(imported.expectedCohortRef, fixture.expectedCohortRef);
  const capsule = await verified(fixture.capsules[0]);
  const admitted = admit({ capsules: [capsule], recoveryIntent: imported });
  assert.deepEqual(admitted.anchoredCohortRef, fixture.expectedCohortRef);
  assert.deepEqual(admitted.anchoredStateRef, fixture.expectedStateRef);
  assert.throws(() => { admitted.anchoredCohortRef.digestValue = 'ab'.repeat(64); }, TypeError);
  assert.equal(snapshotIntent(imported), imported, 'one validated snapshot per transaction');
});

test('probe B and same-state honest replacement fail the original cohort pin before counting', async () => {
  for (const carrierKind of ['qvct', 'qvcs']) {
    for (const file of ['substituted-share.qvic', 'replacement-capsule-0.qvic']) {
      const bytes = Uint8Array.from(await readFile(`${root}/${file}`));
      const capsule = await verified(bytes, carrierKind);
      assert.equal(capsule.stage9Eligible, true);
      const state = capsule.closure.records.find(({ reference }) => reference.objectType === 'archive-state');
      assert.deepEqual({ ...state.reference }, fixture.expectedStateRef);
      assert.notDeepEqual(capsule.capsule.descriptor.cohortRef, fixture.expectedCohortRef);
      const before = { ...fixture.workCounter };
      for (const recoveryIntent of [undefined, {},
        { expectedStateRef: fixture.expectedStateRef },
        { expectedCohortRef: fixture.expectedCohortRef },
      ]) {
        assert.throws(() => admit({ capsules: [capsule], recoveryIntent }), errorIs('unanchored'));
      }
      assert.deepEqual(fixture.workCounter, before, 'no admission secret-provider work');
    }
  }
});

test('explicit replacement adoption recovers the threshold while retaining the original kit pin', async () => {
  const original = importIntent(Uint8Array.from(await readFile(`${root}/original-pin.json`)));
  const replacement = importIntent(Uint8Array.from(await readFile(`${root}/replacement-pin.json`)));
  const capsules = await Promise.all([0, 1].map(async (n) => verified(
    Uint8Array.from(await readFile(`${root}/replacement-capsule-${n}.qvic`)),
  )));
  await bindV3M2TestRecoveryProvider({ ...fixture, verifiedCapsules: capsules });
  const stage10 = admit({ capsules, recoveryIntent: replacement });
  assert.deepEqual(stage10.anchoredStateRef, fixture.expectedStateRef);
  assert.equal(stage10.stateOrigin, 'bound-transitively-through-pinned-cohort');
  assert.equal(stage10.distributionOrigin, 'bound-to-independent-creation-record');
  const restored = await reconstructExploratoryV3Archive({
    ...fixture, stage10, authorizeSecretWork: async () => true,
    authorizePlaintextRelease: async () => true,
    consume: (_bytes, context) => context.qvrp.entries[0],
  });
  assert.deepEqual(restored, fixture.expectedEntry);
  const oldCapsule = await verified(fixture.capsules[0]);
  assert.throws(() => admit({ capsules: [oldCapsule], recoveryIntent: replacement }), errorIs('unanchored'));
  assert.equal(admit({ capsules: [oldCapsule], recoveryIntent: original }).stage10Eligible, true);
  assert.deepEqual(original.expectedCohortRef, fixture.expectedCohortRef);
});

test('trusted synthetic creation exports and reimports its checked cohort exactly', async () => {
  // This local fixture is the creator input. No candidate's displayed ref is adopted.
  const created = await createExploratoryV3PersonalArchivePackage({
    carrierKind: 'qvct', digestProvider: fixture.digestProvider,
    innerCapsuleBytes: fixture.capsules,
  });
  assert.equal(created.selfChecked, true);
  assert.deepEqual(created.cohortRef, fixture.expectedCohortRef);
  const exported = exportIntent({ expectedCohortRef: created.cohortRef });
  assert.deepEqual(importIntent(exported).expectedCohortRef, created.cohortRef);
  assert.deepEqual(exported, Uint8Array.from(await readFile(`${root}/original-pin.json`)));
  assert.equal(created.productionEligible, false);
  assert.equal(Object.hasOwn(created, 'recoveryKitComplete'), false);
});

test('public sealed diagnostics contain neither hidden reference nor capsule inventory', async () => {
  const stage10 = admit({ capsules: [await verified(fixture.capsules[0], 'qvcs')],
    recoveryIntent: { expectedCohortRef: fixture.expectedCohortRef } });
  const result = publicResult(stage10);
  assert.deepEqual(Object.keys(result).sort(), [
    'anchored', 'conformingBytesEnabled', 'distributionOrigin', 'operationallyEnabled',
    'plaintextReleaseEnabled', 'productionEligible', 'releaseEligible', 'stage10Eligible',
    'stateOrigin', 'status',
  ].sort());
  const serialized = JSON.stringify(result);
  for (const hidden of [fixture.expectedCohortRef.digestValue, fixture.expectedStateRef.digestValue,
    'anchoredCohortRef', 'anchoredStateRef', 'eligibleCapsules']) assert.ok(!serialized.includes(hidden));
  for (const [internal, expected] of [['unanchored', 'unanchored'],
    ['fixity-failed', 'locked-or-corrupt'], ['cancelled', 'cancelled']]) {
    const diagnostic = publicError(new V3M2Error(internal), { carrierKind: 'qvcs' });
    assert.equal(diagnostic.code, expected);
    assert.ok(!String(diagnostic).includes(fixture.expectedCohortRef.digestValue));
  }
});

test('cancellation precedes portable processing and admission without provider work', async () => {
  const controller = new AbortController();
  controller.abort();
  const options = { signal: controller.signal };
  const before = { ...fixture.workCounter };
  assert.throws(() => importIntent(new Uint8Array(4097), options), errorIs('cancelled'));
  assert.throws(() => exportIntent({}, options), errorIs('cancelled'));
  assert.throws(() => admit({ ...options, capsules: [], recoveryIntent: {} }), errorIs('cancelled'));
  assert.deepEqual(fixture.workCounter, before);
});

test('Deep Archive pins select the exact state profile and refuse ambiguity', async () => {
  const prefix = 'docs/schema/corpus/v3/m2/deep-archive/';
  const portable = await readFile(prefix + 'positive-pin.json');
  const deep = importIntent(portable);
  assert.deepEqual(Buffer.from(exportIntent(deep)), portable);
  for (const id of [null, '', 'QV-ARCHIVE-STATE-v1', 'QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v2']) {
    assert.throws(() => snapshotIntent({ ...deep, expectedArchiveStateProfileId: id }), errorIs('unanchored'));
  }
  const capsule = await verified((await readFile(prefix + 'positive-0.qvct')).subarray(16));
  assert.deepEqual(capsule.orderedJoinTrace.filter((value) => value.startsWith('12.')), ['12.1', '12.2', '12.3']);
  const index = JSON.parse(await readFile(prefix + 'index.json', 'utf8'));
  const attemptsThroughRefusal = capsule.orderedJoinTrace.indexOf('12.3') + 1;
  for (const negative of index.vectors.filter((vector) => vector.outcome === 'negative')) {
    assert.equal(negative.workCountUnit, 'stage-9-join-attempts-through-first-refusal');
    assert.equal(negative.expectedWorkCount, attemptsThroughRefusal);
  }
  const legacy = { expectedCohortRef: deep.expectedCohortRef };
  assert.equal(admit({ capsules: [capsule], recoveryIntent: deep }).eligibleCapsuleCount, 1);
  assert.throws(() => admit({ capsules: [capsule], recoveryIntent: legacy }), errorIs('unanchored'));
  const invalid = (await readFile(prefix + 'extra-slot-0.qvct')).subarray(16);
  await assert.rejects(verified(invalid), errorIs('policy-ineligible'));
  await assert.rejects(verified((await readFile(prefix + 'positive-0.qvct')).subarray(16), 'qvcs'), errorIs('policy-ineligible'));
});
