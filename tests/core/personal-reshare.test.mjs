import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { verifyPersonalReshareReceipt } from '../../src/core/cli/lib/node-kit-reshare.js';
import { verifyQvic, disposeVerifiedQvic } from '../../src/core/crypto/qvic.js';
import { createNodeRecoveryProvider } from '../../src/core/cli/lib/node-recovery-provider.js';
import { importRecoveryIntent } from '../../src/core/crypto/recovery-intent.js';

test('signed continuity binds both independently pinned authentic cohorts and their exact immutable archive records', async () => {
  const fixture = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/personal-reshare');
  const read = (name) => fs.readFileSync(path.join(fixture, name));
  const ownerPublicKey = Buffer.from(JSON.parse(read('owner-spki.json')).spkiDerHex, 'hex'), receiptBytes = read('receipt.json');
  const predecessorIntent = importRecoveryIntent(read('old.json'));
  const successorIntent = importRecoveryIntent(read('new.json'));
  const current = { ownerPublicKey, receiptBytes, predecessorIntent, successorIntent };
  assert.throws(() => verifyPersonalReshareReceipt(current), /expected a QSIG receipt/);
  const options = { ...current, historicalReceiptProfile: 'QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1' };
  assert.equal(verifyPersonalReshareReceipt(options), true);
  const provider = await createNodeRecoveryProvider({ profile: 'transparent' });
  const signed = JSON.parse(receiptBytes);
  const equal = (left, right) => assert.deepEqual(canonical(left), canonical(right));
  for (const [prefix, branch] of [['old','predecessor'],['new','successor']]) {
    const v = await verifyQvic({ bytes: read(prefix+'0.qvct').subarray(16), digestProvider: provider.digestProvider });
    try {
      const record = (type) => v.closure.records.find((e) => e.reference.objectType === type);
      const state = record('archive-state'), cohort = record('custody-cohort');
      equal(signed.record[branch], { cohortRef: cohort.reference, threshold: cohort.value.shareThreshold,
        capsules: cohort.value.shareCount, shareEpoch: cohort.value.shareEpoch });
      equal(signed.record.stateRef, state.reference);
      equal(signed.record.envelopeRef, state.value.envelopeRef);
      equal(signed.record.payloadRef, state.value.payloadRef);
      equal(signed.record.recoveryRouteRef, cohort.value.recoveryRouteRef);
    } finally { disposeVerifiedQvic({ verifiedCapsule: v }); }
  }
  assert.throws(() => verifyPersonalReshareReceipt({ ...options, successorIntent: predecessorIntent }));
  for (const field of ['stateRef','envelopeRef','payloadRef','recoveryRouteRef']) {
    const candidate = structuredClone(signed); candidate.record[field].digestValue = '22'.repeat(64);
    assert.throws(() => verifyPersonalReshareReceipt({ ...options, receiptBytes: canonical(candidate) }));
  }
});

test('a reshared 2-of-5 cohort recovers from every pair, and personal geometry stops at 16 capsules', async () => {
  const { recoverKit, createDiscardPublication } = await import('../../src/core/cli/lib/node-kit-recovery.js');
  const { personalGeometry, personalThresholdGeometry, reshareGeometry } = await import('../../src/core/crypto/create-archive.js');
  const fixture = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/personal-reshare');
  const read = (name) => fs.readFileSync(path.join(fixture, name));
  const provider = await createNodeRecoveryProvider({ profile: 'transparent' });
  const recoveryIntent = importRecoveryIntent(read('wide.json'));
  const capsules = [0, 1, 2, 3, 4].map((i) => read(`wide${i}.qvct`));
  const v = await verifyQvic({ bytes: capsules[4].subarray(16), digestProvider: provider.digestProvider });
  try {
    const cohort = v.closure.records.find((e) => e.reference.objectType === 'custody-cohort').value;
    assert.deepEqual([cohort.shareCount, cohort.shareThreshold, cohort.fragmentRecoveryCount, cohort.shareEpoch], [5, 2, 2, 1]);
    assert.equal(v.capsule.descriptor.profileId, 'QV-PERSONAL-RESHARED-CAPSULE-v1');
  } finally { disposeVerifiedQvic({ verifiedCapsule: v }); }
  const recover = async (set) => {
    const sink = createDiscardPublication();
    await recoverKit({ provider, candidates: [], capsules: set, recoveryIntent, publication: sink.operations });
    return sink.complete;
  };
  for (let a = 0; a < 5; a += 1) for (let b = a + 1; b < 5; b += 1) assert.equal(await recover([capsules[a], capsules[b]]), true);
  await assert.rejects(recover([capsules[1], capsules[1]]));
  for (const [threshold, capsules] of [[2, 3], [2, 5], [15, 16], [8, 16]]) {
    assert.deepEqual({ ...personalGeometry({ threshold, capsules }) }, { capsules, threshold, recoveryCount: threshold });
    assert.deepEqual({ ...reshareGeometry(threshold, capsules) }, { capsules, threshold, recoveryCount: threshold });
  }
  for (const [threshold, capsules] of [[1, 3], [3, 3], [2, 17], [16, 17], [2.5, 4], [2, '4'], [undefined, 4]]) {
    assert.throws(() => personalGeometry({ threshold, capsules }), /unsupported personal geometry/);
    assert.throws(() => reshareGeometry(threshold, capsules), /unsupported successor geometry/);
  }
  assert.throws(() => personalThresholdGeometry({ profileId: 'QV-ARCHIVE-STATE-v1', threshold: 2, capsules: 4 }));
});

test('a personal 2-of-3 cohort reshares into a signed 3-of-5 successor; a cohort wider than 16 is never a successor', async () => {
  const { generateKeyPairSync } = await import('node:crypto');
  const { preparePersonalThresholdArchive } = await import('../../src/core/crypto/create-archive.js');
  const { preparePersonalReshare } = await import('../../src/core/cli/lib/node-kit-reshare.js');
  const provider = await createNodeRecoveryProvider({ profile: 'transparent' });
  const old = await preparePersonalThresholdArchive({ sourceBytes: new Uint8Array(5000).fill(7), provider,
    profileId: 'QV-PERSONAL-TRANSPARENT-THRESHOLD-v1', threshold: 2, capsules: 3 });
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  const ownerPublicKey = publicKey.export({ type: 'spki', format: 'der' });
  const input = { capsules: old.capsules.slice(1), recoveryIntent: old.recoveryIntent, provider, ownerPublicKey, privateKey };
  const next = await preparePersonalReshare({ ...input, threshold: 3, count: 5 });
  assert.equal(next.capsules.length, 5);
  assert.equal(verifyPersonalReshareReceipt({ receiptBytes: next.receiptBytes, digestProvider: provider.digestProvider, ownerPublicKey,
    predecessorIntent: old.recoveryIntent, successorIntent: next.recoveryIntent }), true);
  const { inspectQsig } = await import('../../src/core/crypto/auth/qsig.js');
  const record = inspectQsig({ bytes: next.receiptBytes, digestProvider: provider.digestProvider,
    candidateSuiteId: 'ML-DSA-87-FIPS204-PURE-v1' }).signatureInput.value.continuityRecord;
  assert.deepEqual([record.predecessor.threshold, record.predecessor.capsules, record.successor.threshold, record.successor.capsules], [2, 3, 3, 5]);
  await assert.rejects(preparePersonalReshare({ ...input, threshold: 2, count: 17 }), /unsupported successor geometry/);
  await assert.rejects(preparePersonalReshare({ ...input, threshold: 2, count: 3 }), /unsupported predecessor or unchanged geometry/);
});
