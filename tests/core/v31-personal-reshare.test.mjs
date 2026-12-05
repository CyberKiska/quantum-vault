import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { verifyPersonalReshareReceipt } from '../../src/core/cli/lib/v3-node-kit-reshare.js';
import { verifyExploratoryV3Qvic, disposeExploratoryV3VerifiedQvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { importExploratoryV3RecoveryIntent } from '../../src/core/crypto/v3/m2/recovery-intent.js';

test('signed continuity binds both independently pinned authentic cohorts and their exact immutable archive records', async () => {
  const fixture = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/personal-reshare');
  const read = (name) => fs.readFileSync(path.join(fixture, name));
  const ownerPublicKey = Buffer.from(JSON.parse(read('owner-spki.json')).spkiDerHex, 'hex'), receiptBytes = read('receipt.json');
  const predecessorIntent = importExploratoryV3RecoveryIntent(read('old.json'));
  const successorIntent = importExploratoryV3RecoveryIntent(read('new.json'));
  const options = { ownerPublicKey, receiptBytes, predecessorIntent, successorIntent };
  assert.equal(verifyPersonalReshareReceipt(options), true);
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const signed = JSON.parse(receiptBytes);
  const equal = (left, right) => assert.deepEqual(canonical(left), canonical(right));
  for (const [prefix, branch] of [['old','predecessor'],['new','successor']]) {
    const v = await verifyExploratoryV3Qvic({ bytes: read(prefix+'0.qvct').subarray(16), digestProvider: provider.digestProvider });
    try {
      const record = (type) => v.closure.records.find((e) => e.reference.objectType === type);
      const state = record('archive-state'), cohort = record('custody-cohort');
      equal(signed.record[branch], { cohortRef: cohort.reference, threshold: cohort.value.shareThreshold,
        capsules: cohort.value.shareCount, shareEpoch: cohort.value.shareEpoch });
      equal(signed.record.stateRef, state.reference);
      equal(signed.record.envelopeRef, state.value.envelopeRef);
      equal(signed.record.payloadRef, state.value.payloadRef);
      equal(signed.record.recoveryRouteRef, cohort.value.recoveryRouteRef);
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: v }); }
  }
  assert.throws(() => verifyPersonalReshareReceipt({ ...options, successorIntent: predecessorIntent }));
  for (const field of ['stateRef','envelopeRef','payloadRef','recoveryRouteRef']) {
    const candidate = structuredClone(signed); candidate.record[field].digestValue = '22'.repeat(64);
    assert.throws(() => verifyPersonalReshareReceipt({ ...options, receiptBytes: canonical(candidate) }));
  }
});
