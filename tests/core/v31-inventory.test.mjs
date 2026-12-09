import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { createExploratoryV3DiscardPublication, recoverExploratoryV3Kit } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';
import { disposeExploratoryV3VerifiedQvic, verifyExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { importExploratoryV3RecoveryIntent } from '../../src/core/crypto/v3/m2/recovery-intent.js';

const fixture = path.resolve(import.meta.dirname, '../../docs/schema/corpus/v3/m2/inventory');
const read = (name) => fs.readFileSync(path.join(fixture, name));
const index = JSON.parse(read('index.json'));

test('every inventory vector authenticates its list against the pinned root or fails with its recorded class', async () => {
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  for (const vector of index.vectors) {
    const bytes = read(vector.file);
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512, vector.file);
    if (vector.file.endsWith('.json')) continue;
    const opened = verifyExploratoryV3Qvic({ bytes: Uint8Array.from(bytes.subarray(16)), digestProvider: provider.digestProvider });
    if (vector.outcome === 'negative') {
      await assert.rejects(opened, { code: vector.publicErrorClass }, vector.file);
      continue;
    }
    const verified = await opened;
    try {
      assert.equal(verified.capsule.descriptor.profileId, 'QV-INNER-CAPSULE-INVENTORY-v1');
      assert.equal(verified.capsule.descriptor.cohortLeafHashesHex.length, 4);
      assert.equal(verified.orderedJoinTrace.at(-1), '20.4');
      for (const negative of index.vectors.filter((v) => v.failingSubcheck)) {
        assert.equal(verified.orderedJoinTrace.indexOf(negative.failingSubcheck) + 1, negative.expectedWorkCount);
      }
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
  }
});

test('an inventory cohort recovers from every threshold set, never from fewer and never with a repeated capsule', async () => {
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const recoveryIntent = importExploratoryV3RecoveryIntent(read('positive-pin.json'));
  const capsules = [0, 1, 2, 3].map((i) => read(`positive-${i}.qvct`));
  const recover = async (set) => {
    const sink = createExploratoryV3DiscardPublication();
    await recoverExploratoryV3Kit({ provider, candidates: [], capsules: set, recoveryIntent, publication: sink.operations });
    return sink.complete;
  };
  for (const omitted of [0, 1, 2, 3]) assert.equal(await recover(capsules.filter((_, i) => i !== omitted)), true);
  await assert.rejects(recover(capsules.slice(0, 2)));
  await assert.rejects(recover([...capsules.slice(0, 3), capsules[0]]), { code: 'policy-ineligible' });
  // A pin for the threshold profile does not admit inventory capsules.
  const foreignPin = importExploratoryV3RecoveryIntent(read('foreign-pin.json'));
  await assert.rejects(recoverExploratoryV3Kit({ provider, candidates: [], capsules: capsules.slice(0, 3),
    recoveryIntent: foreignPin, publication: createExploratoryV3DiscardPublication().operations }));
});

test('the creator lists the whole cohort in every capsule, and an inventory archive is not reshared', async () => {
  const { prepareExploratoryV3PersonalThresholdArchive } = await import('../../src/core/crypto/v3/create-archive.js');
  const { preparePersonalReshare } = await import('../../src/core/cli/lib/v3-node-kit-reshare.js');
  const { selectExploratoryV3SelfCheckSubsets } = await import('../../src/core/cli/lib/v3-node-kit-transaction.js');
  const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
  const sourceBytes = new Uint8Array(5000).fill(7);
  const archive = await prepareExploratoryV3PersonalThresholdArchive({ sourceBytes, provider,
    profileId: 'QV-PERSONAL-TRANSPARENT-INVENTORY-v1', threshold: 3, capsules: 5 });
  assert.equal(archive.recoveryIntent.expectedArchiveStateProfileId, 'QV-PERSONAL-TRANSPARENT-INVENTORY-v1');
  const lists = [];
  for (const bytes of archive.capsules) {
    const verified = await verifyExploratoryV3Qvic({ bytes: Uint8Array.from(bytes.subarray(16)), digestProvider: provider.digestProvider });
    try {
      assert.equal(verified.orderedJoinTrace.at(-1), '20.4');
      lists.push(JSON.stringify(verified.capsule.descriptor.cohortLeafHashesHex));
    } finally { disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified }); }
  }
  assert.equal(new Set(lists).size, 1);
  assert.equal(JSON.parse(lists[0]).length, 5);
  for (const subset of selectExploratoryV3SelfCheckSubsets(5, 3).subsets) {
    const sink = createExploratoryV3DiscardPublication();
    await recoverExploratoryV3Kit({ provider, candidates: [], capsules: subset.map((i) => archive.capsules[i]),
      recoveryIntent: archive.recoveryIntent, publication: sink.operations });
    assert.equal(sink.complete, true);
  }
  await assert.rejects(async () => prepareExploratoryV3PersonalThresholdArchive({ sourceBytes, provider,
    profileId: 'QV-PERSONAL-TRANSPARENT-INVENTORY-v1', threshold: 3, capsules: 17 }), /unsupported personal geometry/);
  const { generateKeyPairSync } = await import('node:crypto');
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
  await assert.rejects(preparePersonalReshare({ capsules: archive.capsules.slice(0, 3), recoveryIntent: archive.recoveryIntent,
    provider, ownerPublicKey: publicKey.export({ type: 'spki', format: 'der' }), privateKey, threshold: 2, count: 4 }),
  /unusable predecessor/);
});
