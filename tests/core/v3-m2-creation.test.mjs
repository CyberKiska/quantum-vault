import assert from 'node:assert/strict';
import { test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import {
  createExploratoryV3PersonalArchivePackage,
} from '../../src/core/crypto/v3/m2/archive-package.js';
import {
  readExploratoryV3Qvcl,
  writeExploratoryV3Qvcl,
} from '../../src/core/crypto/v3/m2/qvcl.js';
import {
  readExploratoryV3Qvic,
  writeExploratoryV3Qvic,
} from '../../src/core/crypto/v3/m2/qvic.js';
import {
  readExploratoryV3Qvct,
  writeExploratoryV3Qvct,
} from '../../src/core/crypto/v3/m2/qvct.js';
import { buildV3M2RecoveryFixture } from '../helpers/v3-m2-recovery-fixture.mjs';

test('personal QVCL and QVIC writers reparse, recompute, and reproduce exact bytes', async () => {
  const fixture = await buildV3M2RecoveryFixture();
  const capsule = await readExploratoryV3Qvic({
    bytes: fixture.capsules[0], digestProvider: fixture.digestProvider,
  });
  const qvcl = readExploratoryV3Qvcl({
    bytes: capsule.closureCarrierBytes, digestProvider: fixture.digestProvider,
  });
  const rewrittenClosure = writeExploratoryV3Qvcl({
    closureBytes: qvcl.closureBytes,
    digestProvider: fixture.digestProvider,
    records: qvcl.records.map(({ bytes }) => bytes),
    snapshotBytes: qvcl.snapshotBytes,
  });
  assert.equal(rewrittenClosure.selfChecked, true);
  assert.deepEqual(rewrittenClosure.bytes, capsule.closureCarrierBytes);

  const rewrittenCapsule = await writeExploratoryV3Qvic({
    closureCarrierBytes: rewrittenClosure.bytes,
    descriptorBytes: capsule.descriptorBytes,
    digestProvider: fixture.digestProvider,
    fragmentBytes: concatBytes(capsule.fragment.frameChunks),
    shareBytes: capsule.share.bytes,
  });
  assert.equal(rewrittenCapsule.selfChecked, true);
  assert.deepEqual(rewrittenCapsule.bytes, fixture.capsules[0]);
});

test('transparent carrier and personal archive package creation self-check every capsule', async () => {
  const fixture = await buildV3M2RecoveryFixture();
  const carrier = await writeExploratoryV3Qvct({
    innerCapsuleBytes: fixture.capsules[0],
    digestProvider: fixture.digestProvider,
  });
  assert.equal(carrier.selfChecked, true);
  const parsed = await readExploratoryV3Qvct({
    bytes: carrier.bytes, digestProvider: fixture.digestProvider,
  });
  assert.deepEqual(parsed.innerCapsule.descriptor.capsuleIndex, 0);

  const archivePackage = await createExploratoryV3PersonalArchivePackage({
    carrierKind: 'qvct',
    digestProvider: fixture.digestProvider,
    innerCapsuleBytes: fixture.capsules,
  });
  assert.equal(archivePackage.selfChecked, true);
  assert.equal(archivePackage.capsuleCount, 3);
  for (const [index, bytes] of archivePackage.carriers.entries()) {
    const opened = await readExploratoryV3Qvct({ bytes, digestProvider: fixture.digestProvider });
    assert.equal(opened.innerCapsule.descriptor.capsuleIndex, index);
  }
  assert.equal(archivePackage.operationallyEnabled, false);
  assert.equal(archivePackage.productionEligible, false);
  assert.equal(archivePackage.releaseEligible, false);
});
