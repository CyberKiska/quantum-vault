import assert from 'node:assert/strict';
import { test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import {
  createExploratoryV3PersonalArchivePackage,
} from '../../src/core/crypto/v3/m2/archive-package.js';
import {
  V3_QVCL_RECORD_MAXIMUM_COUNT,
  readExploratoryV3Qvcl,
  writeExploratoryV3Qvcl,
} from '../../src/core/crypto/v3/m2/qvcl.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import {
  disposeExploratoryV3VerifiedQvic,
  isExploratoryV3VerifiedQvic,
  readExploratoryV3Qvic,
  verifyExploratoryV3Qvic,
  writeExploratoryV3Qvic,
} from '../../src/core/crypto/v3/m2/qvic.js';
import {
  readExploratoryV3Qvct,
  writeExploratoryV3Qvct,
} from '../../src/core/crypto/v3/m2/qvct.js';
import { buildV3M2RecoveryFixture } from '../helpers/v3-m2-recovery-fixture.mjs';

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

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
  rewrittenCapsule.dispose();
  assert.ok(rewrittenCapsule.bytes.every((byte) => byte === 0));
  assert.equal(isExploratoryV3VerifiedQvic(rewrittenCapsule.verified), false);
  const callerBytes = Buffer.from(fixture.capsules[0]);
  const verifiedCapsule = await verifyExploratoryV3Qvic({ bytes: callerBytes, digestProvider: fixture.digestProvider });
  disposeExploratoryV3VerifiedQvic({ verifiedCapsule });
  assert.deepEqual(callerBytes, Buffer.from(fixture.capsules[0]));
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

test('QVCL writer classifies record-count overflow as a resource limit', () => {
  assert.throws(() => writeExploratoryV3Qvcl({
    closureBytes: new Uint8Array([1]),
    records: Array.from(
      { length: V3_QVCL_RECORD_MAXIMUM_COUNT + 1 },
      () => new Uint8Array([1]),
    ),
    snapshotBytes: new Uint8Array([1]),
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
});
