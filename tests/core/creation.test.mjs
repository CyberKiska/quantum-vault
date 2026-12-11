import assert from 'node:assert/strict';
import { test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import {
  createPersonalArchivePackage,
} from '../../src/core/crypto/archive-package.js';
import {
  QVCL_RECORD_MAXIMUM_COUNT,
  readQvcl,
  writeQvcl,
} from '../../src/core/crypto/qvcl.js';
import { ERROR_CODES, QvError } from '../../src/core/crypto/common.js';
import {
  disposeVerifiedQvic,
  isVerifiedQvic,
  readQvic,
  verifyQvic,
  writeQvic,
} from '../../src/core/crypto/qvic.js';
import {
  readQvct,
  writeQvct,
} from '../../src/core/crypto/qvct.js';
import { buildRecoveryFixture } from '../helpers/recovery-fixture.mjs';

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

test('personal QVCL and QVIC writers reparse, recompute, and reproduce exact bytes', async () => {
  const fixture = await buildRecoveryFixture();
  const capsule = await readQvic({
    bytes: fixture.capsules[0], digestProvider: fixture.digestProvider,
  });
  const qvcl = readQvcl({
    bytes: capsule.closureCarrierBytes, digestProvider: fixture.digestProvider,
  });
  const rewrittenClosure = writeQvcl({
    closureBytes: qvcl.closureBytes,
    digestProvider: fixture.digestProvider,
    records: qvcl.records.map(({ bytes }) => bytes),
    snapshotBytes: qvcl.snapshotBytes,
  });
  assert.equal(rewrittenClosure.selfChecked, true);
  assert.deepEqual(rewrittenClosure.bytes, capsule.closureCarrierBytes);

  const rewrittenCapsule = await writeQvic({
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
  assert.equal(isVerifiedQvic(rewrittenCapsule.verified), false);
  const callerBytes = Buffer.from(fixture.capsules[0]);
  const verifiedCapsule = await verifyQvic({ bytes: callerBytes, digestProvider: fixture.digestProvider });
  disposeVerifiedQvic({ verifiedCapsule });
  assert.deepEqual(callerBytes, Buffer.from(fixture.capsules[0]));
});

test('transparent carrier and personal archive package creation self-check every capsule', async () => {
  const fixture = await buildRecoveryFixture();
  const carrier = await writeQvct({
    innerCapsuleBytes: fixture.capsules[0],
    digestProvider: fixture.digestProvider,
  });
  assert.equal(carrier.selfChecked, true);
  const parsed = await readQvct({
    bytes: carrier.bytes, digestProvider: fixture.digestProvider,
  });
  assert.deepEqual(parsed.innerCapsule.descriptor.capsuleIndex, 0);

  const archivePackage = await createPersonalArchivePackage({
    carrierKind: 'qvct',
    digestProvider: fixture.digestProvider,
    innerCapsuleBytes: fixture.capsules,
  });
  assert.equal(archivePackage.selfChecked, true);
  assert.equal(archivePackage.capsuleCount, 3);
  for (const [index, bytes] of archivePackage.carriers.entries()) {
    const opened = await readQvct({ bytes, digestProvider: fixture.digestProvider });
    assert.equal(opened.innerCapsule.descriptor.capsuleIndex, index);
  }
  assert.equal(archivePackage.operationallyEnabled, false);
  assert.equal(archivePackage.productionEligible, false);
  assert.equal(archivePackage.releaseEligible, false);
});

test('QVCL writer classifies record-count overflow as a resource limit', () => {
  assert.throws(() => writeQvcl({
    closureBytes: new Uint8Array([1]),
    records: Array.from(
      { length: QVCL_RECORD_MAXIMUM_COUNT + 1 },
      () => new Uint8Array([1]),
    ),
    snapshotBytes: new Uint8Array([1]),
  }), qvError(ERROR_CODES.RESOURCE_LIMIT));
});
