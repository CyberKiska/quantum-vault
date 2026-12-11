import assert from 'node:assert/strict';
import { admitLargeRecovery } from '../../src/core/crypto/recovery-resource-limits.js';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import {
  ERROR_CODES,
  QvError,
} from '../../src/core/crypto/common.js';
import {
  BYTE_SOURCE_READ_MAXIMUM_BYTES,
  defineImmutableByteSource,
  readByteSource,
} from '../../src/core/crypto/byte-source.js';
import {
  QVFR_BLOCK_MAXIMUM_COUNT,
  QVFR_HEADER_BYTES,
  QVFR_ORIGINAL_MAXIMUM_BYTES,
  QVFR_TEST_ONLY_FIELD,
  QVFR_TRACKED_SECRET_MAXIMUM_BYTES,
  QVFR_WIRE_MAXIMUM_BYTES,
  defineQvfrTentativeOutputOperations,
  readQvfrSource,
  withStreamedReconstructedQvpl,
} from '../../src/core/crypto/qvfr.js';

let mathematics;

before(async () => {
  mathematics = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/mathematics.kat.json', 'utf8',
  ));
});

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

function qvfrHeader({
  blockCount = QVFR_BLOCK_MAXIMUM_COUNT,
  fragmentCount = 3,
  fragmentIndex = 0,
  originalLength = QVFR_ORIGINAL_MAXIMUM_BYTES,
  recoveryCount = 2,
} = {}) {
  const output = new Uint8Array(QVFR_HEADER_BYTES);
  const view = new DataView(output.buffer);
  output.set([0x51, 0x56, 0x46, 0x52]);
  view.setUint16(4, 1, false);
  view.setUint16(8, 1, false);
  view.setUint8(10, fragmentIndex);
  view.setUint8(11, recoveryCount);
  view.setUint8(12, fragmentCount);
  view.setUint8(13, 8);
  view.setUint32(16, 4_096, false);
  view.setBigUint64(20, originalLength, false);
  view.setBigUint64(28, blockCount, false);
  return output;
}

function virtualQvfrSource({ byteLength, header, onRead }) {
  return defineImmutableByteSource({
    byteLength,
    read: ({ length, offset }) => {
      onRead?.({ length, offset });
      const output = new Uint8Array(length);
      if (offset < BigInt(header.byteLength)) {
        const start = Number(offset);
        output.set(header.subarray(start, Math.min(header.byteLength, start + length)));
      }
      return output;
    },
  });
}

function memoryTentativeOutput({ afterChunk } = {}) {
  const audit = { rollbackCalls: 0, stageFailureCleanups: 0, stagedChunks: [] };
  const operations = defineQvfrTentativeOutputOperations({
    rollback: async ({ output }) => {
      audit.rollbackCalls += 1;
      for (const chunk of output.chunks) chunk.fill(0);
      return true;
    },
    stage: async ({ expectedByteLength, source }) => {
      const chunks = [];
      let total = 0n;
      try {
        for await (const chunk of source) {
          assert.ok(chunk.byteLength > 0);
          assert.ok(chunk.byteLength <= BYTE_SOURCE_READ_MAXIMUM_BYTES);
          const snapshot = Uint8Array.from(chunk);
          chunks.push(snapshot);
          audit.stagedChunks.push(snapshot);
          total += BigInt(snapshot.byteLength);
          await afterChunk?.(snapshot, chunks.length - 1);
        }
        assert.equal(total, expectedByteLength);
        return { chunks };
      } catch (error) {
        audit.stageFailureCleanups += 1;
        for (const chunk of chunks) chunk.fill(0);
        throw error;
      }
    },
  });
  return { audit, operations };
}

function concatenate(chunks) {
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

test('immutable byte source snapshots reader output and bounds every read', async () => {
  const providerOutput = new Uint8Array([1, 2, 3, 4]);
  const source = defineImmutableByteSource({
    byteLength: 4n,
    read: () => providerOutput,
  });
  const result = await readByteSource({ length: 4, offset: 0n, source });
  assert.deepEqual(result, new Uint8Array([1, 2, 3, 4]));
  assert.deepEqual(providerOutput, new Uint8Array(4));
  providerOutput.fill(9);
  assert.deepEqual(result, new Uint8Array([1, 2, 3, 4]));
  await assert.rejects(readByteSource({
    length: BYTE_SOURCE_READ_MAXIMUM_BYTES + 1,
    offset: 0n,
    source,
  }), qvError(ERROR_CODES.FORMAT_INVALID));
});

test('virtual QVFR source admits exact wire maximum and rejects cap plus one preallocation', async () => {
  let maximumReads = 0;
  const maximum = virtualQvfrSource({
    byteLength: QVFR_WIRE_MAXIMUM_BYTES,
    header: qvfrHeader(),
    onRead: ({ length }) => {
      maximumReads += 1;
      assert.equal(length, QVFR_HEADER_BYTES);
    },
  });
  const parsed = await readQvfrSource({ source: maximum });
  assert.equal(parsed.blockCount, Number(QVFR_BLOCK_MAXIMUM_COUNT));
  assert.equal(parsed.originalLength, Number(QVFR_ORIGINAL_MAXIMUM_BYTES));
  assert.equal(parsed.totalBytes, Number(QVFR_WIRE_MAXIMUM_BYTES));
  assert.equal(maximumReads, 1);

  let capPlusOneReads = 0;
  const capPlusOne = virtualQvfrSource({
    byteLength: QVFR_WIRE_MAXIMUM_BYTES + 1n,
    header: qvfrHeader(),
    onRead: () => { capPlusOneReads += 1; },
  });
  await assert.rejects(
    readQvfrSource({ source: capPlusOne }),
    qvError(ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(capPlusOneReads, 0);

  const originalCapPlusOne = virtualQvfrSource({
    byteLength: QVFR_WIRE_MAXIMUM_BYTES,
    header: qvfrHeader({ originalLength: QVFR_ORIGINAL_MAXIMUM_BYTES + 1n }),
  });
  await assert.rejects(
    readQvfrSource({ source: originalCapPlusOne }),
    qvError(ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('wire-maximum k2/n3 geometry reaches bounded record recovery without whole allocation', async () => {
  const controller = new AbortController();
  let cancelBodyRead = false;
  const fragments = [];
  for (let fragmentIndex = 0; fragmentIndex < 3; fragmentIndex += 1) {
    const source = virtualQvfrSource({
      byteLength: QVFR_WIRE_MAXIMUM_BYTES,
      header: qvfrHeader({ fragmentIndex }),
      onRead: ({ length }) => {
        assert.ok(length <= BYTE_SOURCE_READ_MAXIMUM_BYTES);
        if (cancelBodyRead && fragmentIndex === 0) controller.abort();
      },
    });
    fragments.push(await readQvfrSource({ source }));
  }
  cancelBodyRead = true;
  const { audit, operations } = memoryTentativeOutput();
  const maximumWork = (QVFR_BLOCK_MAXIMUM_COUNT * 4_096n * 2n * 3n) + 16n;
  let consumerCalls = 0;
  await assert.rejects(withStreamedReconstructedQvpl({
    authenticatedFragments: fragments,
    consume: () => { consumerCalls += 1; },
    maximumRsWorkUnits: maximumWork,
    operations,
    signal: controller.signal,
  }), qvError(ERROR_CODES.CANCELLED));
  assert.equal(consumerCalls, 0);
  assert.equal(audit.stageFailureCleanups, 1);
  assert.equal(audit.rollbackCalls, 0);
});

test('scratch preflight rejects oversized live geometry before body or tentative-output work', async () => {
  const recoveryCount = 7;
  const fragmentCount = 8;
  const originalLength = 8n * 1024n * 1024n;
  const blockCount = (originalLength + BigInt(recoveryCount * 4_096) - 1n)
    / BigInt(recoveryCount * 4_096);
  const totalBytes = BigInt(QVFR_HEADER_BYTES) + (blockCount * 4_096n);
  let bodyReads = 0;
  const fragments = [];
  for (let fragmentIndex = 0; fragmentIndex < fragmentCount; fragmentIndex += 1) {
    const source = virtualQvfrSource({
      byteLength: totalBytes,
      header: qvfrHeader({
        blockCount,
        fragmentCount,
        fragmentIndex,
        originalLength,
        recoveryCount,
      }),
      onRead: ({ length, offset }) => {
        if (offset !== 0n || length !== QVFR_HEADER_BYTES) bodyReads += 1;
      },
    });
    fragments.push(await readQvfrSource({ source }));
  }
  let rollbackCalls = 0;
  let stageCalls = 0;
  const operations = defineQvfrTentativeOutputOperations({
    rollback: async () => { rollbackCalls += 1; return true; },
    stage: async () => { stageCalls += 1; return {}; },
  });
  await assert.rejects(withStreamedReconstructedQvpl({
    authenticatedFragments: fragments,
    consume: () => undefined,
    maximumRsWorkUnits: 0xffff_ffff_ffff_ffffn,
    operations,
  }), qvError(ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(bodyReads, 0);
  assert.equal(stageCalls, 0);
  assert.equal(rollbackCalls, 0);
});

for (const [recoveryCount, fragmentCount, maximumRange] of [
  [8, 16, 256 * 1024],
  [12, 13, 128 * 1024],
]) {
  test(`large ${recoveryCount}-of-${fragmentCount} bounds actual reads of every basis and spare fragment`, async () => {
    const originalLength = BigInt(recoveryCount) * 1024n ** 2n + 13n;
    const stripe = BigInt(recoveryCount * 4096);
    const blockCount = (originalLength + stripe - 1n) / stripe;
    const byteLength = BigInt(QVFR_HEADER_BYTES) + blockCount * 4096n;
    const fragments = [];
    const largestReads = Array(fragmentCount).fill(0);
    for (let fragmentIndex = 0; fragmentIndex < fragmentCount; fragmentIndex++) {
      const header = qvfrHeader({ recoveryCount, fragmentCount, originalLength, blockCount, fragmentIndex });
      const source = virtualQvfrSource({ header, byteLength, onRead({ length }) {
        assert.ok(length <= maximumRange, `fragment ${fragmentIndex} requested ${length} bytes`);
        largestReads[fragmentIndex] = Math.max(largestReads[fragmentIndex], length);
      } });
      fragments.push(await readQvfrSource({ source }));
    }
    const largeAdmission = admitLargeRecovery(Array(fragmentCount).fill(Number(byteLength) + 4096));
    const { operations } = memoryTentativeOutput();
    const result = await withStreamedReconstructedQvpl({
      authenticatedFragments: fragments, largeAdmission,
      maximumRsWorkUnits: largeAdmission.maximumRsWorkUnits, operations,
      consume({ chunks }, context) {
        assert.equal(chunks.reduce((sum, chunk) => sum + chunk.length, 0), Number(originalLength));
        assert.ok(chunks.every(chunk => chunk.every(byte => byte === 0)));
        return context;
      },
    });
    assert.deepEqual(largestReads, Array(fragmentCount).fill(maximumRange));
    assert.equal(result.extraFragments, fragmentCount - recoveryCount);
    assert.equal(result.extraBodyComparisons, Number(blockCount) * 4096 * result.extraFragments);
    assert.ok(result.scratchPreflightBytes <= QVFR_TRACKED_SECRET_MAXIMUM_BYTES);
    assert.ok(result.peakTrackedSecretBytes <= result.scratchPreflightBytes);
  });
}

test('large scratch preflight counts both decrypted records and the scoped range snapshot', async () => {
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => caseId === 'k2-n3-mod-one');
  const fragments = vector.fragments.map(({ frameHex }) => fromHex(frameHex));
  const largeAdmission = admitLargeRecovery(fragments.map(bytes => bytes.length + 4096));
  const { operations } = memoryTentativeOutput();
  const result = await withStreamedReconstructedQvpl({
    authenticatedFragments: fragments, largeAdmission, operations,
    maximumRsWorkUnits: largeAdmission.maximumRsWorkUnits,
    consume: ({ chunks }, context) => {
      assert.equal(toHex(concatenate(chunks)), vector.originalHex);
      return context;
    },
  });
  // The padded fragments are slightly longer than the output, so the input
  // peak is independently observable even with the output staging reserve.
  const record = fragments[0].length;
  const range = record;
  const output = vector.originalHex.length / 2;
  const stripe = 2 * 4096;
  assert.ok(record > output);
  assert.equal(result.scratchPreflightBytes, stripe + 2 * output + 2 * record + 4 * range);
});

test('streaming QVFR recovery preserves exact bytes, fixed work, and scoped rollback', async () => {
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => (
    caseId === 'k3-n5-mod-one'
  ));
  const { audit, operations } = memoryTentativeOutput();
  const work = {};
  const recovered = await withStreamedReconstructedQvpl({
    authenticatedFragments: vector.fragments.map(({ frameHex }) => fromHex(frameHex)),
    consume: ({ chunks }, context) => ({ bytes: concatenate(chunks), context }),
    operations,
    testOnlyWorkCounter: work,
  });
  assert.equal(toHex(recovered.bytes), vector.originalHex);
  assert.equal(recovered.context.sourceRecordReads, vector.fragmentCount);
  assert.equal(recovered.context.outputRecordCount, 1);
  assert.ok(recovered.context.peakTrackedSecretBytes
    <= QVFR_TRACKED_SECRET_MAXIMUM_BYTES);
  const maximumInputRecordBytes = Math.min(
    vector.fragments[0].frameHex.length / 2,
    BYTE_SOURCE_READ_MAXIMUM_BYTES,
  );
  const maximumOutputRecordBytes = Math.min(
    vector.originalHex.length / 2,
    BYTE_SOURCE_READ_MAXIMUM_BYTES,
  );
  assert.equal(
    recovered.context.scratchPreflightBytes,
    (vector.recoveryCount * maximumInputRecordBytes)
      + maximumOutputRecordBytes
      + maximumInputRecordBytes
      + (vector.recoveryCount * 4_096)
      + maximumInputRecordBytes,
  );
  assert.ok(recovered.context.scratchPreflightBytes
    <= QVFR_TRACKED_SECRET_MAXIMUM_BYTES);
  assert.equal(work.extraBodyComparisons,
    (vector.fragmentCount - vector.recoveryCount) * vector.blockCount * 4_096);
  assert.equal(audit.rollbackCalls, 1);
  assert.ok(audit.stagedChunks.every((chunk) => chunk.every((byte) => byte === 0)));
});

test('record streaming crosses the 36-byte frame offset without rereading source records', async () => {
  const originalLength = (2 * BYTE_SOURCE_READ_MAXIMUM_BYTES) + 17;
  const recoveryCount = 2;
  const blockCount = Math.ceil(originalLength / (recoveryCount * 4_096));
  const totalBytes = BigInt(QVFR_HEADER_BYTES + (blockCount * 4_096));
  const pattern = (offset) => ((offset * 29) + 17) & 0xff;
  const sources = [];
  for (let fragmentIndex = 0; fragmentIndex < 3; fragmentIndex += 1) {
    const header = qvfrHeader({
      blockCount: BigInt(blockCount),
      fragmentIndex,
      originalLength: BigInt(originalLength),
    });
    const source = defineImmutableByteSource({
      byteLength: totalBytes,
      read: ({ length, offset }) => {
        const output = new Uint8Array(length);
        for (let index = 0; index < length; index += 1) {
          const frameOffset = Number(offset) + index;
          if (frameOffset < QVFR_HEADER_BYTES) {
            output[index] = header[frameOffset];
            continue;
          }
          const bodyOffset = frameOffset - QVFR_HEADER_BYTES;
          const block = Math.floor(bodyOffset / 4_096);
          const withinBlock = bodyOffset % 4_096;
          const firstOffset = (block * 8_192) + withinBlock;
          const secondOffset = firstOffset + 4_096;
          const first = firstOffset < originalLength ? pattern(firstOffset) : 0;
          const second = secondOffset < originalLength ? pattern(secondOffset) : 0;
          output[index] = fragmentIndex === 0 ? first : fragmentIndex === 1 ? second
            : QVFR_TEST_ONLY_FIELD.multiply(first, 2)
              ^ QVFR_TEST_ONLY_FIELD.multiply(second, 3);
        }
        return output;
      },
    });
    sources.push(await readQvfrSource({ source }));
  }
  const { audit, operations } = memoryTentativeOutput();
  const result = await withStreamedReconstructedQvpl({
    authenticatedFragments: sources,
    consume: ({ chunks }, context) => {
      assert.deepEqual(chunks.map(({ byteLength }) => byteLength), [
        BYTE_SOURCE_READ_MAXIMUM_BYTES,
        BYTE_SOURCE_READ_MAXIMUM_BYTES,
        17,
      ]);
      let absoluteOffset = 0;
      for (const chunk of chunks) {
        for (const byte of chunk) {
          assert.equal(byte, pattern(absoluteOffset));
          absoluteOffset += 1;
        }
      }
      return context;
    },
    operations,
  });
  assert.equal(result.sourceRecordReads, 6);
  assert.equal(result.outputRecordCount, 3);
  assert.ok(result.scratchPreflightBytes <= QVFR_TRACKED_SECRET_MAXIMUM_BYTES);
  assert.equal(audit.rollbackCalls, 1);
  assert.ok(audit.stagedChunks.every((chunk) => chunk.every((byte) => byte === 0)));
});

test('streamed extra tamper completes fixed comparisons, rolls back, and calls no consumer', async () => {
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => (
    caseId === 'k3-n5-mod-one'
  ));
  for (const tamperedIndex of [3, 4]) {
    const fragments = vector.fragments.map((fragment) => {
      const bytes = fromHex(fragment.frameHex);
      if (fragment.fragmentIndex === tamperedIndex) bytes[36 + tamperedIndex] ^= 1;
      return bytes;
    });
    const { audit, operations } = memoryTentativeOutput();
    const work = {};
    let consumerCalls = 0;
    await assert.rejects(withStreamedReconstructedQvpl({
      authenticatedFragments: fragments,
      consume: () => { consumerCalls += 1; },
      operations,
      testOnlyWorkCounter: work,
    }), qvError(ERROR_CODES.FIXITY_FAILED));
    assert.equal(consumerCalls, 0);
    assert.equal(work.extraBodyComparisons,
      (vector.fragmentCount - vector.recoveryCount) * vector.blockCount * 4_096);
    assert.equal(work.sourceRecordReads, vector.fragmentCount);
    assert.equal(audit.rollbackCalls, 1);
    assert.ok(audit.stagedChunks.every((chunk) => chunk.every((byte) => byte === 0)));
  }
});

test('streamed source cancellation cleans partial staging and calls no consumer', async () => {
  const vector = mathematics.erasure.qvfrCases[0];
  const controller = new AbortController();
  const parsed = [];
  for (const [index, fragment] of vector.fragments.entries()) {
    const bytes = fromHex(fragment.frameHex);
    let bodyRead = false;
    const source = defineImmutableByteSource({
      byteLength: BigInt(bytes.byteLength),
      read: ({ length, offset }) => {
        const output = bytes.slice(Number(offset), Number(offset) + length);
        if (index === 0 && bodyRead) controller.abort();
        bodyRead = true;
        return output;
      },
    });
    parsed.push(await readQvfrSource({ source }));
  }
  const { audit, operations } = memoryTentativeOutput();
  let consumerCalls = 0;
  await assert.rejects(withStreamedReconstructedQvpl({
    authenticatedFragments: parsed,
    consume: () => { consumerCalls += 1; },
    operations,
    signal: controller.signal,
  }), qvError(ERROR_CODES.CANCELLED));
  assert.equal(consumerCalls, 0);
  assert.equal(audit.stageFailureCleanups, 1);
  assert.equal(audit.rollbackCalls, 0);
  assert.ok(audit.stagedChunks.every((chunk) => chunk.every((byte) => byte === 0)));
});

test('a changed source header fails staging before any reconstructed consumer', async () => {
  const vector = mathematics.erasure.qvfrCases[0];
  const parsed = [];
  for (const [index, fragment] of vector.fragments.entries()) {
    const bytes = fromHex(fragment.frameHex);
    let reads = 0;
    const source = defineImmutableByteSource({
      byteLength: BigInt(bytes.byteLength),
      read: ({ length, offset }) => {
        const output = bytes.slice(Number(offset), Number(offset) + length);
        if (index === 0 && reads > 0) output[0] ^= 1;
        reads += 1;
        return output;
      },
    });
    parsed.push(await readQvfrSource({ source }));
  }
  const { audit, operations } = memoryTentativeOutput();
  let consumerCalls = 0;
  await assert.rejects(withStreamedReconstructedQvpl({
    authenticatedFragments: parsed,
    consume: () => { consumerCalls += 1; },
    operations,
  }), qvError(ERROR_CODES.STAGING_FAILED));
  assert.equal(consumerCalls, 0);
  assert.equal(audit.stageFailureCleanups, 1);
  assert.equal(audit.rollbackCalls, 0);
});

test('a sink that stops early is rolled back and its yielded plaintext is wiped', async () => {
  const vector = mathematics.erasure.qvfrCases[0];
  let yielded;
  let rollbackCalls = 0;
  const operations = defineQvfrTentativeOutputOperations({
    rollback: async () => { rollbackCalls += 1; return true; },
    stage: async ({ source }) => {
      const step = await source.next();
      yielded = step.value;
      return { incomplete: true };
    },
  });
  let consumerCalls = 0;
  await assert.rejects(withStreamedReconstructedQvpl({
    authenticatedFragments: vector.fragments.map(({ frameHex }) => fromHex(frameHex)),
    consume: () => { consumerCalls += 1; },
    operations,
  }), qvError(ERROR_CODES.STAGING_FAILED));
  assert.equal(consumerCalls, 0);
  assert.equal(rollbackCalls, 1);
  assert.ok(yielded.every((byte) => byte === 0));
});
