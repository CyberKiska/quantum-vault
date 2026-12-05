import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import {
  V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES,
  V3_QVFR_TEST_ONLY_FIELD,
  readExploratoryV3Qvfr,
  withExploratoryV3ReconstructedQvpl,
  writeExploratoryV3Qvfr,
  writeExploratoryV3QvfrSet,
} from '../../src/core/crypto/v3/m2/qvfr.js';

let digestProvider;
let mathematics;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  mathematics = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/mathematics.kat.json', 'utf8',
  ));
});

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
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

test('QVFR reader/writer and GF(0x11d) consume every immutable mathematics vector', async () => {
  for (const vector of mathematics.erasure.fieldMultiplications) {
    assert.equal(V3_QVFR_TEST_ONLY_FIELD.multiply(vector.left, vector.right), vector.result);
  }
  for (const vector of mathematics.erasure.fieldInverseCases) {
    if (vector.outcome === 'value') {
      assert.equal(V3_QVFR_TEST_ONLY_FIELD.inverse(vector.value), vector.inverse);
    } else assert.throws(() => V3_QVFR_TEST_ONLY_FIELD.inverse(vector.value));
  }
  for (const vector of mathematics.erasure.qvfrCases) {
    for (const fragment of vector.fragments) {
      const bytes = fromHex(fragment.frameHex);
      const read = await readExploratoryV3Qvfr({ bytes, digestProvider });
      assert.equal(read.blockCount, vector.blockCount);
      assert.equal(read.fragmentIndex, fragment.fragmentIndex);
      assert.equal(read.originalLength, vector.originalLength);
      assert.equal(read.fragmentReference.objectType, 'payload-fragment');
      const written = await writeExploratoryV3Qvfr({
        blockCount: vector.blockCount,
        body: bytes.slice(36),
        digestProvider,
        fragmentCount: vector.fragmentCount,
        fragmentIndex: fragment.fragmentIndex,
        originalLength: vector.originalLength,
        recoveryCount: vector.recoveryCount,
      });
      assert.equal(toHex(concatenate(written.frameChunks)), fragment.frameHex);
    }
  }
});

test('QVFR reconstructs every frozen subset and wipes callback chunks', async () => {
  for (const vector of mathematics.erasure.qvfrCases) {
    for (const subset of vector.recoverySubsets) {
      const fragments = subset.fragmentIndices.map((index) => fromHex(
        vector.fragments.find((fragment) => fragment.fragmentIndex === index).frameHex,
      ));
      let retained;
      const recovered = await withExploratoryV3ReconstructedQvpl({
        authenticatedFragments: fragments,
        consume: (chunks) => {
          retained = chunks;
          return concatenate(chunks);
        },
      });
      assert.equal(toHex(recovered), vector.originalHex);
      assert.ok(retained.every((chunk) => chunk.every((byte) => byte === 0)));
    }
  }
});

test('QVFR set writer independently round-trips every 2-of-3 subset', async () => {
  const source = Uint8Array.from({ length: 8_193 }, (_, index) => index & 0xff);
  const fragments = await writeExploratoryV3QvfrSet({
    digestProvider,
    fragmentCount: 3,
    recoveryCount: 2,
    source,
  });
  for (const subset of [[0, 1], [0, 2], [1, 2]]) {
    const recovered = await withExploratoryV3ReconstructedQvpl({
      authenticatedFragments: subset.map((index) => fragments[index]),
      consume: concatenate,
    });
    assert.deepEqual(recovered, source);
  }
});

test('QVFR checks all extras with the frozen work formula and no subset search', async () => {
  for (const vector of mathematics.erasure.qvfrCases) {
    const fragments = vector.fragments.map((fragment) => fromHex(fragment.frameHex));
    const work = {};
    const result = await withExploratoryV3ReconstructedQvpl({
      authenticatedFragments: fragments,
      consume: (chunks, metrics) => ({ bytes: concatenate(chunks), metrics }),
      testOnlyWorkCounter: work,
    });
    const expectedWork = (BigInt(vector.blockCount) * 4_096n
      * BigInt(vector.recoveryCount) * BigInt(vector.fragmentCount))
      + (2n * BigInt(vector.recoveryCount) ** 3n);
    assert.equal(toHex(result.bytes), vector.originalHex);
    assert.equal(result.metrics.chargedWorkUnits, expectedWork);
    assert.equal(work.chargedWorkUnits, expectedWork);
    assert.equal(work.extraFragments, vector.fragmentCount - vector.recoveryCount);
    assert.equal(
      work.extraBodyComparisons,
      (vector.fragmentCount - vector.recoveryCount) * vector.blockCount * 4_096,
    );
  }
});

test('QVFR inconsistent early and late extras complete the same full schedule', async () => {
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => caseId === 'k3-n5-mod-one');
  for (const tamperedIndex of [3, 4]) {
    const fragments = vector.fragments.map((fragment) => {
      const bytes = fromHex(fragment.frameHex);
      if (fragment.fragmentIndex === tamperedIndex) bytes[36 + tamperedIndex] ^= 1;
      return bytes;
    });
    const work = {};
    let callbackCount = 0;
    await assert.rejects(withExploratoryV3ReconstructedQvpl({
      authenticatedFragments: fragments,
      consume: () => { callbackCount += 1; },
      testOnlyWorkCounter: work,
    }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
    assert.equal(work.extraFragments, 2);
    assert.equal(work.extraBodyComparisons, 2 * vector.blockCount * 4_096);
    assert.equal(callbackCount, 0);
  }
});

test('QVFR rejects a nonzero virtual tail before any reconstructed callback', async () => {
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => caseId === 'k2-n3-mod-last-byte');
  const basis = vector.fragments.slice(0, 2).map((fragment) => fromHex(fragment.frameHex));
  basis[1][basis[1].length - 1] ^= 1;
  let callbackCount = 0;
  await assert.rejects(withExploratoryV3ReconstructedQvpl({
    authenticatedFragments: basis,
    consume: () => { callbackCount += 1; },
  }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
  assert.equal(callbackCount, 0);
});

test('QVFR work, coverage, cancellation, and structural limits fail closed', async () => {
  const vector = mathematics.erasure.qvfrCases[0];
  const fragments = vector.fragments.map((fragment) => fromHex(fragment.frameHex));
  let callbackCount = 0;
  await assert.rejects(withExploratoryV3ReconstructedQvpl({
    authenticatedFragments: fragments,
    consume: () => { callbackCount += 1; },
    maximumRsWorkUnits: 1n,
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  await assert.rejects(withExploratoryV3ReconstructedQvpl({
    authenticatedFragments: fragments.slice(0, 1),
    consume: () => { callbackCount += 1; },
  }), m2Error(V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE));
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(withExploratoryV3ReconstructedQvpl({
    authenticatedFragments: fragments,
    consume: () => { callbackCount += 1; },
    signal: controller.signal,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(callbackCount, 0);
});

test('QVFR set writer classifies the local source ceiling as a resource limit', async () => {
  const source = new Uint8Array(V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES + 1);
  await assert.rejects(writeExploratoryV3QvfrSet({
    digestProvider,
    fragmentCount: 3,
    recoveryCount: 2,
    source,
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
});

test('a failed or cancelled set wipes the completed and in-progress digest inputs', async () => {
  for (const interruption of ['abort', 'provider-failure']) {
    const controller = new AbortController();
    const retainedFrames = [];
    const source = new Uint8Array(8_192).fill(0x53);
    const provider = {
      ...digestProvider,
      createStream(options) {
        const stream = digestProvider.createStream(options);
        return {
          ...stream,
          update(bytes) {
            if (bytes.byteLength === 36 + 4_096) {
              assert.equal(Buffer.from(bytes.subarray(0, 4)).toString('ascii'), 'QVFR');
              retainedFrames.push(bytes);
              if (retainedFrames.length === 2) {
                if (interruption === 'abort') controller.abort();
                else throw new Error('interrupted fragment commitment');
              }
            }
            stream.update(bytes);
          },
        };
      },
    };
    await assert.rejects(writeExploratoryV3QvfrSet({
      digestProvider: provider, fragmentCount: 3, recoveryCount: 2, signal: controller.signal, source,
    }));
    assert.equal(retainedFrames.length, 2);
    assert(retainedFrames.every((view) => view.every((byte) => byte === 0)));
    assert(source.every((byte) => byte === 0x53));
  }
});

test('QVFR immutable-style header negatives pin stage, work, allocation, and zero callbacks', async () => {
  const source = fromHex(mathematics.erasure.qvfrCases[0].fragments[0].frameHex);
  const mutate = (offset, value) => {
    const bytes = Uint8Array.from(source);
    bytes[offset] = value;
    return bytes;
  };
  const negatives = [
    { bytes: mutate(0, 0), publicErrorClass: 'format-invalid' },
    { bytes: mutate(5, 2), publicErrorClass: 'format-invalid' },
    { bytes: mutate(7, 1), publicErrorClass: 'format-invalid' },
    { bytes: mutate(9, 2), publicErrorClass: 'format-invalid' },
    { bytes: mutate(10, 3), publicErrorClass: 'format-invalid' },
    { bytes: mutate(11, 1), publicErrorClass: 'format-invalid' },
    { bytes: mutate(11, 3), publicErrorClass: 'format-invalid' },
    { bytes: source.subarray(0, source.length - 1), publicErrorClass: 'format-invalid' },
    { bytes: Uint8Array.from([...source, 0]), publicErrorClass: 'format-invalid' },
  ].map((vector, index) => ({
    allocationCeilingBytes: 1_048_576,
    expectedProviderCallCount: 0,
    expectedRsWorkUnits: 0,
    firstFailingStage: 9,
    id: `qvfr-header-${index}`,
    plaintextCallbackForbidden: true,
    ...vector,
  }));
  for (const vector of negatives) {
    for (const field of [
      'allocationCeilingBytes', 'expectedProviderCallCount', 'expectedRsWorkUnits',
      'firstFailingStage', 'plaintextCallbackForbidden', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field), `${vector.id} missing ${field}`);
    await assert.rejects(
      readExploratoryV3Qvfr({ bytes: vector.bytes }),
      m2Error(vector.publicErrorClass),
    );
  }
});
