import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../../src/core/crypto/v3/digest-profile.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import {
  readExploratoryV3Qvrp,
  writeExploratoryV3Qvrp,
} from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  V3_QVSH_TEST_ONLY_FIELD,
  readExploratoryV3Qvsh,
  withExploratoryV3ReconstructedSecret,
  writeExploratoryV3Qvsh,
  writeExploratoryV3QvshSet,
} from '../../src/core/crypto/v3/m2/qvsh.js';

let digestProvider;
let mathematics;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  mathematics = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/mathematics.kat.json', 'utf8',
  ));
});

function entryReference(bytes) {
  const digest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

function manifestFor(entries, names = entries.map((_, index) => `${index}.bin`)) {
  return {
    entries: entries.map((bytes, index) => ({
      digest: entryReference(bytes),
      length: bytes.byteLength,
      logicalName: names[index],
      mediaType: index === 0 ? null : 'application/octet-stream',
    })),
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'a5'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

test('QVRP writes and reads one empty and two ordered entries with exact identities', () => {
  for (const entries of [
    [new Uint8Array()],
    [new Uint8Array(), new Uint8Array([0x00, 0x80, 0xff])],
  ]) {
    const manifest = manifestFor(entries);
    const written = writeExploratoryV3Qvrp({ digestProvider, entries, manifest });
    const read = readExploratoryV3Qvrp({ bytes: written.bytes, digestProvider });
    assert.deepEqual(read.entries, entries);
    assert.equal(JSON.stringify(read.manifest), JSON.stringify(manifest));
    assert.deepEqual(read.representationReference, written.representationReference);
    const exposedBytes = read.bytes;
    const exposedManifest = read.manifestBytes;
    const exposedEntries = read.entries;
    exposedBytes.fill(0);
    exposedManifest.fill(0);
    for (const entry of exposedEntries) entry.fill(0);
    assert.equal(toHex(read.bytes.subarray(0, 4)), '51565250');
    assert.equal(read.manifestBytes[0], 0x7b);
    assert.deepEqual(read.entries, entries);
    assert.equal(read.status, 'exploratory-disabled');
    assert.equal(read.conformingBytesEnabled, false);
    assert.equal(read.plaintextReleaseEnabled, false);
    for (const result of [read, written]) {
      result.dispose();
      assert.ok(result.bytes.every((byte) => byte === 0));
      assert.ok(result.manifestBytes.every((byte) => byte === 0));
      assert.ok(result.entries.every((entry) => entry.every((byte) => byte === 0)));
    }
  }
});

test('QVRP rejects portable-path collisions before entry hashing', () => {
  const cases = [
    ['A.bin', 'a.bin'],
    ['a', 'a/b'],
    ['A', 'a/b'],
    ['CON.txt', 'z.bin'],
    ['a//b', 'z.bin'],
  ];
  for (const names of cases) {
    const entries = [new Uint8Array(), new Uint8Array([1])];
    assert.throws(
      () => writeExploratoryV3Qvrp({ digestProvider, entries, manifest: manifestFor(entries, names) }),
      m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
    );
  }
});

test('QVRP negative framing, fixity, resource, and cancellation paths release no entry', () => {
  const entries = [new Uint8Array([1, 2, 3])];
  const valid = writeExploratoryV3Qvrp({
    digestProvider,
    entries,
    manifest: manifestFor(entries),
  }).bytes;
  const negatives = [
    {
      allocationCeilingBytes: 8 * 1024 * 1024,
      bytes: Uint8Array.from([...valid, 0]),
      expectedProviderCallCount: 0,
      firstFailingStage: 11,
      plaintextCallbackForbidden: true,
      publicErrorClass: 'format-invalid',
    },
    {
      allocationCeilingBytes: 8 * 1024 * 1024,
      bytes: (() => { const value = Uint8Array.from(valid); value[value.length - 1] ^= 1; return value; })(),
      expectedProviderCallCount: 0,
      firstFailingStage: 11,
      plaintextCallbackForbidden: true,
      publicErrorClass: 'fixity-failed',
    },
    {
      allocationCeilingBytes: 0,
      bytes: (() => {
        const value = new Uint8Array(24);
        value.set(new TextEncoder().encode('QVRP'));
        const view = new DataView(value.buffer);
        view.setUint32(8, 1_048_553, false);
        view.setUint32(12, 1, false);
        return value;
      })(),
      expectedProviderCallCount: 0,
      firstFailingStage: 11,
      plaintextCallbackForbidden: true,
      publicErrorClass: 'resource-limit',
    },
  ];
  for (const vector of negatives) {
    for (const field of [
      'allocationCeilingBytes', 'expectedProviderCallCount', 'firstFailingStage',
      'plaintextCallbackForbidden', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field));
    assert.throws(
      () => readExploratoryV3Qvrp({ bytes: vector.bytes, digestProvider }),
      m2Error(vector.publicErrorClass),
    );
  }
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => readExploratoryV3Qvrp({ bytes: valid, digestProvider, signal: controller.signal }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
});

test('QVSH reader and writer consume every immutable mathematics wire vector', () => {
  for (const vector of mathematics.shamir.qvshCases) {
    for (const share of vector.shares) {
      const bytes = fromHex(share.wireHex);
      const read = readExploratoryV3Qvsh({ bytes, digestProvider });
      const written = writeExploratoryV3Qvsh({
        coordinate: share.coordinate,
        digestProvider,
        evaluations: fromHex(share.evaluationsHex),
      });
      assert.equal(toHex(written.bytes), share.wireHex);
      assert.equal(toHex(read.evaluations), share.evaluationsHex);
      assert.equal(read.coordinate, share.coordinate);
      assert.equal(read.shareCommitment.objectType, 'recovery-share');
    }
  }
});

test('QVSH GF(0x11b) boundaries and every frozen recovery subset match', () => {
  for (const vector of mathematics.shamir.fieldMultiplications) {
    assert.equal(V3_QVSH_TEST_ONLY_FIELD.multiply(vector.left, vector.right), vector.result);
  }
  for (const vector of mathematics.shamir.fieldInverseCases) {
    if (vector.outcome === 'value') {
      assert.equal(V3_QVSH_TEST_ONLY_FIELD.inverse(vector.value), vector.inverse);
    } else {
      assert.throws(() => V3_QVSH_TEST_ONLY_FIELD.inverse(vector.value));
    }
  }
  for (const vector of mathematics.shamir.qvshCases) {
    for (const subset of vector.recoverySubsets) {
      const shares = subset.coordinates.map((coordinate) => fromHex(
        vector.shares.find((share) => share.coordinate === coordinate).wireHex,
      ));
      let retained;
      const result = withExploratoryV3ReconstructedSecret({
        authenticatedShares: shares,
        consume: (secret) => { retained = secret; return toHex(secret); },
        shareCount: vector.shareCount,
        threshold: vector.threshold,
      });
      assert.equal(result, vector.secretHex);
      assert.ok(retained.every((byte) => byte === 0));
    }
  }
});

test('QVSH set writer uses provider randomness and round-trips every 2-of-3 subset', async () => {
  const secret = new Uint8Array(32).fill(0x5c);
  let randomCalls = 0;
  const shares = await writeExploratoryV3QvshSet({
    digestProvider,
    randomBytes: ({ bytes }) => {
      randomCalls += 1;
      return new Uint8Array(bytes).fill(0xa7);
    },
    secret,
    shareCount: 3,
    threshold: 2,
  });
  assert.equal(randomCalls, 1);
  for (const subset of [[0, 1], [0, 2], [1, 2]]) {
    const recovered = withExploratoryV3ReconstructedSecret({
      authenticatedShares: subset.map((index) => shares[index]),
      consume: (value) => Uint8Array.from(value),
      shareCount: 3,
      threshold: 2,
    });
    assert.deepEqual(recovered, secret);
  }
});

function referenceEvaluate(basis, coordinate) {
  return Uint8Array.from({ length: 32 }, (_, byteIndex) => {
    let result = 0;
    for (let index = 0; index < basis.length; index += 1) {
      let coefficient = 1;
      for (let other = 0; other < basis.length; other += 1) {
        if (other === index) continue;
        coefficient = V3_QVSH_TEST_ONLY_FIELD.multiply(
          coefficient,
          V3_QVSH_TEST_ONLY_FIELD.multiply(
            coordinate ^ basis[other].coordinate,
            V3_QVSH_TEST_ONLY_FIELD.inverse(basis[index].coordinate ^ basis[other].coordinate),
          ),
        );
      }
      result ^= V3_QVSH_TEST_ONLY_FIELD.multiply(basis[index].evaluations[byteIndex], coefficient);
    }
    return result;
  });
}

test('QVSH checks every authenticated extra with fixed work and no subset search', () => {
  const vector = mathematics.shamir.qvshCases[1];
  const basis = vector.shares.slice(0, 3).map((share) => ({
    coordinate: share.coordinate,
    evaluations: fromHex(share.evaluationsHex),
  }));
  const shares = Array.from({ length: 8 }, (_, index) => writeExploratoryV3Qvsh({
    coordinate: index + 1,
    evaluations: referenceEvaluate(basis, index + 1),
  }).bytes);
  for (const tamperedCoordinate of [4, 6, 8]) {
    const tampered = shares.map((share) => Uint8Array.from(share));
    tampered[tamperedCoordinate - 1][9] ^= 1;
    const work = {};
    assert.throws(() => withExploratoryV3ReconstructedSecret({
      authenticatedShares: tampered,
      consume: () => assert.fail('inconsistent shares released a secret'),
      shareCount: 8,
      testOnlyWorkCounter: work,
      threshold: 3,
    }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
    assert.deepEqual(work, { extraByteComparisons: 160, extraEvaluations: 5 });
  }
});

test('QVSH duplicate, coverage, framing, and cancellation failures are fail-closed', () => {
  const vector = mathematics.shamir.qvshCases[0];
  const first = fromHex(vector.shares[0].wireHex);
  const second = fromHex(vector.shares[1].wireHex);
  assert.equal(withExploratoryV3ReconstructedSecret({
    authenticatedShares: [first, second, Uint8Array.from(second)],
    consume: toHex,
    shareCount: 3,
    threshold: 2,
  }), vector.secretHex);
  const conflict = Uint8Array.from(second);
  conflict[9] ^= 1;
  assert.throws(() => withExploratoryV3ReconstructedSecret({
    authenticatedShares: [first, second, conflict],
    consume: () => assert.fail('conflicting duplicate released a secret'),
    shareCount: 3,
    threshold: 2,
  }), m2Error(V3_M2_ERROR_CODES.CONTEXT_MISMATCH));
  assert.throws(() => withExploratoryV3ReconstructedSecret({
    authenticatedShares: [first],
    consume: () => assert.fail('insufficient shares released a secret'),
    shareCount: 3,
    threshold: 2,
  }), m2Error(V3_M2_ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE));
  assert.throws(
    () => readExploratoryV3Qvsh({ bytes: first.subarray(0, 40) }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
  const controller = new AbortController();
  controller.abort();
  assert.throws(() => withExploratoryV3ReconstructedSecret({
    authenticatedShares: [first, second],
    consume: () => assert.fail('cancelled shares released a secret'),
    shareCount: 3,
    signal: controller.signal,
    threshold: 2,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
});
