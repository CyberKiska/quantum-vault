import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import * as paddingModule from '../../src/core/crypto/v3/disclosure/padding.js';
import {
  V3_EXPERIMENTAL_PADDING_PROFILE,
  V3_EXPERIMENTAL_PADDING_PROFILE_ID,
  V3_EXPERIMENTAL_PADDING_STATUS,
  V3_PADDING_ERROR_CODES,
  V3ExperimentalPaddingError,
  calculateV3ExperimentalTruePlaintextLength,
  getV3ExperimentalPaddingProfile,
  selectV3ExperimentalPaddingClass,
  verifyV3ExperimentalPaddingLayout,
} from '../../src/core/crypto/v3/disclosure/padding.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof V3ExperimentalPaddingError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-length'));
    return true;
  });
}

function select(truePlaintextLength) {
  return selectV3ExperimentalPaddingClass({
    profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
    truePlaintextLength,
  });
}

test('experimental padding profile exactly mirrors the public non-wire measurement plan', async () => {
  const plan = JSON.parse(
    await readFile('docs/schema/v3/resource-measurements/plan.json', 'utf8'),
  );
  const experiment = plan.paddingExperiments.find(
    ({ id }) => id === V3_EXPERIMENTAL_PADDING_PROFILE_ID,
  );
  assert.ok(experiment);
  assert.equal(experiment.wireEligible, false);
  assert.deepEqual(V3_EXPERIMENTAL_PADDING_PROFILE.buckets, experiment.buckets);
  assert.equal(V3_EXPERIMENTAL_PADDING_PROFILE.status, V3_EXPERIMENTAL_PADDING_STATUS);
  assert.equal(V3_EXPERIMENTAL_PADDING_PROFILE.wireEligible, false);
  assert.equal(V3_EXPERIMENTAL_PADDING_PROFILE.wireClassIdentifiers, 'not-assigned');
  assert.equal(V3_EXPERIMENTAL_PADDING_PROFILE.paddingByteRule, 'unassigned-not-validated');
  assert.ok(Object.isFrozen(V3_EXPERIMENTAL_PADDING_PROFILE));
  assert.ok(Object.isFrozen(V3_EXPERIMENTAL_PADDING_PROFILE.buckets));
  assert.equal(
    getV3ExperimentalPaddingProfile(V3_EXPERIMENTAL_PADDING_PROFILE_ID),
    V3_EXPERIMENTAL_PADDING_PROFILE,
  );
});

test('selection chooses the smallest fitting experimental capacity at every boundary', () => {
  const cases = [
    [0, 4096, 4096, 0],
    [1, 4096, 4095, 0],
    [4095, 4096, 1, 0],
    [4096, 4096, 0, 0],
    [4097, 16384, 12287, 1],
    [65535, 65536, 1, 2],
    [65536, 65536, 0, 2],
    [65537, 262144, 196607, 3],
    [1048576, 1048576, 0, 4],
  ];
  for (const [trueLength, capacity, paddingBytes, index] of cases) {
    const result = select(trueLength);
    assert.equal(result.capacityBytes, capacity);
    assert.equal(result.paddingBytes, paddingBytes);
    assert.equal(result.experimentBucketIndex, index);
    assert.equal(result.wireEligible, false);
    assert.equal(result.wireClassIdentifier, 'not-assigned');
    assert.equal(result.paddingByteRule, 'unassigned-not-validated');
    assert.ok(Object.isFrozen(result));
  }
});

test('one byte over each class promotes canonically and one over the final class rejects', () => {
  const buckets = V3_EXPERIMENTAL_PADDING_PROFILE.buckets;
  for (let index = 0; index < buckets.length - 1; index += 1) {
    const result = select(buckets[index] + 1);
    assert.equal(result.capacityBytes, buckets[index + 1]);
    assert.equal(result.minimumTruePlaintextBytes, buckets[index] + 1);
  }
  expectCode(
    () => select(buckets.at(-1) + 1),
    V3_PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
  expectCode(
    () => select(18446744073709551615n),
    V3_PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('true plaintext length uses checked addition before narrowing', () => {
  const truePlaintextLength = calculateV3ExperimentalTruePlaintextLength({
    innerCapsuleBytes: 4000,
    innerLengthPrefixBytes: 4,
    preludeBytes: 88,
    preludeLengthPrefixBytes: 4,
    profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
  });
  assert.equal(truePlaintextLength, 4096);
  assert.equal(select(truePlaintextLength).paddingBytes, 0);

  expectCode(
    () => calculateV3ExperimentalTruePlaintextLength({
      innerCapsuleBytes: 1048576n,
      innerLengthPrefixBytes: 1n,
      preludeBytes: 0n,
      preludeLengthPrefixBytes: 0n,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
    }),
    V3_PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
  expectCode(
    () => calculateV3ExperimentalTruePlaintextLength({
      innerCapsuleBytes: BigInt(Number.MAX_SAFE_INTEGER),
      innerLengthPrefixBytes: BigInt(Number.MAX_SAFE_INTEGER),
      preludeBytes: 0,
      preludeLengthPrefixBytes: 0,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
    }),
    V3_PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('layout checking binds authenticated length to the canonical selected capacity', () => {
  const result = verifyV3ExperimentalPaddingLayout({
    authenticatedPlaintextLength: 16384,
    profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
    selectedCapacityBytes: 16384,
    truePlaintextLength: 4097,
  });
  assert.deepEqual(result, {
    authenticatedPlaintextLength: 16384,
    capacityBytes: 16384,
    layoutConformance: 'pass',
    paddingByteValidation: 'not-evaluated',
    paddingBytes: 12287,
    profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
    requiresAuthenticatedOpen: true,
    status: V3_EXPERIMENTAL_PADDING_STATUS,
    truePlaintextLength: 4097,
    wireClassIdentifier: 'not-assigned',
    wireEligible: false,
  });
  assert.ok(Object.isFrozen(result));
});

test('layout rejects nonminimal class selection, length substitution, and unassigned byte rules', () => {
  for (const input of [
    {
      authenticatedPlaintextLength: 16384,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 16384,
      truePlaintextLength: 1,
    },
    {
      authenticatedPlaintextLength: 16383,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 16384,
      truePlaintextLength: 4097,
    },
    {
      authenticatedPlaintextLength: 16384,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 65536,
      truePlaintextLength: 4097,
    },
  ]) {
    expectCode(
      () => verifyV3ExperimentalPaddingLayout(input),
      V3_PADDING_ERROR_CODES.INVALID_LAYOUT,
    );
  }
  expectCode(
    () => verifyV3ExperimentalPaddingLayout({
      authenticatedPlaintextLength: 4096,
      paddingBytes: new Uint8Array(0),
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 4096,
      truePlaintextLength: 4096,
    }),
    V3_PADDING_ERROR_CODES.INVALID_CONTRACT,
  );
  assert.equal(Object.hasOwn(paddingModule, 'encodeV3PaddingBytes'), false);
  assert.equal(Object.hasOwn(paddingModule, 'createV3PaddingBytes'), false);
});

test('unsupported profiles and non-integer or negative lengths fail closed', () => {
  expectCode(
    () => getV3ExperimentalPaddingProfile('padding-caller-defined'),
    V3_PADDING_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  for (const truePlaintextLength of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, '1']) {
    expectCode(
      () => select(truePlaintextLength),
      V3_PADDING_ERROR_CODES.INVALID_CONTRACT,
    );
  }
  expectCode(
    () => selectV3ExperimentalPaddingClass({
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      truePlaintextLength: 1,
      wireEligible: true,
    }),
    V3_PADDING_ERROR_CODES.INVALID_CONTRACT,
  );
  expectCode(
    () => verifyV3ExperimentalPaddingLayout({
      authenticatedPlaintextLength: 18446744073709551615n,
      profileId: V3_EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 18446744073709551615n,
      truePlaintextLength: 1,
    }),
    V3_PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});
