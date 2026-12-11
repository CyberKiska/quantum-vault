import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import * as paddingModule from '../../src/core/crypto/disclosure/padding.js';
import {
  EXPERIMENTAL_PADDING_PROFILE,
  EXPERIMENTAL_PADDING_PROFILE_ID,
  EXPERIMENTAL_PADDING_STATUS,
  PADDING_ERROR_CODES,
  ExperimentalPaddingError,
  calculateExperimentalTruePlaintextLength,
  getExperimentalPaddingProfile,
  selectExperimentalPaddingClass,
  verifyExperimentalPaddingLayout,
} from '../../src/core/crypto/disclosure/padding.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof ExperimentalPaddingError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('protected-length'));
    return true;
  });
}

function select(truePlaintextLength) {
  return selectExperimentalPaddingClass({
    profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
    truePlaintextLength,
  });
}

test('experimental padding profile exactly mirrors the public non-wire measurement plan', async () => {
  const plan = JSON.parse(
    await readFile('docs/schema/v3/resource-measurements/plan.json', 'utf8'),
  );
  const experiment = plan.paddingExperiments.find(
    ({ id }) => id === EXPERIMENTAL_PADDING_PROFILE_ID,
  );
  assert.ok(experiment);
  assert.equal(experiment.wireEligible, false);
  assert.deepEqual(EXPERIMENTAL_PADDING_PROFILE.buckets, experiment.buckets);
  assert.equal(EXPERIMENTAL_PADDING_PROFILE.status, EXPERIMENTAL_PADDING_STATUS);
  assert.equal(EXPERIMENTAL_PADDING_PROFILE.wireEligible, false);
  assert.equal(EXPERIMENTAL_PADDING_PROFILE.wireClassIdentifiers, 'not-assigned');
  assert.equal(EXPERIMENTAL_PADDING_PROFILE.paddingByteRule, 'unassigned-not-validated');
  assert.ok(Object.isFrozen(EXPERIMENTAL_PADDING_PROFILE));
  assert.ok(Object.isFrozen(EXPERIMENTAL_PADDING_PROFILE.buckets));
  assert.equal(
    getExperimentalPaddingProfile(EXPERIMENTAL_PADDING_PROFILE_ID),
    EXPERIMENTAL_PADDING_PROFILE,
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
  const buckets = EXPERIMENTAL_PADDING_PROFILE.buckets;
  for (let index = 0; index < buckets.length - 1; index += 1) {
    const result = select(buckets[index] + 1);
    assert.equal(result.capacityBytes, buckets[index + 1]);
    assert.equal(result.minimumTruePlaintextBytes, buckets[index] + 1);
  }
  expectCode(
    () => select(buckets.at(-1) + 1),
    PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
  expectCode(
    () => select(18446744073709551615n),
    PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('true plaintext length uses checked addition before narrowing', () => {
  const truePlaintextLength = calculateExperimentalTruePlaintextLength({
    innerCapsuleBytes: 4000,
    innerLengthPrefixBytes: 4,
    preludeBytes: 88,
    preludeLengthPrefixBytes: 4,
    profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
  });
  assert.equal(truePlaintextLength, 4096);
  assert.equal(select(truePlaintextLength).paddingBytes, 0);

  expectCode(
    () => calculateExperimentalTruePlaintextLength({
      innerCapsuleBytes: 1048576n,
      innerLengthPrefixBytes: 1n,
      preludeBytes: 0n,
      preludeLengthPrefixBytes: 0n,
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
    }),
    PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
  expectCode(
    () => calculateExperimentalTruePlaintextLength({
      innerCapsuleBytes: BigInt(Number.MAX_SAFE_INTEGER),
      innerLengthPrefixBytes: BigInt(Number.MAX_SAFE_INTEGER),
      preludeBytes: 0,
      preludeLengthPrefixBytes: 0,
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
    }),
    PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});

test('layout checking binds authenticated length to the canonical selected capacity', () => {
  const result = verifyExperimentalPaddingLayout({
    authenticatedPlaintextLength: 16384,
    profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
    selectedCapacityBytes: 16384,
    truePlaintextLength: 4097,
  });
  assert.deepEqual(result, {
    authenticatedPlaintextLength: 16384,
    capacityBytes: 16384,
    layoutConformance: 'pass',
    paddingByteValidation: 'not-evaluated',
    paddingBytes: 12287,
    profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
    requiresAuthenticatedOpen: true,
    status: EXPERIMENTAL_PADDING_STATUS,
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
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 16384,
      truePlaintextLength: 1,
    },
    {
      authenticatedPlaintextLength: 16383,
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 16384,
      truePlaintextLength: 4097,
    },
    {
      authenticatedPlaintextLength: 16384,
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 65536,
      truePlaintextLength: 4097,
    },
  ]) {
    expectCode(
      () => verifyExperimentalPaddingLayout(input),
      PADDING_ERROR_CODES.INVALID_LAYOUT,
    );
  }
  expectCode(
    () => verifyExperimentalPaddingLayout({
      authenticatedPlaintextLength: 4096,
      paddingBytes: new Uint8Array(0),
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 4096,
      truePlaintextLength: 4096,
    }),
    PADDING_ERROR_CODES.INVALID_CONTRACT,
  );
  assert.equal(Object.hasOwn(paddingModule, 'encodePaddingBytes'), false);
  assert.equal(Object.hasOwn(paddingModule, 'createPaddingBytes'), false);
});

test('unsupported profiles and non-integer or negative lengths fail closed', () => {
  expectCode(
    () => getExperimentalPaddingProfile('padding-caller-defined'),
    PADDING_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  for (const truePlaintextLength of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, '1']) {
    expectCode(
      () => select(truePlaintextLength),
      PADDING_ERROR_CODES.INVALID_CONTRACT,
    );
  }
  expectCode(
    () => selectExperimentalPaddingClass({
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      truePlaintextLength: 1,
      wireEligible: true,
    }),
    PADDING_ERROR_CODES.INVALID_CONTRACT,
  );
  expectCode(
    () => verifyExperimentalPaddingLayout({
      authenticatedPlaintextLength: 18446744073709551615n,
      profileId: EXPERIMENTAL_PADDING_PROFILE_ID,
      selectedCapacityBytes: 18446744073709551615n,
      truePlaintextLength: 1,
    }),
    PADDING_ERROR_CODES.RESOURCE_LIMIT,
  );
});
