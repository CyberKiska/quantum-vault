export const EXPERIMENTAL_PADDING_STATUS = 'prototype-measurement-only';
export const EXPERIMENTAL_PADDING_PROFILE_ID = 'padding-geometric-4k-through-1m';

export const EXPERIMENTAL_PADDING_PROFILE = Object.freeze({
  buckets: Object.freeze([4096, 16384, 65536, 262144, 1048576]),
  capacitySemantics: 'authenticated-plaintext-measurement-capacity',
  id: EXPERIMENTAL_PADDING_PROFILE_ID,
  paddingByteRule: 'unassigned-not-validated',
  status: EXPERIMENTAL_PADDING_STATUS,
  wireClassIdentifiers: 'not-assigned',
  wireEligible: false,
});

export const PADDING_ERROR_CODES = Object.freeze({
  INVALID_CONTRACT: 'padding-contract-invalid',
  INVALID_LAYOUT: 'padding-layout-invalid',
  RESOURCE_LIMIT: 'padding-resource-limit',
  UNSUPPORTED_PROFILE: 'padding-profile-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [PADDING_ERROR_CODES.INVALID_CONTRACT]: 'V3 experimental padding contract is invalid',
  [PADDING_ERROR_CODES.INVALID_LAYOUT]: 'V3 experimental padding layout is invalid',
  [PADDING_ERROR_CODES.RESOURCE_LIMIT]: 'V3 experimental padding resource limit exceeded',
  [PADDING_ERROR_CODES.UNSUPPORTED_PROFILE]: 'V3 experimental padding profile is unsupported',
});

const MAXIMUM_CAPACITY = BigInt(
  EXPERIMENTAL_PADDING_PROFILE.buckets[
    EXPERIMENTAL_PADDING_PROFILE.buckets.length - 1
  ],
);

export class ExperimentalPaddingError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 experimental padding error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'ExperimentalPaddingError';
    this.code = code;
  }
}

function fail(code) {
  throw new ExperimentalPaddingError(code);
}

function requireExactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(PADDING_ERROR_CODES.INVALID_CONTRACT);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(PADDING_ERROR_CODES.INVALID_CONTRACT);
  }
}

function requireProfile(profileId) {
  if (profileId !== EXPERIMENTAL_PADDING_PROFILE_ID) {
    fail(PADDING_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  return EXPERIMENTAL_PADDING_PROFILE;
}

function normalizeUnsigned(value) {
  if (typeof value === 'bigint') {
    if (value < 0n) fail(PADDING_ERROR_CODES.INVALID_CONTRACT);
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    fail(PADDING_ERROR_CODES.INVALID_CONTRACT);
  }
  return BigInt(value);
}

function checkedAddWithinProfile(left, right) {
  if (left > MAXIMUM_CAPACITY
    || right > MAXIMUM_CAPACITY
    || left > MAXIMUM_CAPACITY - right) {
    fail(PADDING_ERROR_CODES.RESOURCE_LIMIT);
  }
  return left + right;
}

function selectCapacity(truePlaintextLength) {
  const length = normalizeUnsigned(truePlaintextLength);
  for (let index = 0; index < EXPERIMENTAL_PADDING_PROFILE.buckets.length; index += 1) {
    const capacity = BigInt(EXPERIMENTAL_PADDING_PROFILE.buckets[index]);
    if (length <= capacity) {
      return { capacity, index, length };
    }
  }
  fail(PADDING_ERROR_CODES.RESOURCE_LIMIT);
}

export function getExperimentalPaddingProfile(profileId) {
  return requireProfile(profileId);
}

export function calculateExperimentalTruePlaintextLength(input) {
  requireExactKeys(input, [
    'innerCapsuleBytes',
    'innerLengthPrefixBytes',
    'preludeBytes',
    'preludeLengthPrefixBytes',
    'profileId',
  ]);
  requireProfile(input.profileId);
  const parts = [
    input.preludeLengthPrefixBytes,
    input.preludeBytes,
    input.innerLengthPrefixBytes,
    input.innerCapsuleBytes,
  ].map(normalizeUnsigned);
  let total = 0n;
  for (const part of parts) total = checkedAddWithinProfile(total, part);
  return Number(total);
}

export function selectExperimentalPaddingClass(input) {
  requireExactKeys(input, ['profileId', 'truePlaintextLength']);
  const profile = requireProfile(input.profileId);
  const selected = selectCapacity(input.truePlaintextLength);
  const previousCapacity = selected.index === 0
    ? -1
    : profile.buckets[selected.index - 1];

  return Object.freeze({
    capacityBytes: Number(selected.capacity),
    experimentBucketIndex: selected.index,
    maximumTruePlaintextBytes: Number(selected.capacity),
    minimumTruePlaintextBytes: previousCapacity + 1,
    paddingByteRule: profile.paddingByteRule,
    paddingBytes: Number(selected.capacity - selected.length),
    profileId: profile.id,
    status: profile.status,
    truePlaintextLength: Number(selected.length),
    wireClassIdentifier: 'not-assigned',
    wireEligible: false,
  });
}

export function verifyExperimentalPaddingLayout(input) {
  requireExactKeys(input, [
    'authenticatedPlaintextLength',
    'profileId',
    'selectedCapacityBytes',
    'truePlaintextLength',
  ]);
  const selected = selectExperimentalPaddingClass({
    profileId: input.profileId,
    truePlaintextLength: input.truePlaintextLength,
  });
  const authenticatedLength = normalizeUnsigned(input.authenticatedPlaintextLength);
  const selectedCapacity = normalizeUnsigned(input.selectedCapacityBytes);
  if (authenticatedLength > MAXIMUM_CAPACITY || selectedCapacity > MAXIMUM_CAPACITY) {
    fail(PADDING_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (selectedCapacity !== BigInt(selected.capacityBytes)
    || authenticatedLength !== selectedCapacity) {
    fail(PADDING_ERROR_CODES.INVALID_LAYOUT);
  }

  return Object.freeze({
    authenticatedPlaintextLength: Number(authenticatedLength),
    capacityBytes: selected.capacityBytes,
    layoutConformance: 'pass',
    paddingByteValidation: 'not-evaluated',
    paddingBytes: selected.paddingBytes,
    profileId: selected.profileId,
    requiresAuthenticatedOpen: true,
    status: selected.status,
    truePlaintextLength: selected.truePlaintextLength,
    wireClassIdentifier: selected.wireClassIdentifier,
    wireEligible: false,
  });
}
