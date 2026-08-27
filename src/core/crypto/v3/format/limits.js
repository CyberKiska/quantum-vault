export const V3_DECODER_PROFILE = Object.freeze({
  format: 'quantum-vault-v3-resource-limit-profile/v1',
  status: 'proposed-disabled',
});

export const V3_DECODER_LIMITS = Object.freeze({
  controlObjectMaximumBytes: 1_048_576,
  binaryControlRegionMaximumBytes: 1_048_576,
  jsonMaximumDepth: 24,
  objectMaximumMembers: 256,
  arrayMaximumItems: 4_096,
  textMaximumUtf8Bytes: 65_536,
  identifierMaximumAsciiBytes: 128,
});
