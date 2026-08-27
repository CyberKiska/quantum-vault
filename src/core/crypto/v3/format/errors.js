export const V3_DECODER_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'format-invalid',
  RESOURCE_LIMIT: 'resource-limit',
  UNSUPPORTED_GENERATION: 'unsupported-generation',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_DECODER_ERROR_CODES.FORMAT_INVALID]: 'V3 input format is invalid',
  [V3_DECODER_ERROR_CODES.RESOURCE_LIMIT]: 'V3 input exceeds a resource limit',
  [V3_DECODER_ERROR_CODES.UNSUPPORTED_GENERATION]: 'V3 input generation is unsupported',
  [V3_DECODER_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 input suite is unsupported',
});

export class V3DecoderError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 decoder error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'V3DecoderError';
    this.code = code;
  }
}

export function createV3DecoderError(code) {
  return new V3DecoderError(code);
}

export function isV3DecoderError(error, code = undefined) {
  return error instanceof V3DecoderError && (code === undefined || error.code === code);
}
