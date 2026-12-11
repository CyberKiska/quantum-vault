export const DECODER_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'format-invalid',
  RESOURCE_LIMIT: 'resource-limit',
  UNSUPPORTED_GENERATION: 'unsupported-generation',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [DECODER_ERROR_CODES.FORMAT_INVALID]: 'V3 input format is invalid',
  [DECODER_ERROR_CODES.RESOURCE_LIMIT]: 'V3 input exceeds a resource limit',
  [DECODER_ERROR_CODES.UNSUPPORTED_GENERATION]: 'V3 input generation is unsupported',
  [DECODER_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 input suite is unsupported',
});

export class DecoderError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 decoder error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'DecoderError';
    this.code = code;
  }
}

export function createDecoderError(code) {
  return new DecoderError(code);
}

export function isDecoderError(error, code = undefined) {
  return error instanceof DecoderError && (code === undefined || error.code === code);
}
