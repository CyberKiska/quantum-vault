import { compareTypedReferences } from '../digest-profile.js';
import {
  PAYLOAD_ERROR_CODES,
  PayloadError,
  withAuthenticatedPayload,
} from '../qenc/payload.js';
import {
  QENC_ERROR_CODES,
  QencError,
  readEnvelopeFrame,
} from '../qenc/framing.js';
import {
  SLOT_ERROR_CODES,
  SlotError,
  withAuthenticatedDek,
} from '../qenc/slots.js';

export const RECONSTRUCTION_STATUS = 'exploratory-disabled';

export const RECONSTRUCTION_ERROR_CODES = Object.freeze({
  AUTHENTICATION_FAILED: 'authentication-failed',
  CANCELLED: 'cancelled',
  FIXITY_FAILED: 'fixity-failed',
  FORMAT_INVALID: 'format-invalid',
  OPERATION_FAILED: 'operation-failed',
  POLICY_INELIGIBLE: 'policy-ineligible',
  RECONSTRUCTION_FAILED: 'reconstruction-failed',
  REPRESENTATION_INVALID: 'representation-invalid',
  RESOURCE_LIMIT: 'resource-limit',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED]:
    'V3 reconstructed material did not authenticate',
  [RECONSTRUCTION_ERROR_CODES.CANCELLED]: 'V3 reconstruction was cancelled',
  [RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED]: 'V3 reconstruction identity did not match',
  [RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID]: 'V3 reconstruction input is invalid',
  [RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED]: 'V3 reconstruction operation failed',
  [RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE]:
    'V3 secret or plaintext work is not authorized',
  [RECONSTRUCTION_ERROR_CODES.RECONSTRUCTION_FAILED]:
    'V3 recovery material could not be reconstructed',
  [RECONSTRUCTION_ERROR_CODES.REPRESENTATION_INVALID]:
    'V3 reconstructed representation is invalid',
  [RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT]: 'V3 reconstruction resource limit exceeded',
  [RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE]:
    'V3 reconstruction suite is unsupported',
});

export class ReconstructionError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 reconstruction error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'ReconstructionError';
    this.code = code;
  }
}

function fail(code) {
  throw new ReconstructionError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(RECONSTRUCTION_ERROR_CODES.CANCELLED);
}

function sameReference(left, right, objectType) {
  try {
    return left?.objectType === objectType
      && right?.objectType === objectType
      && compareTypedReferences(left, right);
  } catch {
    fail(RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
}

function mapError(error) {
  if (error instanceof ReconstructionError) throw error;
  if (error instanceof QencError) {
    if (error.code === QENC_ERROR_CODES.CANCELLED) {
      fail(RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === QENC_ERROR_CODES.RESOURCE_LIMIT) {
      fail(RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error.code === QENC_ERROR_CODES.UNSUPPORTED_SUITE) {
      fail(RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    fail(RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
  if (error instanceof SlotError) {
    if (error.code === SLOT_ERROR_CODES.CANCELLED) {
      fail(RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === SLOT_ERROR_CODES.FORMAT_INVALID) {
      fail(RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
    }
    if (error.code === SLOT_ERROR_CODES.POLICY_INELIGIBLE) {
      fail(RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE);
    }
    if (error.code === SLOT_ERROR_CODES.RESOURCE_LIMIT) {
      fail(RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error.code === SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED
      || error.code === SLOT_ERROR_CODES.CONFLICTING_DEK) {
      fail(RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED);
    }
    if (error.code === SLOT_ERROR_CODES.UNSUPPORTED_SUITE) {
      fail(RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    if (error.code === SLOT_ERROR_CODES.SLOT_NOT_OPENED) {
      fail(RECONSTRUCTION_ERROR_CODES.RECONSTRUCTION_FAILED);
    }
    fail(RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
  }
  if (error instanceof PayloadError) {
    if (error.code === PAYLOAD_ERROR_CODES.CANCELLED) {
      fail(RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === PAYLOAD_ERROR_CODES.FIXITY_FAILED) {
      fail(RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED);
    }
    if (error.code === PAYLOAD_ERROR_CODES.FORMAT_INVALID) {
      fail(RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
    }
    if (error.code === PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED) {
      fail(RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED);
    }
    if (error.code === PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE) {
      fail(RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE);
    }
    if (error.code === PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID) {
      fail(RECONSTRUCTION_ERROR_CODES.REPRESENTATION_INVALID);
    }
    if (error.code === PAYLOAD_ERROR_CODES.RESOURCE_LIMIT) {
      fail(RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    fail(RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
  }
  fail(RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
}

export async function withReconstructedPlaintext({
  authorizePlaintextRelease,
  authorizeSecretWork,
  candidates,
  consume,
  digestProvider,
  envelopeFrame,
  expectedEnvelopeRef,
  expectedPayloadRef,
  payloadFrame,
  payloadOperations,
  signal,
  slotOperations,
  validateRepresentation,
}) {
  checkCancelled(signal);
  if (typeof validateRepresentation !== 'function'
    || typeof authorizePlaintextRelease !== 'function'
    || typeof consume !== 'function') {
    fail(RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
  try {
    const parsedEnvelope = readEnvelopeFrame({
      bytes: envelopeFrame,
      digestProvider,
      signal,
    });
    const { document: parsedDocument } = parsedEnvelope;
    const envelopeDocument = parsedDocument.value;
    if (!sameReference(parsedEnvelope.reference, expectedEnvelopeRef, 'envelope')
      || !sameReference(
        envelopeDocument.manifest.payloadRef,
        expectedPayloadRef,
        'immutable-payload',
      )) {
      fail(RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED);
    }
    checkCancelled(signal);
    return await withAuthenticatedDek({
      authorizeSecretWork,
      candidates,
      consume: async (dek) => withAuthenticatedPayload({
        authorizePlaintextRelease,
        consume,
        dek,
        digestProvider,
        expectedPayloadRef,
        operations: payloadOperations,
        payloadFrame,
        signal,
        validateRepresentation: async (plaintext, header) => {
          if (header.archiveId !== envelopeDocument.manifest.archiveId) {
            return Object.freeze({ valid: false });
          }
          return validateRepresentation(plaintext, header);
        },
      }),
      digestProvider,
      envelopeFrame,
      operations: slotOperations,
      signal,
    });
  } catch (error) {
    mapError(error);
  }
}
