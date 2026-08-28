import { compareV3TypedReferences } from '../digest-profile.js';
import {
  V3_PAYLOAD_ERROR_CODES,
  V3PayloadError,
  withExploratoryV3AuthenticatedPayload,
} from '../qenc/payload.js';
import {
  V3_QENC_ERROR_CODES,
  V3QencError,
  readExploratoryV3EnvelopeFrame,
} from '../qenc/framing.js';
import {
  V3_SLOT_ERROR_CODES,
  V3SlotError,
  withExploratoryV3AuthenticatedDek,
} from '../qenc/slots.js';

export const V3_RECONSTRUCTION_STATUS = 'exploratory-disabled';

export const V3_RECONSTRUCTION_ERROR_CODES = Object.freeze({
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
  [V3_RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED]:
    'V3 reconstructed material did not authenticate',
  [V3_RECONSTRUCTION_ERROR_CODES.CANCELLED]: 'V3 reconstruction was cancelled',
  [V3_RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED]: 'V3 reconstruction identity did not match',
  [V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID]: 'V3 reconstruction input is invalid',
  [V3_RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED]: 'V3 reconstruction operation failed',
  [V3_RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE]:
    'V3 secret or plaintext work is not authorized',
  [V3_RECONSTRUCTION_ERROR_CODES.RECONSTRUCTION_FAILED]:
    'V3 recovery material could not be reconstructed',
  [V3_RECONSTRUCTION_ERROR_CODES.REPRESENTATION_INVALID]:
    'V3 reconstructed representation is invalid',
  [V3_RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT]: 'V3 reconstruction resource limit exceeded',
  [V3_RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE]:
    'V3 reconstruction suite is unsupported',
});

export class V3ReconstructionError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 reconstruction error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3ReconstructionError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3ReconstructionError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(V3_RECONSTRUCTION_ERROR_CODES.CANCELLED);
}

function sameReference(left, right, objectType) {
  try {
    return left?.objectType === objectType
      && right?.objectType === objectType
      && compareV3TypedReferences(left, right);
  } catch {
    fail(V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
}

function mapError(error) {
  if (error instanceof V3ReconstructionError) throw error;
  if (error instanceof V3QencError) {
    if (error.code === V3_QENC_ERROR_CODES.CANCELLED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === V3_QENC_ERROR_CODES.RESOURCE_LIMIT) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error.code === V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    fail(V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
  if (error instanceof V3SlotError) {
    if (error.code === V3_SLOT_ERROR_CODES.CANCELLED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === V3_SLOT_ERROR_CODES.FORMAT_INVALID) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
    }
    if (error.code === V3_SLOT_ERROR_CODES.POLICY_INELIGIBLE) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE);
    }
    if (error.code === V3_SLOT_ERROR_CODES.RESOURCE_LIMIT) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error.code === V3_SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED
      || error.code === V3_SLOT_ERROR_CODES.CONFLICTING_DEK) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED);
    }
    if (error.code === V3_SLOT_ERROR_CODES.UNSUPPORTED_SUITE) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    if (error.code === V3_SLOT_ERROR_CODES.SLOT_NOT_OPENED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.RECONSTRUCTION_FAILED);
    }
    fail(V3_RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
  }
  if (error instanceof V3PayloadError) {
    if (error.code === V3_PAYLOAD_ERROR_CODES.CANCELLED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.CANCELLED);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.FORMAT_INVALID) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.AUTHENTICATION_FAILED);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.REPRESENTATION_INVALID);
    }
    if (error.code === V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT) {
      fail(V3_RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT);
    }
    fail(V3_RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
  }
  fail(V3_RECONSTRUCTION_ERROR_CODES.OPERATION_FAILED);
}

export async function withExploratoryV3ReconstructedPlaintext({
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
    fail(V3_RECONSTRUCTION_ERROR_CODES.FORMAT_INVALID);
  }
  try {
    const parsedEnvelope = readExploratoryV3EnvelopeFrame({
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
      fail(V3_RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED);
    }
    checkCancelled(signal);
    return await withExploratoryV3AuthenticatedDek({
      authorizeSecretWork,
      candidates,
      consume: async (dek) => withExploratoryV3AuthenticatedPayload({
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
