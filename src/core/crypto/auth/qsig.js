import { admitSuite } from '../suite-registry.js';
import { concatBytes, timingSafeEqual } from '../bytes.js';
import { compareTypedReferences, createTypedReference, digestHashFrame, DIGEST_PURPOSES } from '../digest-profile.js';
import { readSignatureInput, COMPOSITE_SIGNATURE_SUITE_ID } from '../archive-objects/signature-input.js';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_SUITE_ID,
  deriveMlDsa87PublicKeyReference,
  validateMlDsa87RawPublicKey,
} from './ml-dsa-87-key.js';
import {
  SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES,
  SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
  deriveSlhDsaSha2_256sPublicKeyReference,
  validateSlhDsaSha2_256sRawPublicKey,
} from './slh-dsa-sha2-256s-key.js';

export const QSIG_MAGIC = Object.freeze([0x51, 0x56, 0x53, 0x47]); // QVSG
export const QSIG_WRAPPER_VERSION = 1;
export const QSIG_FORMAT_GENERATION = 3;
export const QSIG_SUITE_CODE_ML_DSA_87_PURE = 1;
export const QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE = 2;
export const QSIG_HEADER_BYTES = 24;
export const QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES = 16_384;
export const QSIG_ML_DSA_87_SIGNATURE_BYTES = 4_627;
export const QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES = 29_792;
export const QSIG_MAXIMUM_BYTES = QSIG_HEADER_BYTES
  + QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES
  + QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES
  + SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES;
export const QSIG_NATIVE_CONTEXT = Object.freeze([]);

const SUITES = Object.freeze({
  [QSIG_SUITE_CODE_ML_DSA_87_PURE]: Object.freeze({
    id: ML_DSA_87_SIGNATURE_SUITE_ID,
    publicKeyBytes: ML_DSA_87_PUBLIC_KEY_BYTES,
    signatureBytes: QSIG_ML_DSA_87_SIGNATURE_BYTES,
    validatePublicKey: validateMlDsa87RawPublicKey,
    derivePublicKeyReference: deriveMlDsa87PublicKeyReference,
  }),
  [QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE]: Object.freeze({
    id: SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
    publicKeyBytes: SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES,
    signatureBytes: QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES,
    validatePublicKey: validateSlhDsaSha2_256sRawPublicKey,
    derivePublicKeyReference: deriveSlhDsaSha2_256sPublicKeyReference,
  }),
});

const COMPOSITE_PUBLIC_KEY_BYTES = ML_DSA_87_PUBLIC_KEY_BYTES + SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES;
const COMPOSITE_SIGNATURE_BYTES = QSIG_ML_DSA_87_SIGNATURE_BYTES + QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES;
const COMPOSITE_MAXIMUM = QSIG_HEADER_BYTES + QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES
  + COMPOSITE_SIGNATURE_BYTES + COMPOSITE_PUBLIC_KEY_BYTES;

function compositePublicKey(value) {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
    || value.buffer.resizable || value.byteLength !== COMPOSITE_PUBLIC_KEY_BYTES) fail(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
  return Uint8Array.from(value);
}

export function compositeSignerReferences({ publicKeyBytes, digestProvider }) {
  const raw = compositePublicKey(publicKeyBytes);
  const purpose = DIGEST_PURPOSES.publicKeyRef;
  const fields = ['QV-KEY-OBJECT-GENERATION-1', COMPOSITE_SIGNATURE_SUITE_ID, 'ML-DSA-87-SLH-DSA-SHA2-256s-RAW-PK-v1', raw]
    .map((value, i) => ({ id: i + 1, type: i === 3 ? 'OCTETS' : 'ASCII_ID', value }));
  const digest = digestHashFrame({ digestProvider, purpose, fields });
  return { reference: createTypedReference({ purpose, digest }), componentRefs: [
    SUITES[1].derivePublicKeyReference({ digestProvider, publicKeyBytes: raw.subarray(0, ML_DSA_87_PUBLIC_KEY_BYTES) }).reference,
    SUITES[2].derivePublicKeyReference({ digestProvider, publicKeyBytes: raw.subarray(ML_DSA_87_PUBLIC_KEY_BYTES) }).reference,
  ] };
}

const COMPOSITE = Object.freeze({ id: COMPOSITE_SIGNATURE_SUITE_ID, signatureBytes: COMPOSITE_SIGNATURE_BYTES,
  publicKeyBytes: COMPOSITE_PUBLIC_KEY_BYTES, validatePublicKey: compositePublicKey, derivePublicKeyReference: compositeSignerReferences });

function selectedSuite(code, selector) {
  if (admitSuite('signature', code, 'verify', selector)) return undefined;
  if (selector === null) return SUITES[code];
  if (selector === SUITES[1].id && code === 1) return SUITES[1];
  if (selector === COMPOSITE.id && code === 3) return COMPOSITE;
  return undefined;
}

function matchKeyReferences(derived, input) {
  if (!compareTypedReferences(derived.reference, input.signerKeyRef)
    || (derived.componentRefs && !derived.componentRefs.every((ref, i) => compareTypedReferences(ref, input.componentSignerKeyRefs[i])))) {
    fail(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
  }
}

const FLAGS = Object.freeze({ EMBEDDED_RAW_PUBLIC_KEY: 1 });
const KNOWN_FLAGS = FLAGS.EMBEDDED_RAW_PUBLIC_KEY;

export const QSIG_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'format-invalid',
  KEY_REFERENCE_MISMATCH: 'key-reference-mismatch',
  PURPOSE_CONTEXT_INVALID: 'purpose-context-invalid',
  REQUEST_RESPONSE_MISMATCH: 'request-response-mismatch',
  RESOURCE_LIMIT: 'resource-limit',
  UNSUPPORTED_GENERATION: 'unsupported-generation',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [QSIG_ERROR_CODES.FORMAT_INVALID]: 'V3 QSIG format is invalid',
  [QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH]: 'V3 QSIG public-key reference does not match',
  [QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID]: 'V3 QSIG purpose or authorization context is invalid',
  [QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH]: 'V3 QSIG response does not match the outstanding request',
  [QSIG_ERROR_CODES.RESOURCE_LIMIT]: 'V3 QSIG resource limit exceeded',
  [QSIG_ERROR_CODES.UNSUPPORTED_GENERATION]: 'V3 QSIG generation is unsupported',
  [QSIG_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 QSIG suite is unsupported',
});

export class QsigError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 QSIG error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'QsigError';
    this.code = code;
  }
}

function fail(code) {
  throw new QsigError(code);
}

function snapshotCarrier(value, maximum) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)) {
    fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  if (value.byteLength > maximum) fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
  if (value.byteLength < QSIG_HEADER_BYTES) fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  return Uint8Array.from(value);
}

function readHeader(bytes, selector, maximum) {
  if (!timingSafeEqual(bytes.subarray(0, QSIG_MAGIC.length), new Uint8Array(QSIG_MAGIC))) {
    fail(QSIG_ERROR_CODES.UNSUPPORTED_GENERATION);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, QSIG_HEADER_BYTES);
  const wrapperVersion = view.getUint16(4, false);
  const formatGeneration = view.getUint16(6, false);
  if (wrapperVersion !== QSIG_WRAPPER_VERSION
    || formatGeneration !== QSIG_FORMAT_GENERATION) {
    fail(QSIG_ERROR_CODES.UNSUPPORTED_GENERATION);
  }
  const flags = view.getUint16(8, false);
  if ((flags & ~KNOWN_FLAGS) !== 0) fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  const suiteCode = view.getUint16(10, false);
  const suite = selectedSuite(suiteCode, selector);
  if (!suite) fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  const signatureInputLength = view.getUint32(12, false);
  const signatureLength = view.getUint32(16, false);
  const publicKeyLength = view.getUint32(20, false);
  const embeddedPublicKey = (flags & FLAGS.EMBEDDED_RAW_PUBLIC_KEY) !== 0;
  if (signatureInputLength < 1
    || signatureInputLength > QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (signatureLength !== suite.signatureBytes) {
    fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  if ((embeddedPublicKey && publicKeyLength !== suite.publicKeyBytes)
    || (!embeddedPublicKey && publicKeyLength !== 0)) {
    fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  const expectedLength = QSIG_HEADER_BYTES
    + signatureInputLength
    + signatureLength
    + publicKeyLength;
  if (!Number.isSafeInteger(expectedLength)
    || expectedLength > maximum) {
    fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength !== expectedLength) fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({
    embeddedPublicKey,
    flags,
    formatGeneration,
    publicKeyLength,
    signatureInputLength,
    signatureLength,
    suite,
    suiteCode,
    wrapperVersion,
  });
}

function sections(bytes, header) {
  let offset = QSIG_HEADER_BYTES;
  const signatureInputBytes = Uint8Array.from(bytes.subarray(
    offset,
    offset + header.signatureInputLength,
  ));
  offset += header.signatureInputLength;
  const signatureBytes = Uint8Array.from(bytes.subarray(offset, offset + header.signatureLength));
  offset += header.signatureLength;
  const embeddedPublicKeyBytes = header.embeddedPublicKey
    ? Uint8Array.from(bytes.subarray(offset, offset + header.publicKeyLength))
    : null;
  return { embeddedPublicKeyBytes, signatureBytes, signatureInputBytes };
}

export function inspectQsig({ bytes, digestProvider, candidateSuiteId = null }) {
  const maximum = candidateSuiteId === COMPOSITE.id ? COMPOSITE_MAXIMUM : QSIG_MAXIMUM_BYTES;
  const carrier = snapshotCarrier(bytes, maximum);
  const header = readHeader(carrier, candidateSuiteId, maximum);
  const parsedSections = sections(carrier, header);
  let signatureInput;
  try {
    signatureInput = readSignatureInput({
      bytes: parsedSections.signatureInputBytes, candidateSuiteId,
      digestProvider,
    });
  } catch (error) {
    if (error?.code === 'archive-object-resource-limit') {
      fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error?.code === 'archive-object-suite-unsupported') {
      fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    fail(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  }
  if (signatureInput.value.signatureSuite !== header.suite.id) {
    fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  let embeddedKeyReference = null;
  if (parsedSections.embeddedPublicKeyBytes !== null) {
    const derived = header.suite.derivePublicKeyReference({
      digestProvider,
      publicKeyBytes: parsedSections.embeddedPublicKeyBytes,
    });
    embeddedKeyReference = derived.reference;
    matchKeyReferences(derived, signatureInput.value);
  }
  const carrierSnapshot = Uint8Array.from(carrier);
  const inputSnapshot = Uint8Array.from(parsedSections.signatureInputBytes);
  const signatureSnapshot = Uint8Array.from(parsedSections.signatureBytes);
  const keySnapshot = parsedSections.embeddedPublicKeyBytes === null
    ? null
    : Uint8Array.from(parsedSections.embeddedPublicKeyBytes);
  return Object.freeze({
    authorization: signatureInput.authorization,
    conformingBytesEnabled: false,
    contextMode: signatureInput.contextMode,
    embeddedKeyReference,
    get embeddedPublicKeyBytes() { return keySnapshot === null ? null : Uint8Array.from(keySnapshot); },
    flags: header.flags,
    formatGeneration: header.formatGeneration,
    get carrierBytes() { return Uint8Array.from(carrierSnapshot); },
    productionEligible: false,
    purposeEligibility: signatureInput.purposeEligibility,
    releaseEligible: false,
    signatureInput,
    get signatureInputBytes() { return Uint8Array.from(inputSnapshot); },
    signatureMath: 'not-evaluated',
    get signatureBytes() { return Uint8Array.from(signatureSnapshot); },
    signatureSuite: header.suite.id,
    status: 'exploratory-disabled',
    suiteAccepted: false,
    suiteCode: header.suiteCode,
    wrapperVersion: header.wrapperVersion,
  });
}

function snapshotOutstandingSignatureInput(value) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)) {
    fail(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  }
  if (value.byteLength > QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (value.byteLength < 1) fail(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  return Uint8Array.from(value);
}

function equalPublicKeys(left, right) {
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
}

export async function verifyQsig({
  bytes,
  digestProvider,
  publicKeyBytes = null,
  verifier, candidateSuiteId = null,
}) {
  const inspected = inspectQsig({ bytes, digestProvider, candidateSuiteId });
  if (!verifier || typeof verifier !== 'object' || typeof verifier.verify !== 'function'
    || verifier.offline !== true || verifier.networkKeyDiscovery !== false) {
    fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  let verificationKey;
  if (publicKeyBytes === null) {
    if (inspected.embeddedPublicKeyBytes === null) {
      fail(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
    }
    verificationKey = inspected.embeddedPublicKeyBytes;
  } else {
    try {
      verificationKey = selectedSuite(inspected.suiteCode, candidateSuiteId).validatePublicKey(publicKeyBytes);
    } catch {
      fail(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
    }
    if (inspected.embeddedPublicKeyBytes !== null
      && !equalPublicKeys(verificationKey, inspected.embeddedPublicKeyBytes)) {
      fail(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
    }
  }
  const derived = selectedSuite(inspected.suiteCode, candidateSuiteId).derivePublicKeyReference({
    digestProvider,
    publicKeyBytes: verificationKey,
  });
  matchKeyReferences(derived, inspected.signatureInput.value);
  let verified;
  try {
    const input = inspected.signatureInputBytes;
    const signature = inspected.signatureBytes;
    const requests = inspected.suiteCode === 3 ? [
      [SUITES[1].id, verificationKey.subarray(0, ML_DSA_87_PUBLIC_KEY_BYTES), signature.subarray(0, QSIG_ML_DSA_87_SIGNATURE_BYTES)],
      [SUITES[2].id, verificationKey.subarray(ML_DSA_87_PUBLIC_KEY_BYTES), signature.subarray(QSIG_ML_DSA_87_SIGNATURE_BYTES)],
    ] : [[inspected.signatureSuite, verificationKey, signature]];
    const results = await Promise.allSettled(requests.map(async ([suiteId, key, sig]) => verifier.verify({
      context: new Uint8Array(), message: input.slice(), publicKey: Uint8Array.from(key), signature: Uint8Array.from(sig), suiteId,
    })));
    if (results.some(r => r.status === 'rejected')) fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
    verified = results.every(r => r.value === true);
  } catch {
    fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  const signatureMath = verified === true ? 'valid' : 'invalid';
  return Object.freeze({
    authorization: inspected.authorization,
    authorizationDecision: 'not-evaluated',
    algorithmEligibility: 'not-evaluated',
    conformingBytesEnabled: false,
    evidenceTime: 'not-evaluated',
    mathematicalInspectionPerformed: true,
    operationallyEnabled: false,
    productionEligible: false,
    purposeEligibility: inspected.purposeEligibility,
    releaseEligible: false,
    signatureMath,
    signerIdentity: 'unanchored',
    signerTrust: 'not-evaluated',
    status: 'exploratory-disabled',
    valid: signatureMath === 'valid',
    validSignatureCanAuthorize: false,
    verifierId: typeof verifier.id === 'string' ? verifier.id : 'unidentified-offline-verifier',
  });
}

export async function verifyMatchedQsigResponse({
  bytes,
  digestProvider,
  outstandingSignatureInputBytes,
  publicKeyBytes = null,
  verifier,
}) {
  const outstanding = snapshotOutstandingSignatureInput(outstandingSignatureInputBytes);
  const inspected = inspectQsig({ bytes, digestProvider });
  if (outstanding.byteLength !== inspected.signatureInputBytes.byteLength
    || !timingSafeEqual(outstanding, inspected.signatureInputBytes)) {
    fail(QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH);
  }
  const verification = await verifyQsig({
    bytes: inspected.carrierBytes,
    digestProvider,
    publicKeyBytes,
    verifier,
  });
  return Object.freeze({
    ...verification,
    importOperationallyEnabled: false,
    requestMatched: true,
    requestMatchingReference: inspected.signatureInput.digestReference,
    signatureInputBytesSignedExactly: true,
    transportMatchingDigestSignedInstead: false,
  });
}

export function encodeQsigVector({
  embeddedPublicKeyBytes = null,
  signatureBytes,
  signatureInputBytes,
  suiteCode = QSIG_SUITE_CODE_ML_DSA_87_PURE, candidateSuiteId = null,
}) {
  const suite = selectedSuite(suiteCode, candidateSuiteId);
  if (!suite) fail(QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  if (!(signatureInputBytes instanceof Uint8Array)
    || signatureInputBytes.byteLength < 1
    || signatureInputBytes.byteLength > QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!(signatureBytes instanceof Uint8Array)
    || signatureBytes.byteLength !== suite.signatureBytes) {
    fail(QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  const publicKey = embeddedPublicKeyBytes === null
    ? null
    : suite.validatePublicKey(embeddedPublicKeyBytes);
  const header = new Uint8Array(QSIG_HEADER_BYTES);
  header.set(QSIG_MAGIC, 0);
  const view = new DataView(header.buffer);
  view.setUint16(4, QSIG_WRAPPER_VERSION, false);
  view.setUint16(6, QSIG_FORMAT_GENERATION, false);
  view.setUint16(8, publicKey === null ? 0 : FLAGS.EMBEDDED_RAW_PUBLIC_KEY, false);
  view.setUint16(10, suiteCode, false);
  view.setUint32(12, signatureInputBytes.byteLength, false);
  view.setUint32(16, signatureBytes.byteLength, false);
  view.setUint32(20, publicKey?.byteLength ?? 0, false);
  return concatBytes([
    header,
    Uint8Array.from(signatureInputBytes),
    Uint8Array.from(signatureBytes),
    ...(publicKey === null ? [] : [publicKey]),
  ]);
}
