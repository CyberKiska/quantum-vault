import { admitV3Suite } from '../suite-registry.js';
import { concatBytes, timingSafeEqual } from '../../bytes.js';
import { compareV3TypedReferences, createExploratoryV3TypedReference, digestExploratoryV3HashFrame, V3_DIGEST_PURPOSES } from '../digest-profile.js';
import { readExploratoryV3SignatureInput, V3_COMPOSITE_SIGNATURE_SUITE_ID } from '../archive-objects/signature-input.js';
import {
  V3_ML_DSA_87_PUBLIC_KEY_BYTES,
  V3_ML_DSA_87_SIGNATURE_SUITE_ID,
  deriveExploratoryV3MlDsa87PublicKeyReference,
  validateExploratoryV3MlDsa87RawPublicKey,
} from './ml-dsa-87-key.js';
import {
  V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES,
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  validateExploratoryV3SlhDsaSha2_256sRawPublicKey,
} from './slh-dsa-sha2-256s-key.js';

export const V3_QSIG_MAGIC = Object.freeze([0x51, 0x56, 0x53, 0x47]); // QVSG
export const V3_QSIG_WRAPPER_VERSION = 1;
export const V3_QSIG_FORMAT_GENERATION = 3;
export const V3_QSIG_SUITE_CODE_ML_DSA_87_PURE = 1;
export const V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE = 2;
export const V3_QSIG_HEADER_BYTES = 24;
export const V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES = 16_384;
export const V3_QSIG_ML_DSA_87_SIGNATURE_BYTES = 4_627;
export const V3_QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES = 29_792;
export const V3_QSIG_MAXIMUM_BYTES = V3_QSIG_HEADER_BYTES
  + V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES
  + V3_QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES
  + V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES;
export const V3_QSIG_NATIVE_CONTEXT = Object.freeze([]);

const SUITES = Object.freeze({
  [V3_QSIG_SUITE_CODE_ML_DSA_87_PURE]: Object.freeze({
    id: V3_ML_DSA_87_SIGNATURE_SUITE_ID,
    publicKeyBytes: V3_ML_DSA_87_PUBLIC_KEY_BYTES,
    signatureBytes: V3_QSIG_ML_DSA_87_SIGNATURE_BYTES,
    validatePublicKey: validateExploratoryV3MlDsa87RawPublicKey,
    derivePublicKeyReference: deriveExploratoryV3MlDsa87PublicKeyReference,
  }),
  [V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE]: Object.freeze({
    id: V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
    publicKeyBytes: V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES,
    signatureBytes: V3_QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES,
    validatePublicKey: validateExploratoryV3SlhDsaSha2_256sRawPublicKey,
    derivePublicKeyReference: deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  }),
});

const COMPOSITE_PUBLIC_KEY_BYTES = V3_ML_DSA_87_PUBLIC_KEY_BYTES + V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES;
const COMPOSITE_SIGNATURE_BYTES = V3_QSIG_ML_DSA_87_SIGNATURE_BYTES + V3_QSIG_SLH_DSA_SHA2_256S_SIGNATURE_BYTES;
const COMPOSITE_MAXIMUM = V3_QSIG_HEADER_BYTES + V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES
  + COMPOSITE_SIGNATURE_BYTES + COMPOSITE_PUBLIC_KEY_BYTES;

function compositePublicKey(value) {
  if (!(value instanceof Uint8Array) || !(value.buffer instanceof ArrayBuffer)
    || value.buffer.resizable || value.byteLength !== COMPOSITE_PUBLIC_KEY_BYTES) fail(V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
  return Uint8Array.from(value);
}

export function compositeSignerReferences({ publicKeyBytes, digestProvider }) {
  const raw = compositePublicKey(publicKeyBytes);
  const purpose = V3_DIGEST_PURPOSES.publicKeyRef;
  const fields = ['QV-KEY-OBJECT-GENERATION-1', V3_COMPOSITE_SIGNATURE_SUITE_ID, 'ML-DSA-87-SLH-DSA-SHA2-256s-RAW-PK-v1', raw]
    .map((value, i) => ({ id: i + 1, type: i === 3 ? 'OCTETS' : 'ASCII_ID', value }));
  const digest = digestExploratoryV3HashFrame({ digestProvider, purpose, fields });
  return { reference: createExploratoryV3TypedReference({ purpose, digest }), componentRefs: [
    SUITES[1].derivePublicKeyReference({ digestProvider, publicKeyBytes: raw.subarray(0, V3_ML_DSA_87_PUBLIC_KEY_BYTES) }).reference,
    SUITES[2].derivePublicKeyReference({ digestProvider, publicKeyBytes: raw.subarray(V3_ML_DSA_87_PUBLIC_KEY_BYTES) }).reference,
  ] };
}

const COMPOSITE = Object.freeze({ id: V3_COMPOSITE_SIGNATURE_SUITE_ID, signatureBytes: COMPOSITE_SIGNATURE_BYTES,
  publicKeyBytes: COMPOSITE_PUBLIC_KEY_BYTES, validatePublicKey: compositePublicKey, derivePublicKeyReference: compositeSignerReferences });

function selectedSuite(code, selector) {
  if (admitV3Suite('signature', code, 'verify', selector)) return undefined;
  if (selector === null) return SUITES[code];
  if (selector === SUITES[1].id && code === 1) return SUITES[1];
  if (selector === COMPOSITE.id && code === 3) return COMPOSITE;
  return undefined;
}

function matchKeyReferences(derived, input) {
  if (!compareV3TypedReferences(derived.reference, input.signerKeyRef)
    || (derived.componentRefs && !derived.componentRefs.every((ref, i) => compareV3TypedReferences(ref, input.componentSignerKeyRefs[i])))) {
    fail(V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
  }
}

const FLAGS = Object.freeze({ EMBEDDED_RAW_PUBLIC_KEY: 1 });
const KNOWN_FLAGS = FLAGS.EMBEDDED_RAW_PUBLIC_KEY;

export const V3_QSIG_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'format-invalid',
  KEY_REFERENCE_MISMATCH: 'key-reference-mismatch',
  PURPOSE_CONTEXT_INVALID: 'purpose-context-invalid',
  REQUEST_RESPONSE_MISMATCH: 'request-response-mismatch',
  RESOURCE_LIMIT: 'resource-limit',
  UNSUPPORTED_GENERATION: 'unsupported-generation',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_QSIG_ERROR_CODES.FORMAT_INVALID]: 'V3 QSIG format is invalid',
  [V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH]: 'V3 QSIG public-key reference does not match',
  [V3_QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID]: 'V3 QSIG purpose or authorization context is invalid',
  [V3_QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH]: 'V3 QSIG response does not match the outstanding request',
  [V3_QSIG_ERROR_CODES.RESOURCE_LIMIT]: 'V3 QSIG resource limit exceeded',
  [V3_QSIG_ERROR_CODES.UNSUPPORTED_GENERATION]: 'V3 QSIG generation is unsupported',
  [V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 QSIG suite is unsupported',
});

export class V3QsigError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 QSIG error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3QsigError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3QsigError(code);
}

function snapshotCarrier(value, maximum) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)) {
    fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  if (value.byteLength > maximum) fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
  if (value.byteLength < V3_QSIG_HEADER_BYTES) fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  return Uint8Array.from(value);
}

function readHeader(bytes, selector, maximum) {
  if (!timingSafeEqual(bytes.subarray(0, V3_QSIG_MAGIC.length), new Uint8Array(V3_QSIG_MAGIC))) {
    fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_GENERATION);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, V3_QSIG_HEADER_BYTES);
  const wrapperVersion = view.getUint16(4, false);
  const formatGeneration = view.getUint16(6, false);
  if (wrapperVersion !== V3_QSIG_WRAPPER_VERSION
    || formatGeneration !== V3_QSIG_FORMAT_GENERATION) {
    fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_GENERATION);
  }
  const flags = view.getUint16(8, false);
  if ((flags & ~KNOWN_FLAGS) !== 0) fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  const suiteCode = view.getUint16(10, false);
  const suite = selectedSuite(suiteCode, selector);
  if (!suite) fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  const signatureInputLength = view.getUint32(12, false);
  const signatureLength = view.getUint32(16, false);
  const publicKeyLength = view.getUint32(20, false);
  const embeddedPublicKey = (flags & FLAGS.EMBEDDED_RAW_PUBLIC_KEY) !== 0;
  if (signatureInputLength < 1
    || signatureInputLength > V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (signatureLength !== suite.signatureBytes) {
    fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  if ((embeddedPublicKey && publicKeyLength !== suite.publicKeyBytes)
    || (!embeddedPublicKey && publicKeyLength !== 0)) {
    fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  const expectedLength = V3_QSIG_HEADER_BYTES
    + signatureInputLength
    + signatureLength
    + publicKeyLength;
  if (!Number.isSafeInteger(expectedLength)
    || expectedLength > maximum) {
    fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength !== expectedLength) fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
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
  let offset = V3_QSIG_HEADER_BYTES;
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

export function inspectExploratoryV3Qsig({ bytes, digestProvider, candidateSuiteId = null }) {
  const maximum = candidateSuiteId === COMPOSITE.id ? COMPOSITE_MAXIMUM : V3_QSIG_MAXIMUM_BYTES;
  const carrier = snapshotCarrier(bytes, maximum);
  const header = readHeader(carrier, candidateSuiteId, maximum);
  const parsedSections = sections(carrier, header);
  let signatureInput;
  try {
    signatureInput = readExploratoryV3SignatureInput({
      bytes: parsedSections.signatureInputBytes, candidateSuiteId,
      digestProvider,
    });
  } catch (error) {
    if (error?.code === 'archive-object-resource-limit') {
      fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error?.code === 'archive-object-suite-unsupported') {
      fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
    }
    fail(V3_QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  }
  if (signatureInput.value.signatureSuite !== header.suite.id) {
    fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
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
    fail(V3_QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  }
  if (value.byteLength > V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (value.byteLength < 1) fail(V3_QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID);
  return Uint8Array.from(value);
}

function equalPublicKeys(left, right) {
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
}

export async function verifyExploratoryV3Qsig({
  bytes,
  digestProvider,
  publicKeyBytes = null,
  verifier, candidateSuiteId = null,
}) {
  const inspected = inspectExploratoryV3Qsig({ bytes, digestProvider, candidateSuiteId });
  if (!verifier || typeof verifier !== 'object' || typeof verifier.verify !== 'function'
    || verifier.offline !== true || verifier.networkKeyDiscovery !== false) {
    fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  let verificationKey;
  if (publicKeyBytes === null) {
    if (inspected.embeddedPublicKeyBytes === null) {
      fail(V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
    }
    verificationKey = inspected.embeddedPublicKeyBytes;
  } else {
    try {
      verificationKey = selectedSuite(inspected.suiteCode, candidateSuiteId).validatePublicKey(publicKeyBytes);
    } catch {
      fail(V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
    }
    if (inspected.embeddedPublicKeyBytes !== null
      && !equalPublicKeys(verificationKey, inspected.embeddedPublicKeyBytes)) {
      fail(V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH);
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
      [SUITES[1].id, verificationKey.subarray(0, V3_ML_DSA_87_PUBLIC_KEY_BYTES), signature.subarray(0, V3_QSIG_ML_DSA_87_SIGNATURE_BYTES)],
      [SUITES[2].id, verificationKey.subarray(V3_ML_DSA_87_PUBLIC_KEY_BYTES), signature.subarray(V3_QSIG_ML_DSA_87_SIGNATURE_BYTES)],
    ] : [[inspected.signatureSuite, verificationKey, signature]];
    const results = await Promise.allSettled(requests.map(async ([suiteId, key, sig]) => verifier.verify({
      context: new Uint8Array(), message: input.slice(), publicKey: Uint8Array.from(key), signature: Uint8Array.from(sig), suiteId,
    })));
    if (results.some(r => r.status === 'rejected')) fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
    verified = results.every(r => r.value === true);
  } catch {
    fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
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

export async function verifyMatchedExploratoryV3QsigResponse({
  bytes,
  digestProvider,
  outstandingSignatureInputBytes,
  publicKeyBytes = null,
  verifier,
}) {
  const outstanding = snapshotOutstandingSignatureInput(outstandingSignatureInputBytes);
  const inspected = inspectExploratoryV3Qsig({ bytes, digestProvider });
  if (outstanding.byteLength !== inspected.signatureInputBytes.byteLength
    || !timingSafeEqual(outstanding, inspected.signatureInputBytes)) {
    fail(V3_QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH);
  }
  const verification = await verifyExploratoryV3Qsig({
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

export function encodeExploratoryV3QsigVector({
  embeddedPublicKeyBytes = null,
  signatureBytes,
  signatureInputBytes,
  suiteCode = V3_QSIG_SUITE_CODE_ML_DSA_87_PURE, candidateSuiteId = null,
}) {
  const suite = selectedSuite(suiteCode, candidateSuiteId);
  if (!suite) fail(V3_QSIG_ERROR_CODES.UNSUPPORTED_SUITE);
  if (!(signatureInputBytes instanceof Uint8Array)
    || signatureInputBytes.byteLength < 1
    || signatureInputBytes.byteLength > V3_QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES) {
    fail(V3_QSIG_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!(signatureBytes instanceof Uint8Array)
    || signatureBytes.byteLength !== suite.signatureBytes) {
    fail(V3_QSIG_ERROR_CODES.FORMAT_INVALID);
  }
  const publicKey = embeddedPublicKeyBytes === null
    ? null
    : suite.validatePublicKey(embeddedPublicKeyBytes);
  const header = new Uint8Array(V3_QSIG_HEADER_BYTES);
  header.set(V3_QSIG_MAGIC, 0);
  const view = new DataView(header.buffer);
  view.setUint16(4, V3_QSIG_WRAPPER_VERSION, false);
  view.setUint16(6, V3_QSIG_FORMAT_GENERATION, false);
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
