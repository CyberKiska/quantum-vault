import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  QSIG_ERROR_CODES,
  QSIG_FORMAT_GENERATION,
  QSIG_HEADER_BYTES,
  QSIG_MAGIC,
  QSIG_MAXIMUM_BYTES,
  QSIG_ML_DSA_87_SIGNATURE_BYTES,
  QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES,
  QSIG_SUITE_CODE_ML_DSA_87_PURE,
  QSIG_WRAPPER_VERSION,
  QsigError,
  encodeQsigVector,
  inspectQsig,
  verifyMatchedQsigResponse,
  verifyQsig,
} from '../../src/core/crypto/auth/qsig.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';
import {
  NODE_ML_DSA_EXACT_RUNTIME,
  createNodeNativeMlDsa87VerificationProvider,
} from '../../src/core/crypto/providers/node-native-ml-dsa.js';

const VECTOR_PATH = 'docs/schema/corpus/v3/vectors/qsig/ml-dsa-87-node-24.20.0.json';
const PROFILE_PATH = 'docs/schema/v3/auth/qsig-profile.json';

let digestProvider;
let profile;
let vector;
const exactMlDsaRuntime = process.version === NODE_ML_DSA_EXACT_RUNTIME;

function verificationProviderForNonMathBoundaryTests() {
  if (exactMlDsaRuntime) {
    return createNodeNativeMlDsa87VerificationProvider({ cryptoModule: nodeCrypto });
  }
  return Object.freeze({
    id: 'test-only-nonmath-qsig-boundary',
    networkKeyDiscovery: false,
    offline: true,
    status: 'test-only',
    verify: async () => true,
  });
}

before(async () => {
  [profile, vector] = await Promise.all([
    readFile(PROFILE_PATH, 'utf8').then(JSON.parse),
    readFile(VECTOR_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
});

function bytes(name) {
  return fromHex(vector.expected[name]);
}

function assertQsigError(code) {
  return (error) => error instanceof QsigError
    && error.code === code
    && !error.message.includes(vector.expected.signerKeyRef.digestValue);
}

function mutateCarrier(mutator) {
  const candidate = Buffer.from(bytes('carrierHex'));
  mutator(candidate, new DataView(candidate.buffer, candidate.byteOffset, candidate.byteLength));
  return candidate;
}

test('public QSIG profile exactly freezes the exploratory-disabled wire and suite contract', () => {
  assert.equal(profile.status, 'proposed-disabled');
  assert.deepEqual(profile.carrier, {
    bodyOrder: ['exactCanonicalSignatureInput', 'exactRawSignature', 'optionalExactRawPublicKey'],
    byteOrder: 'big-endian',
    carrierMaximumBytes: QSIG_MAXIMUM_BYTES,
    fields: [
      { bytes: 4, encoding: 'fixed-octets', name: 'magic', offset: 0 },
      { bytes: 2, encoding: 'u16be', name: 'wrapperVersion', offset: 4 },
      { bytes: 2, encoding: 'u16be', name: 'formatGeneration', offset: 6 },
      { bytes: 2, encoding: 'u16be', name: 'flags', offset: 8 },
      { bytes: 2, encoding: 'u16be', name: 'signatureSuiteCode', offset: 10 },
      { bytes: 4, encoding: 'u32be', name: 'signatureInputLength', offset: 12 },
      { bytes: 4, encoding: 'u32be', name: 'signatureLength', offset: 16 },
      { bytes: 4, encoding: 'u32be', name: 'publicKeyLength', offset: 20 },
    ],
    flags: [{ bit: 0, id: 'embedded-raw-public-key', requiredPublicKeyBytes: 'exact-suite-public-key-length' }],
    formatGeneration: QSIG_FORMAT_GENERATION,
    headerBytes: QSIG_HEADER_BYTES,
    magicAscii: 'QVSG',
    magicHex: Buffer.from(QSIG_MAGIC).toString('hex'),
    signatureInputMaximumBytes: QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES,
    trailingBytesAllowed: false,
    unknownFlagsAllowed: false,
    wrapperVersion: QSIG_WRAPPER_VERSION,
  });
  assert.equal(profile.suites[0].code, QSIG_SUITE_CODE_ML_DSA_87_PURE);
  assert.equal(profile.suites[0].mode, 'Pure-ML-DSA');
  assert.equal(profile.suites[0].nativeContextHex, '');
  assert.equal(profile.suites[0].signatureBytes, QSIG_ML_DSA_87_SIGNATURE_BYTES);
  assert.equal(profile.suites[0].productionSigningRandomization, 'required-provider-owned-randomness');
  assert.equal(profile.suites[1].code, 2);
  assert.equal(profile.suites[1].signatureBytes, 29_792);
  assert.deepEqual(profile.responseImport, {
    comparison: 'length-then-timing-safe-byte-equality',
    matchingDigestRole: 'nonsigned-transport-correlation-only',
    matchingDigestSignedInstead: false,
    matchingPrecedesSignatureMathematics: true,
    mismatchError: QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH,
    networkKeyDiscovery: false,
    operationallyEnabled: false,
    outstandingRequestInput: 'exact-canonical-signature-input-bytes',
  });
  assert.equal(profile.claims.conformingV3Bytes, false);
  assert.equal(profile.claims.productionEnabled, false);
});

test('Node 24/OpenSSL golden producer carrier parses and reproduces all public fixity values', () => {
  const carrier = bytes('carrierHex');
  const inspected = inspectQsig({ bytes: carrier, digestProvider });
  assert.equal(toHex(inspected.signatureInputBytes), vector.expected.signatureInputHex);
  assert.equal(toHex(inspected.signatureBytes), vector.expected.signatureHex);
  assert.equal(toHex(inspected.embeddedPublicKeyBytes), vector.expected.publicKeyHex);
  assert.deepEqual(inspected.embeddedKeyReference, vector.expected.signerKeyRef);
  assert.equal(inspected.purposeEligibility, 'proposed-disabled');
  assert.equal(inspected.contextMode, 'local-rostered');
  assert.equal(inspected.signatureMath, 'not-evaluated');
  assert.equal(inspected.conformingBytesEnabled, false);
  assert.equal(inspected.productionEligible, false);
  assert.equal(nodeCrypto.createHash('sha3-512').update(carrier).digest('hex'), vector.expected.carrierSha3_512);
  assert.equal(nodeCrypto.createHash('sha3-512').update(inspected.signatureInputBytes).digest('hex'), vector.expected.signatureInputSha3_512);
  assert.equal(nodeCrypto.createHash('sha3-512').update(inspected.signatureBytes).digest('hex'), vector.expected.signatureSha3_512);
  assert.deepEqual(encodeQsigVector({
    embeddedPublicKeyBytes: inspected.embeddedPublicKeyBytes,
    signatureBytes: inspected.signatureBytes,
    signatureInputBytes: inspected.signatureInputBytes,
  }), carrier);
});

test('Node 26 native FIPS 204 verification checks exact canonical bytes with empty native context', {
  skip: exactMlDsaRuntime ? false : `requires ${NODE_ML_DSA_EXACT_RUNTIME}`,
}, async () => {
  const verifier = createNodeNativeMlDsa87VerificationProvider({ cryptoModule: nodeCrypto });
  const report = await verifyQsig({
    bytes: bytes('carrierHex'),
    digestProvider,
    verifier,
  });
  assert.deepEqual(report, {
    authorization: 'not-applicable',
    authorizationDecision: 'not-evaluated',
    algorithmEligibility: 'not-evaluated',
    conformingBytesEnabled: false,
    evidenceTime: 'not-evaluated',
    mathematicalInspectionPerformed: true,
    operationallyEnabled: false,
    productionEligible: false,
    purposeEligibility: 'proposed-disabled',
    releaseEligible: false,
    signatureMath: 'valid',
    signerIdentity: 'unanchored',
    signerTrust: 'not-evaluated',
    status: 'exploratory-disabled',
    valid: true,
    validSignatureCanAuthorize: false,
    verifierId: 'node-native-26.14.0-ml-dsa-87-pure-empty-context',
  });
});

test('external response import matches the exact outstanding canonical request before mathematics', async () => {
  const verifier = verificationProviderForNonMathBoundaryTests();
  const report = await verifyMatchedQsigResponse({
    bytes: bytes('carrierHex'),
    digestProvider,
    outstandingSignatureInputBytes: bytes('signatureInputHex'),
    verifier,
  });
  assert.equal(report.requestMatched, true);
  assert.deepEqual(report.requestMatchingReference, vector.expected.requestMatchingReference);
  assert.equal(report.signatureInputBytesSignedExactly, true);
  assert.equal(report.transportMatchingDigestSignedInstead, false);
  assert.equal(report.signatureMath, 'valid');
  assert.equal(report.importOperationallyEnabled, false);
  assert.equal(report.validSignatureCanAuthorize, false);

  const otherRequest = structuredClone(vector.signatureInput);
  otherRequest.target.digestValue = `0${otherRequest.target.digestValue.slice(1)}`;
  let verifierCalled = false;
  await assert.rejects(
    verifyMatchedQsigResponse({
      bytes: bytes('carrierHex'),
      digestProvider,
      outstandingSignatureInputBytes: canonicalizeJsonToBytes(otherRequest),
      verifier: {
        id: 'must-not-run-on-unmatched-response',
        networkKeyDiscovery: false,
        offline: true,
        verify: async () => { verifierCalled = true; return true; },
      },
    }),
    assertQsigError(QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH),
  );
  assert.equal(verifierCalled, false);
});

test('signature mathematics fails on message or signature substitution without becoming authorization', {
  skip: exactMlDsaRuntime ? false : `requires ${NODE_ML_DSA_EXACT_RUNTIME}`,
}, async () => {
  const verifier = createNodeNativeMlDsa87VerificationProvider({ cryptoModule: nodeCrypto });
  const signature = bytes('signatureHex');
  signature[0] ^= 1;
  const badSignatureCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: signature,
    signatureInputBytes: bytes('signatureInputHex'),
  });
  const invalid = await verifyQsig({
    bytes: badSignatureCarrier,
    digestProvider,
    verifier,
  });
  assert.equal(invalid.signatureMath, 'invalid');
  assert.equal(invalid.valid, false);
  assert.equal(invalid.validSignatureCanAuthorize, false);

  const changedInput = structuredClone(vector.signatureInput);
  changedInput.target.digestValue = `0${changedInput.target.digestValue.slice(1)}`;
  const badMessageCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: canonicalizeJsonToBytes(changedInput),
  });
  const changed = await verifyQsig({
    bytes: badMessageCarrier,
    digestProvider,
    verifier,
  });
  assert.equal(changed.signatureMath, 'invalid');
});

test('local and embedded raw keys must exactly match the signed four-field reference', async () => {
  const verifier = verificationProviderForNonMathBoundaryTests();
  const detached = encodeQsigVector({
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: bytes('signatureInputHex'),
  });
  const local = await verifyQsig({
    bytes: detached,
    digestProvider,
    publicKeyBytes: bytes('publicKeyHex'),
    verifier,
  });
  assert.equal(local.signatureMath, 'valid');
  await assert.rejects(
    verifyQsig({
      bytes: detached,
      digestProvider,
      publicKeyBytes: bytes('publicKeyHex').subarray(0, -1),
      verifier,
    }),
    assertQsigError(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH),
  );
  await assert.rejects(
    verifyQsig({ bytes: detached, digestProvider, verifier }),
    assertQsigError(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH),
  );

  const wrong = bytes('publicKeyHex');
  wrong[0] ^= 1;
  await assert.rejects(
    verifyQsig({
      bytes: bytes('carrierHex'),
      digestProvider,
      publicKeyBytes: wrong,
      verifier,
    }),
    assertQsigError(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH),
  );
  const wrongEmbedded = encodeQsigVector({
    embeddedPublicKeyBytes: wrong,
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: bytes('signatureInputHex'),
  });
  assert.throws(
    () => inspectQsig({ bytes: wrongEmbedded, digestProvider }),
    assertQsigError(QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH),
  );
});

test('carrier framing rejects prototype magic, version, flags, suite, lengths, and trailing bytes', () => {
  const cases = [
    [mutateCarrier((candidate) => candidate.set(Buffer.from('PQSG'), 0)), QSIG_ERROR_CODES.UNSUPPORTED_GENERATION],
    [mutateCarrier((_candidate, view) => view.setUint16(4, 2, false)), QSIG_ERROR_CODES.UNSUPPORTED_GENERATION],
    [mutateCarrier((_candidate, view) => view.setUint16(6, 2, false)), QSIG_ERROR_CODES.UNSUPPORTED_GENERATION],
    [mutateCarrier((_candidate, view) => view.setUint16(8, 0x8001, false)), QSIG_ERROR_CODES.FORMAT_INVALID],
    [mutateCarrier((_candidate, view) => view.setUint16(10, 3, false)), QSIG_ERROR_CODES.UNSUPPORTED_SUITE],
    [mutateCarrier((_candidate, view) => view.setUint32(12, QSIG_SIGNATURE_INPUT_MAXIMUM_BYTES + 1, false)), QSIG_ERROR_CODES.RESOURCE_LIMIT],
    [mutateCarrier((_candidate, view) => view.setUint32(16, QSIG_ML_DSA_87_SIGNATURE_BYTES - 1, false)), QSIG_ERROR_CODES.FORMAT_INVALID],
    [mutateCarrier((_candidate, view) => view.setUint32(20, 0, false)), QSIG_ERROR_CODES.FORMAT_INVALID],
    [Buffer.concat([bytes('carrierHex'), Buffer.of(0)]), QSIG_ERROR_CODES.FORMAT_INVALID],
    [bytes('carrierHex').subarray(0, bytes('carrierHex').byteLength - 1), QSIG_ERROR_CODES.FORMAT_INVALID],
  ];
  for (const [candidate, code] of cases) {
    assert.throws(
      () => inspectQsig({ bytes: candidate, digestProvider }),
      assertQsigError(code),
    );
  }
  assert.throws(
    () => inspectQsig({
      bytes: new Uint8Array(new SharedArrayBuffer(QSIG_HEADER_BYTES)),
      digestProvider,
    }),
    assertQsigError(QSIG_ERROR_CODES.FORMAT_INVALID),
  );
});

test('canonical message and exact purpose row are mandatory; request digest cannot substitute', () => {
  const noncanonical = Buffer.from(JSON.stringify(vector.signatureInput, null, 2));
  const noncanonicalCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: noncanonical,
  });
  assert.throws(
    () => inspectQsig({ bytes: noncanonicalCarrier, digestProvider }),
    assertQsigError(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID),
  );

  const unknownPurpose = structuredClone(vector.signatureInput);
  unknownPurpose.purpose = 'generic-signature';
  const unknownCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: canonicalizeJsonToBytes(unknownPurpose),
  });
  assert.throws(
    () => inspectQsig({ bytes: unknownCarrier, digestProvider }),
    assertQsigError(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID),
  );

  const requestDigestCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: nodeCrypto.createHash('sha3-512').update(bytes('signatureInputHex')).digest(),
  });
  assert.throws(
    () => inspectQsig({ bytes: requestDigestCarrier, digestProvider }),
    assertQsigError(QSIG_ERROR_CODES.PURPOSE_CONTEXT_INVALID),
  );

  const oversizedPurpose = structuredClone(vector.signatureInput);
  oversizedPurpose.purpose = 'a'.repeat(129);
  const oversizedPurposeCarrier = encodeQsigVector({
    embeddedPublicKeyBytes: bytes('publicKeyHex'),
    signatureBytes: bytes('signatureHex'),
    signatureInputBytes: canonicalizeJsonToBytes(oversizedPurpose),
  });
  assert.throws(
    () => inspectQsig({ bytes: oversizedPurposeCarrier, digestProvider }),
    assertQsigError(QSIG_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('verifier seam is explicitly offline and exact-runtime gated', async () => {
  await assert.rejects(
    verifyQsig({
      bytes: bytes('carrierHex'),
      digestProvider,
      verifier: { networkKeyDiscovery: true, offline: false, verify: async () => true },
    }),
    assertQsigError(QSIG_ERROR_CODES.UNSUPPORTED_SUITE),
  );
  assert.throws(
    () => createNodeNativeMlDsa87VerificationProvider({ nodeVersion: 'v26.8.0' }),
    /unavailable/,
  );
});

test('parsed QSIG byte views are defensive copies', () => {
  const inspected = inspectQsig({ bytes: bytes('carrierHex'), digestProvider });
  inspected.carrierBytes.fill(0);
  inspected.signatureInputBytes.fill(0);
  inspected.signatureBytes.fill(0);
  inspected.embeddedPublicKeyBytes.fill(0);
  assert.equal(toHex(inspected.carrierBytes), vector.expected.carrierHex);
  assert.equal(toHex(inspected.signatureInputBytes), vector.expected.signatureInputHex);
  assert.equal(toHex(inspected.signatureBytes), vector.expected.signatureHex);
  assert.equal(toHex(inspected.embeddedPublicKeyBytes), vector.expected.publicKeyHex);
});
