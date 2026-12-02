import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { fromHex } from '../../src/core/crypto/bytes.js';
import {
  V3_QSIG_ERROR_CODES,
  V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
  encodeExploratoryV3QsigVector,
  inspectExploratoryV3Qsig,
  verifyExploratoryV3Qsig,
  verifyMatchedExploratoryV3QsigResponse,
} from '../../src/core/crypto/v3/auth/qsig.js';
import {
  deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  encodeExploratoryV3SlhDsaSha2_256sSpki,
  parseExploratoryV3SlhDsaSha2_256sSpki,
} from '../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import {
  createNodeNativeV3SlhDsaSha2_256sVerificationProvider,
} from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';

let vector;
let digestProvider;

before(async () => {
  vector = JSON.parse(await readFile('docs/schema/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json'));
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto });
  assert.equal(resolved.plan.status, 'resolved-disabled');
  assert.equal(resolved.capabilityObservations.flatMap(({ operationResults }) => operationResults)
    .some(({ operationId }) => /^(ml-kem|ml-dsa|slh-dsa)-/u.test(operationId)), false);
  digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
});

const expected = (name) => fromHex(vector.expected[name]);
const slhOnlyVerifier = () => createNodeNativeV3SlhDsaSha2_256sVerificationProvider({
  cryptoModule: Object.freeze({
    createPublicKey: crypto.createPublicKey,
    verify: (...args) => {
      assert.equal(args[2].key.asymmetricKeyType, 'slh-dsa-sha2-256s');
      return crypto.verify(...args);
    },
  }),
});

test('independent SLH-DSA KAT has exact key identity, wire geometry and cross-provider math', async () => {
  const carrier = expected('carrierHex');
  const inspected = inspectExploratoryV3Qsig({ bytes: carrier, digestProvider });
  assert.equal(inspected.suiteCode, V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE);
  assert.equal(inspected.signatureSuite, 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1');
  assert.equal(inspected.signatureBytes.length, 29_792);
  assert.equal(inspected.embeddedPublicKeyBytes.length, 64);
  assert.deepEqual(inspected.embeddedKeyReference, vector.expected.signerKeyRef);
  assert.deepEqual(deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference({
    digestProvider, publicKeyBytes: expected('publicKeyHex'),
  }).reference, vector.expected.signerKeyRef);
  assert.deepEqual(parseExploratoryV3SlhDsaSha2_256sSpki(
    encodeExploratoryV3SlhDsaSha2_256sSpki(expected('publicKeyHex')),
  ), expected('publicKeyHex'));
  assert.deepEqual(encodeExploratoryV3QsigVector({
    suiteCode: V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: expected('signatureHex'),
    embeddedPublicKeyBytes: expected('publicKeyHex'),
  }), carrier);
  assert.equal(slh_dsa_sha2_256s.verify(
    expected('signatureHex'), expected('signatureInputHex'), expected('publicKeyHex'),
  ), true);
  const verifier = slhOnlyVerifier();
  const report = await verifyExploratoryV3Qsig({ bytes: carrier, digestProvider, verifier });
  assert.equal(report.signatureMath, 'valid');
  assert.equal(report.algorithmEligibility, 'not-evaluated');
  assert.equal(report.signerTrust, 'not-evaluated');
  assert.equal(report.authorizationDecision, 'not-evaluated');
  assert.equal(report.validSignatureCanAuthorize, false);
  assert.equal(report.productionEligible, false);
  await assert.rejects(
    verifyExploratoryV3Qsig({
      bytes: carrier,
      digestProvider,
      publicKeyBytes: expected('publicKeyHex').subarray(0, -1),
      verifier,
    }),
    { code: V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH },
  );
});

test('SLH signature substitution fails math; suite and key substitutions fail before math', async () => {
  const verifier = slhOnlyVerifier();
  const signature = expected('signatureHex');
  signature[0] ^= 1;
  const altered = encodeExploratoryV3QsigVector({
    suiteCode: V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: signature,
    embeddedPublicKeyBytes: expected('publicKeyHex'),
  });
  const report = await verifyExploratoryV3Qsig({ bytes: altered, digestProvider, verifier });
  assert.equal(report.signatureMath, 'invalid');
  assert.equal(report.validSignatureCanAuthorize, false);

  const wrongCode = expected('carrierHex');
  new DataView(wrongCode.buffer).setUint16(10, 1, false);
  assert.throws(() => inspectExploratoryV3Qsig({ bytes: wrongCode, digestProvider }),
    { code: V3_QSIG_ERROR_CODES.FORMAT_INVALID });
  const wrongKey = expected('publicKeyHex');
  wrongKey[0] ^= 1;
  const wrongKeyCarrier = encodeExploratoryV3QsigVector({
    suiteCode: V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: expected('signatureHex'),
    embeddedPublicKeyBytes: wrongKey,
  });
  assert.throws(() => inspectExploratoryV3Qsig({ bytes: wrongKeyCarrier, digestProvider }),
    { code: V3_QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH });
});

test('SLH response matching runs before verifier and does not authorize', async () => {
  let called = false;
  const outstanding = expected('signatureInputHex');
  outstanding[outstanding.length - 2] ^= 1;
  await assert.rejects(verifyMatchedExploratoryV3QsigResponse({
    bytes: expected('carrierHex'), digestProvider, outstandingSignatureInputBytes: outstanding,
    verifier: { offline: true, networkKeyDiscovery: false, verify: async () => { called = true; return true; } },
  }), { code: V3_QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH });
  assert.equal(called, false);
});
