import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { fromHex } from '../../src/core/crypto/bytes.js';
import {
  QSIG_ERROR_CODES,
  QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
  encodeQsigVector,
  inspectQsig,
  verifyQsig,
  verifyMatchedQsigResponse,
} from '../../src/core/crypto/auth/qsig.js';
import {
  deriveSlhDsaSha2_256sPublicKeyReference,
  encodeSlhDsaSha2_256sSpki,
  parseSlhDsaSha2_256sSpki,
} from '../../src/core/crypto/auth/slh-dsa-sha2-256s-key.js';
import { createNodeNativeDigestProvider } from '../../src/core/crypto/providers/node-native.js';
import { buildNodeSymmetricPlan } from '../../src/core/crypto/providers/node-plan.js';
import {
  createNodeNativeSlhDsaSha2_256sVerificationProvider,
} from '../../src/core/crypto/providers/node-native-slh-dsa.js';

let vector;
let digestProvider;

before(async () => {
  vector = JSON.parse(await readFile('docs/schema/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json'));
  const resolved = await buildNodeSymmetricPlan({ cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto });
  assert.equal(resolved.plan.status, 'resolved-disabled');
  assert.equal(resolved.capabilityObservations.flatMap(({ operationResults }) => operationResults)
    .some(({ operationId }) => /^(ml-kem|ml-dsa|slh-dsa)-/u.test(operationId)), false);
  digestProvider = createNodeNativeDigestProvider({ cryptoModule: crypto, resolved });
});

const expected = (name) => fromHex(vector.expected[name]);
const slhOnlyVerifier = () => createNodeNativeSlhDsaSha2_256sVerificationProvider({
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
  const inspected = inspectQsig({ bytes: carrier, digestProvider });
  assert.equal(inspected.suiteCode, QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE);
  assert.equal(inspected.signatureSuite, 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1');
  assert.equal(inspected.signatureBytes.length, 29_792);
  assert.equal(inspected.embeddedPublicKeyBytes.length, 64);
  assert.deepEqual(inspected.embeddedKeyReference, vector.expected.signerKeyRef);
  assert.deepEqual(deriveSlhDsaSha2_256sPublicKeyReference({
    digestProvider, publicKeyBytes: expected('publicKeyHex'),
  }).reference, vector.expected.signerKeyRef);
  assert.deepEqual(parseSlhDsaSha2_256sSpki(
    encodeSlhDsaSha2_256sSpki(expected('publicKeyHex')),
  ), expected('publicKeyHex'));
  assert.deepEqual(encodeQsigVector({
    suiteCode: QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: expected('signatureHex'),
    embeddedPublicKeyBytes: expected('publicKeyHex'),
  }), carrier);
  assert.equal(slh_dsa_sha2_256s.verify(
    expected('signatureHex'), expected('signatureInputHex'), expected('publicKeyHex'),
  ), true);
  const verifier = slhOnlyVerifier();
  const report = await verifyQsig({ bytes: carrier, digestProvider, verifier });
  assert.equal(report.signatureMath, 'valid');
  assert.equal(report.algorithmEligibility, 'not-evaluated');
  assert.equal(report.signerTrust, 'not-evaluated');
  assert.equal(report.authorizationDecision, 'not-evaluated');
  assert.equal(report.validSignatureCanAuthorize, false);
  assert.equal(report.productionEligible, false);
  await assert.rejects(
    verifyQsig({
      bytes: carrier,
      digestProvider,
      publicKeyBytes: expected('publicKeyHex').subarray(0, -1),
      verifier,
    }),
    { code: QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH },
  );
});

test('SLH signature substitution fails math; suite and key substitutions fail before math', async () => {
  const verifier = slhOnlyVerifier();
  const signature = expected('signatureHex');
  signature[0] ^= 1;
  const altered = encodeQsigVector({
    suiteCode: QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: signature,
    embeddedPublicKeyBytes: expected('publicKeyHex'),
  });
  const report = await verifyQsig({ bytes: altered, digestProvider, verifier });
  assert.equal(report.signatureMath, 'invalid');
  assert.equal(report.validSignatureCanAuthorize, false);

  const wrongCode = expected('carrierHex');
  new DataView(wrongCode.buffer).setUint16(10, 1, false);
  assert.throws(() => inspectQsig({ bytes: wrongCode, digestProvider }),
    { code: QSIG_ERROR_CODES.FORMAT_INVALID });
  const wrongKey = expected('publicKeyHex');
  wrongKey[0] ^= 1;
  const wrongKeyCarrier = encodeQsigVector({
    suiteCode: QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    signatureInputBytes: expected('signatureInputHex'),
    signatureBytes: expected('signatureHex'),
    embeddedPublicKeyBytes: wrongKey,
  });
  assert.throws(() => inspectQsig({ bytes: wrongKeyCarrier, digestProvider }),
    { code: QSIG_ERROR_CODES.KEY_REFERENCE_MISMATCH });
});

test('SLH response matching runs before verifier and does not authorize', async () => {
  let called = false;
  const outstanding = expected('signatureInputHex');
  outstanding[outstanding.length - 2] ^= 1;
  await assert.rejects(verifyMatchedQsigResponse({
    bytes: expected('carrierHex'), digestProvider, outstandingSignatureInputBytes: outstanding,
    verifier: { offline: true, networkKeyDiscovery: false, verify: async () => { called = true; return true; } },
  }), { code: QSIG_ERROR_CODES.REQUEST_RESPONSE_MISMATCH });
  assert.equal(called, false);
});
