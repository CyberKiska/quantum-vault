import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { encodeExploratoryV3QsigVector, inspectExploratoryV3Qsig, verifyExploratoryV3Qsig } from '../../src/core/crypto/v3/auth/qsig.js';
import { signCandidateCompositeQsig, createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { createNodeNativeV3MlDsa87VerificationProvider } from '../../src/core/crypto/v3/providers/node-native-ml-dsa.js';
import { candidateSuiteId, digest, generate, generateSuite1, suite1Url, syntheticNativeKeys, vectorUrl } from '../experiments/composite-qsig/generate.mjs';

let fixture, digestProvider, parsed;
const selector = () => ({ candidateSuiteId, digestProvider });
const build = (signatureInputBytes, signatureBytes, embeddedPublicKeyBytes) => encodeExploratoryV3QsigVector({
  candidateSuiteId, suiteCode: 3, signatureInputBytes, signatureBytes, embeddedPublicKeyBytes,
});
before(async () => {
  fixture = await readFile(vectorUrl);
  digestProvider = await digest();
  parsed = inspectExploratoryV3Qsig({ bytes: fixture, ...selector() });
});

const audit = (bytes, calls, fault = false) => {
  const ml = createNodeNativeV3MlDsa87VerificationProvider({ cryptoModule: crypto });
  const slh = createNodeNativeV3SlhDsaSha2_256sVerificationProvider({ cryptoModule: crypto });
  return verifyExploratoryV3Qsig({ bytes, ...selector(), verifier: { offline: true, networkKeyDiscovery: false,
    verify(req) { calls.push(req.suiteId); if (fault && calls.length === 1) throw new Error('test fault');
      return req.suiteId === 'ML-DSA-87-FIPS204-PURE-v1' ? ml.verify(req) : slh.verify(req); },
  } });
};

test('Noble and Node independently sign and verify both components', async () => {
  const calls = [];
  assert.equal((await audit(fixture, calls)).valid, true);
  assert.equal(calls.length, 2);
  assert.throws(() => inspectExploratoryV3Qsig({ bytes: fixture, digestProvider }), { code: 'unsupported-suite' });
  const signed = await signCandidateCompositeQsig({ ...selector(), cryptoModule: crypto,
    signatureInputBytes: parsed.signatureInputBytes, privateKeys: syntheticNativeKeys() });
  const p = inspectExploratoryV3Qsig({ bytes: signed, ...selector() });
  const key = p.embeddedPublicKeyBytes, sig = p.signatureBytes, message = p.signatureInputBytes;
  assert.ok(ml_dsa87.verify(sig.subarray(0, 4627), message, key.subarray(0, 2592)));
  assert.ok(slh_dsa_sha2_256s.verify(sig.subarray(4627), message, key.subarray(2592)));
  assert.equal((await audit(signed, [])).validSignatureCanAuthorize, false);
});

test('the independent Rust signer produced a verifiable request for the same synthetic keys', async () => {
  const bytes = await readFile(new URL('../experiments/composite-qsig/rust.qsig', import.meta.url));
  const p = inspectExploratoryV3Qsig({ bytes, ...selector() });
  assert.deepEqual(p.signatureInputBytes, parsed.signatureInputBytes);
  assert.deepEqual(p.embeddedPublicKeyBytes, parsed.embeddedPublicKeyBytes);
  assert.equal((await audit(bytes, [])).valid, true);
  assert.ok(ml_dsa87.verify(p.signatureBytes.subarray(0, 4627), p.signatureInputBytes, p.embeddedPublicKeyBytes.subarray(0, 2592)));
  assert.ok(slh_dsa_sha2_256s.verify(p.signatureBytes.subarray(4627), p.signatureInputBytes, p.embeddedPublicKeyBytes.subarray(2592)));
});

test('removing, relabeling or replacing a component cannot import authority', async () => {
  const input = parsed.signatureInputBytes, sig = parsed.signatureBytes, raw = parsed.embeddedPublicKeyBytes;
  for (const i of [0, 4627, sig.length - 1]) {
    const changed = sig.slice(); changed[i] ^= 1;
    const calls = [];
    assert.equal((await audit(build(input, changed, raw), calls)).valid, false);
    assert.equal(calls.length, 2);
  }
  const faultCalls = [];
  await assert.rejects(audit(fixture, faultCalls, true), { code: 'unsupported-suite' });
  assert.equal(faultCalls.length, 2);
  const cases = [fixture.subarray(0, -1), Buffer.concat([fixture, Buffer.from([0])])];
  for (const code of [1, 2, 4]) {
    const changed = Buffer.from(fixture); changed.writeUInt16BE(code, 10); cases.push(changed);
  }
  for (const [which, size] of [[16, 4627], [16, 29792], [20, 64]]) {
    const changed = Buffer.from(fixture); changed.writeUInt32BE(size, which); cases.push(changed);
  }
  for (const i of [0, 2592]) {
    const changed = raw.slice(); changed[i] ^= 1; cases.push(build(input, sig, changed));
  }
  const mutate = edit => {
    const body = JSON.parse(new TextDecoder().decode(input));
    edit(body);
    cases.push(build(canonicalizeJsonToBytes(body), sig, raw));
  };
  mutate(body => body.componentSignerKeyRefs.reverse());
  mutate(body => delete body.componentSignerKeyRefs);
  mutate(body => body.signerKeyRef = body.componentSignerKeyRefs[0]);
  mutate(body => body.signatureSuite = 'ML-DSA-87-FIPS204-PURE-v1');
  mutate(body => body.purpose = 'archive-state-approval');
  for (const bytes of cases) {
    const calls = [];
    await assert.rejects(audit(bytes, calls));
    assert.deepEqual(calls, []);
  }
  // A stripped component still carries the composite SignatureInput and fails the ordinary reader.
  for (const [suiteCode, componentSig, key] of [[1, sig.subarray(0, 4627), raw.subarray(0, 2592)],
    [2, sig.subarray(4627), raw.subarray(2592)]]) {
    const single = encodeExploratoryV3QsigVector({ suiteCode, signatureInputBytes: input, signatureBytes: componentSig, embeddedPublicKeyBytes: key });
    assert.throws(() => inspectExploratoryV3Qsig({ bytes: single, digestProvider }));
  }
});

test('the suite-1 reshare receipt vector is reproducible and verifies only unchanged', async () => {
  assert.deepEqual(Buffer.from(await generate()), fixture);
  const bytes = await readFile(suite1Url);
  assert.deepEqual(Buffer.from(await generateSuite1()), bytes);
  const suite = 'ML-DSA-87-FIPS204-PURE-v1';
  const ml = createNodeNativeV3MlDsa87VerificationProvider({ cryptoModule: crypto });
  const check = (wire) => verifyExploratoryV3Qsig({ bytes: wire, candidateSuiteId: suite, digestProvider,
    verifier: { offline: true, networkKeyDiscovery: false, verify: (req) => ml.verify(req) } });
  const p = inspectExploratoryV3Qsig({ bytes, candidateSuiteId: suite, digestProvider });
  assert.equal(p.signatureInput.value.continuityRecord.profile, 'QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1');
  assert.equal('componentSignerKeyRefs' in p.signatureInput.value, false);
  assert.equal((await check(bytes)).valid, true);
  const signatureStart = 24 + p.signatureInputBytes.length;
  const flipped = bytes.slice(); flipped[signatureStart] ^= 1;
  assert.equal((await check(flipped)).valid, false);
  assert.throws(() => inspectExploratoryV3Qsig({ bytes, candidateSuiteId, digestProvider }), { code: 'unsupported-suite' });
  const body = JSON.parse(Buffer.from(p.signatureInputBytes).toString());
  body.continuityRecord.successor.threshold = body.continuityRecord.predecessor.threshold;
  body.continuityRecord.successor.capsules = body.continuityRecord.predecessor.capsules;
  const same = encodeExploratoryV3QsigVector({ candidateSuiteId: suite, suiteCode: 1, signatureInputBytes: canonicalizeJsonToBytes(body),
    signatureBytes: p.signatureBytes, embeddedPublicKeyBytes: p.embeddedPublicKeyBytes });
  assert.throws(() => inspectExploratoryV3Qsig({ bytes: same, candidateSuiteId: suite, digestProvider }));
});
