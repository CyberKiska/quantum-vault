import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { verifyMatchedExploratoryV3QsigResponse } from '../../src/core/crypto/v3/auth/qsig.js';
import { createNodeNativeV3MlDsa87VerificationProvider } from '../../src/core/crypto/v3/providers/node-native-ml-dsa.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { createDigestProvider, governance, policyReference, request, target } from '../fixtures/archive-agility/generate.mjs';

// Independent synthetic deployment pin. Never learn this value from the submitted carriers.
const localPolicyPin = '65e5090a733b194a6b624967b7c1b500c6dbbdd77aa8dc7d541d41d64cdc297f3f7a83403ef48d109adf8323edfa591f5a3be5e07b357915ceb2cf637ca1fbc7';
const fixture = JSON.parse(await readFile(new URL('../fixtures/archive-agility/and-policy-v1.json', import.meta.url)));
const carriers = fixture.carriersBase64.map((encoded) => Buffer.from(encoded, 'base64'));
const digestProvider = await createDigestProvider();
const providers = [
  createNodeNativeV3MlDsa87VerificationProvider({ cryptoModule: crypto }),
  createNodeNativeV3SlhDsaSha2_256sVerificationProvider({ cryptoModule: crypto }),
];

// This local test pins one fixed policy and returns evidence quality only.
async function checkEvidence({
  submissions = carriers, policy = fixture.policy, pin = localPolicyPin,
  expectedTarget = target, expectedGovernance = governance, verifiers = providers,
} = {}) {
  const policyRef = policyReference(policy);
  assert.equal(policyRef.digestValue, pin, 'unrecognized policy pin');
  assert.equal(policy.domain, 'QV-test-only-archive-coattestation', 'unknown policy domain');
  assert.equal(policy.version, 1, 'unknown policy version');
  assert.equal(policy.formatGeneration, 3, 'unknown archive generation');
  assert.equal(policy.purpose, 'archive-state-approval', 'unsupported evidence purpose');
  assert.equal(policy.rule, 'ALL', 'unsupported evidence rule');
  assert.deepEqual(policy.components.map(({ signatureSuite }) => signatureSuite), [
    'ML-DSA-87-FIPS204-PURE-v1', 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1',
  ]);
  assert.equal(submissions.length, policy.components.length, 'wrong component count');
  for (const [i, component] of policy.components.entries()) {
    const result = await verifyMatchedExploratoryV3QsigResponse({
      bytes: submissions[i], digestProvider, verifier: verifiers[i],
      outstandingSignatureInputBytes: request(component, policyRef, expectedTarget, expectedGovernance),
    });
    assert.equal(result.signatureMath, 'valid', 'invalid component');
    assert.equal(result.validSignatureCanAuthorize, false);
    assert.equal(result.authorizationDecision, 'not-evaluated');
  }
  return { componentMath: 'all-valid', authorizationDecision: 'not-evaluated' };
}

test('both matched QSIG responses satisfy the pinned evidence rule', async () => {
  assert.deepEqual(await checkEvidence(), { componentMath: 'all-valid', authorizationDecision: 'not-evaluated' });
});

test('a new local pin cannot enable unknown policy semantics', async () => {
  for (const [change, refusal] of [
    [{ domain: 'other-domain' }, /unknown policy domain/u],
    [{ version: 2 }, /unknown policy version/u],
    [{ formatGeneration: 4 }, /unknown archive generation/u],
    [{ purpose: 'crypto-policy-issuance' }, /unsupported evidence purpose/u],
    [{ rule: 'ANY' }, /unsupported evidence rule/u],
  ]) {
    const policy = { ...fixture.policy, ...change };
    await assert.rejects(checkEvidence({ policy, pin: policyReference(policy).digestValue }), refusal);
  }
});

test('missing, extra, swapped, duplicated and relabelled components are refused', async () => {
  for (const submissions of [[carriers[0]], [carriers[1]], [...carriers, carriers[0]]]) {
    await assert.rejects(checkEvidence({ submissions }), /wrong component count/u);
  }
  for (const submissions of [[carriers[1], carriers[0]], [carriers[0], carriers[0]]]) {
    await assert.rejects(checkEvidence({ submissions }), { code: 'request-response-mismatch' });
  }
  const relabelled = Buffer.from(carriers[0]);
  relabelled.writeUInt16BE(2, 10);
  await assert.rejects(checkEvidence({ submissions: [relabelled, carriers[1]] }), { code: 'format-invalid' });
});

test('both signatures bind the exact independent policy, epoch, key set, action target and governance', async () => {
  const nextEpoch = { ...fixture.policy, epoch: fixture.policy.epoch + 1 };
  const changedRoster = structuredClone(fixture.policy);
  changedRoster.components[1].signerKeyRef.digestValue = 'de'.repeat(64);
  for (const policy of [nextEpoch, changedRoster]) {
    await assert.rejects(checkEvidence({ policy }), /unrecognized policy pin/u);
    // Even after an independently approved successor pin, old signatures cannot be replayed.
    await assert.rejects(checkEvidence({ policy, pin: policyReference(policy).digestValue }),
      { code: 'request-response-mismatch' });
  }
  for (const expectation of [
    { expectedTarget: { ...target, digestValue: '33'.repeat(64) } },
    { expectedGovernance: { ...governance, digestValue: '44'.repeat(64) } },
  ]) {
    await assert.rejects(checkEvidence(expectation), { code: 'request-response-mismatch' });
  }
});

test('wrong embedded key or invalid math on either side cannot satisfy ALL', async () => {
  for (const i of [0, 1]) {
    const wrongKey = Buffer.from(carriers[i]);
    wrongKey[wrongKey.length - 1] ^= 1;
    const submissions = [...carriers];
    submissions[i] = wrongKey;
    await assert.rejects(checkEvidence({ submissions }), { code: 'key-reference-mismatch' });
    const invalidSignature = Buffer.from(carriers[i]);
    invalidSignature[24 + invalidSignature.readUInt32BE(12)] ^= 1;
    submissions[i] = invalidSignature;
    await assert.rejects(checkEvidence({ submissions }), /invalid component/u);
  }
});

test('an individually valid signature on another request cannot fill either position', async () => {
  const existing = [
    'ml-dsa-87-node-24.20.0.json',
    'slh-dsa-sha2-256s-noble-0.7.0.json',
  ];
  for (const [i, filename] of existing.entries()) {
    const path = new URL('../../docs/schema/corpus/v3/vectors/qsig/' + filename, import.meta.url);
    const { expected } = JSON.parse(await readFile(path));
    const standalone = Buffer.from(expected.carrierHex, 'hex');
    const result = await verifyMatchedExploratoryV3QsigResponse({
      bytes: standalone, digestProvider, verifier: providers[i],
      outstandingSignatureInputBytes: Buffer.from(expected.signatureInputHex, 'hex'),
    });
    assert.equal(result.signatureMath, 'valid');
    const submissions = [...carriers];
    submissions[i] = standalone;
    await assert.rejects(checkEvidence({ submissions }), { code: 'request-response-mismatch' });
  }
});

test('a provider failure on either side aborts without fallback', async () => {
  for (const unavailable of [0, 1]) {
    const calls = [];
    const verifiers = providers.map((provider, i) => ({
      ...provider,
      async verify(options) {
        calls.push(i);
        if (i === unavailable) throw new Error('test-only injected provider failure');
        return provider.verify(options);
      },
    }));
    await assert.rejects(checkEvidence({ verifiers }), { code: 'unsupported-suite' });
    assert.deepEqual(calls, unavailable === 0 ? [0] : [0, 1]);
  }
});
