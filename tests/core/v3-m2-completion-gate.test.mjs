import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import { V3_M2_IMPLEMENTATION_PROFILE } from '../../src/core/crypto/v3/m2/implementation-profile.js';
import {
  buildV3M2CompletionPlan,
  verifyV3M2CompletionState,
} from '../../scripts/verify-v3-m2-complete.mjs';

const load = async (path) => JSON.parse(await readFile(path, 'utf8'));
const base = Object.freeze({
  implementationProfile: V3_M2_IMPLEMENTATION_PROFILE,
  runtime: Object.freeze({ node: 'v24.20.0', openssl: '3.5.0' }),
  sealed: await load('docs/schema/v3/m2/sealed-carrier-registry.json'),
  wire: await load('docs/schema/v3/m2/wire-profiles.json'),
});

function request(mutator = () => {}) {
  const value = structuredClone(base);
  value.wire.crossLanguageEvidence.status = 'machine-verified-exploratory-disabled';
  value.sealed.crossLanguageEvidence.status = 'machine-verified-exploratory-disabled';
  mutator(value);
  return value;
}

test('M2 technical completion state stays exploratory-disabled and offline', () => {
  assert.deepEqual(verifyV3M2CompletionState(request()), {
    advertisedMaximumRepresentationBytes: 8 * 1_048_576,
    evidenceStatus: 'machine-verified-exploratory-disabled',
    facadeId: 'QV-M2-PERSONAL-BACKUP-FACADE-v1',
    status: 'exploratory-disabled',
    technicalGateId: 'v3:m2-complete/v1',
  });
});

test('M2 completion fails closed on evidence, runtime, enablement, and limit drift', () => {
  for (const [mutator, pattern] of [
    [(value) => { value.runtime.node = 'v24.19.9'; }, /Node\.js is below/],
    [(value) => { value.runtime.openssl = '3.4.9'; }, /OpenSSL is below/],
    [(value) => { value.wire.crossLanguageEvidence.status = 'required-before-m2-completion'; }, /evidence is not machine-verified/],
    [(value) => { value.sealed.crossLanguageEvidence.status = 'required-before-m2-completion'; }, /sealed-carrier evidence/],
    [(value) => { value.wire.conformingBytesEnabled = true; }, /enabled a production/],
    [(value) => { value.sealed.providerOperationsEnabled = true; }, /enabled a production/],
    [(value) => { value.implementationProfile.networkRequired = true; }, /disabled, offline/],
    [(value) => { value.implementationProfile.participantModeGateRequired = true; }, /optional-participant/],
    [(value) => { value.implementationProfile.implementation.advertisedMaximumRepresentationBytes += 1; }, /resource profile mismatch/],
    [(value) => { value.implementationProfile.implementation.inMemoryRecoveryBatchMaximumBytes += 1; }, /resource profile mismatch/],
    [(value) => { value.implementationProfile.wire.qvrpMaximumBytes = '1'; }, /maxima are not distinct/],
  ]) assert.throws(() => verifyV3M2CompletionState(request(mutator)), pattern);
});

test('M2 completion command plan is closed, offline for Cargo, and physically measures the advertised maximum', async () => {
  const plan = await buildV3M2CompletionPlan();
  assert.ok(plan.length >= 15);
  assert.equal(new Set(plan.map(({ id }) => id)).size, plan.length);
  assert.equal(plan.some(({ id }) => id === 'js:m2-qenc-tests'), true);
  assert.equal(plan.some(({ id }) => id === 'rust:workspace-tests'), true);
  assert.equal(plan.some(({ id }) => id === 'rust:byte-for-byte-corpus-parity'), true);
  const measurement = plan.find(({ id }) => id === 'js:advertised-maximum-measurement');
  assert.ok(measurement.args.includes('--bytes=8388608'));
  assert.ok(measurement.args.includes('--qualify-advertised-maximum'));
  for (const step of plan.filter(({ command }) => command === 'cargo')) {
    if (step.args[0] !== 'fmt') assert.ok(step.args.includes('--offline'));
    assert.equal(step.args.includes('--no-run'), false);
  }
});
