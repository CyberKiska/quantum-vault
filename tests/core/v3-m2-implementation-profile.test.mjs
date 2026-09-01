import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import {
  V3_M2_IMPLEMENTATION_PROFILE,
  V3_M2_STABLE_FACADE_ID,
  V3_M2_TECHNICAL_GATE_ID,
} from '../../src/core/crypto/v3/m2/implementation-profile.js';

const registry = JSON.parse(await readFile('docs/schema/v3/m2/wire-profiles.json', 'utf8'));

test('M2 publishes separate frozen wire and advertised implementation maxima', () => {
  const profile = V3_M2_IMPLEMENTATION_PROFILE;
  assert.deepEqual(Object.keys(profile).sort(), [
    'conformingBytesEnabled',
    'facadeId',
    'formatGeneration',
    'implementation',
    'networkRequired',
    'participantModeGateRequired',
    'plaintextReleaseEnabledByDefault',
    'productionEligible',
    'providerOperationsEnabledByDefault',
    'status',
    'technicalGateId',
    'wire',
  ]);
  assert.equal(profile.technicalGateId, V3_M2_TECHNICAL_GATE_ID);
  assert.equal(profile.facadeId, V3_M2_STABLE_FACADE_ID);
  assert.equal(profile.status, 'exploratory-disabled');
  assert.equal(profile.formatGeneration, 3);
  assert.equal(profile.networkRequired, false);
  assert.equal(profile.participantModeGateRequired, false);
  assert.equal(profile.conformingBytesEnabled, false);
  assert.equal(profile.productionEligible, false);
  assert.equal(profile.providerOperationsEnabledByDefault, false);
  assert.equal(profile.plaintextReleaseEnabledByDefault, false);

  assert.deepEqual(profile.wire, {
    qvctMaximumBytes: String(registry.transparentCarrier.maximumBytes),
    qvcsMaximumBytes: String(registry.sealedCarrier.limits.carrierMaximumBytes),
    qvicMaximumBytes: String(registry.innerCapsule.limits.innerCapsuleMaximumBytes),
    qvfrMaximumBytes: String(registry.erasure.limits.fragmentMaximumBytes),
    qvfrOriginalMaximumBytes: String(registry.erasure.limits.originalLengthMaximumBytes),
    qvrpMaximumBytes: String(registry.representation.limits.streamMaximumBytes),
  });

  const local = profile.implementation;
  assert.equal(local.advertisedMaximumRepresentationBytes, 8 * 1_048_576);
  assert.equal(local.qvfrOriginalMaximumBytes, local.advertisedMaximumRepresentationBytes);
  assert.equal(local.qvrpRetainedPlaintextMaximumBytes, local.advertisedMaximumRepresentationBytes);
  assert.equal(local.byteSourceReadMaximumBytes, 1_048_576);
  assert.equal(local.inMemoryRecoveryBatchMaximumBytes, 64 * 1_048_576);
  assert.equal(local.singleSecretAllocationMaximumBytes, 1_048_576);
  assert.equal(local.trackedLiveSecretMaximumBytes, 9 * 1_048_576);
  assert.ok(BigInt(profile.wire.qvrpMaximumBytes)
    > BigInt(local.advertisedMaximumRepresentationBytes));
  assert.ok(BigInt(profile.wire.qvcsMaximumBytes)
    > BigInt(local.qvcsWholeBufferMaximumBytes));
  assert.ok(BigInt(profile.wire.qvctMaximumBytes)
    > BigInt(local.qvctWholeBufferMaximumBytes));
});

test('M2 implementation profile and every nested limits table are immutable', () => {
  assert.equal(Object.isFrozen(V3_M2_IMPLEMENTATION_PROFILE), true);
  assert.equal(Object.isFrozen(V3_M2_IMPLEMENTATION_PROFILE.implementation), true);
  assert.equal(Object.isFrozen(V3_M2_IMPLEMENTATION_PROFILE.wire), true);
});
