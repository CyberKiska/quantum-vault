import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import test from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES,
} from '../../src/core/crypto/v3/providers/digest-operation.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';

async function providerFixture() {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  return {
    provider: createBrowserBundledExploratoryDigestProvider({ resolved }),
    resolved,
  };
}

test('SHA3-only operation provider requires the resolved whole-suite plan and stays disabled', async () => {
  const { provider } = await providerFixture();
  assert.deepEqual({
    conformingBytesEnabled: provider.conformingBytesEnabled,
    operationallyEnabled: provider.operationallyEnabled,
    productionEligible: provider.productionEligible,
    releaseEligible: provider.releaseEligible,
    status: provider.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
  assert.equal(
    toHex(provider.oneShot(new Uint8Array())),
    'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  );
  const stream = provider.createStream();
  stream.update(new Uint8Array()).update(new TextEncoder().encode('abc'));
  assert.equal(
    toHex(stream.finalize()),
    'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
  );
});

test('SHA3-only provider rejects altered plan selection, oversize input, and post-finalization use', async () => {
  const { provider, resolved } = await providerFixture();
  const altered = {
    ...resolved,
    plan: {
      ...resolved.plan,
      assignments: resolved.plan.assignments.map((assignment) => (
        assignment.operationId === 'sha3-512-one-shot'
          ? { ...assignment, providerId: 'substituted-provider' }
          : assignment
      )),
    },
  };
  assert.throws(
    () => createBrowserBundledExploratoryDigestProvider({ resolved: altered }),
    (error) => error?.code === 'provider-contract-invalid',
  );
  assert.throws(
    () => provider.oneShot(new Uint8Array(V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES + 1)),
    (error) => error?.code === 'provider-input-invalid',
  );
  const stream = provider.createStream();
  stream.finalize();
  assert.throws(
    () => stream.update(new Uint8Array()),
    (error) => error?.code === 'provider-contract-invalid',
  );
  assert.throws(
    () => stream.finalize(),
    (error) => error?.code === 'provider-contract-invalid',
  );
});

test('Node SHA3 operation provider rejects unpinned runtimes before crypto access', async () => {
  const { resolved } = await providerFixture();
  const poisoned = new Proxy({}, { get() { throw new Error('crypto must not be read'); } });
  assert.throws(
    () => createNodeNativeExploratoryDigestProvider({
      cryptoModule: poisoned,
      resolved,
      runtimeVersion: 'v26.8.0',
    }),
    (error) => error?.code === 'provider-unsupported',
  );
});
