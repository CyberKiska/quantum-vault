import { V3_NODE_EXACT_RUNTIME } from '../../src/core/crypto/v3/providers/provider-test-helpers.js';

export const V3_M2_QUALIFIED_FIXTURE_RUNTIME = Object.freeze({
  node: V3_NODE_EXACT_RUNTIME,
  openssl: '3.5.7',
});

export function isV3M2QualifiedFixtureRuntime(runtime) {
  return runtime?.node === V3_M2_QUALIFIED_FIXTURE_RUNTIME.node
    && runtime?.openssl === V3_M2_QUALIFIED_FIXTURE_RUNTIME.openssl;
}

export function assertV3M2QualifiedFixtureRuntime(runtime) {
  if (!isV3M2QualifiedFixtureRuntime(runtime)) {
    throw new Error('M2 cryptographic fixture generation requires the exact qualified '
      + `${V3_M2_QUALIFIED_FIXTURE_RUNTIME.node}/OpenSSL `
      + `${V3_M2_QUALIFIED_FIXTURE_RUNTIME.openssl} runtime`);
  }
  return V3_M2_QUALIFIED_FIXTURE_RUNTIME;
}
