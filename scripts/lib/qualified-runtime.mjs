import { NODE_EXACT_RUNTIME } from '../../src/core/crypto/providers/provider-test-helpers.js';

export const QUALIFIED_FIXTURE_RUNTIME = Object.freeze({
  node: NODE_EXACT_RUNTIME,
  openssl: '3.5.9',
});

export function isQualifiedFixtureRuntime(runtime) {
  return runtime?.node === QUALIFIED_FIXTURE_RUNTIME.node
    && runtime?.openssl === QUALIFIED_FIXTURE_RUNTIME.openssl;
}

export function assertQualifiedFixtureRuntime(runtime) {
  if (!isQualifiedFixtureRuntime(runtime)) {
    throw new Error('M2 cryptographic fixture generation requires the exact qualified '
      + `${QUALIFIED_FIXTURE_RUNTIME.node}/OpenSSL `
      + `${QUALIFIED_FIXTURE_RUNTIME.openssl} runtime`);
  }
  return QUALIFIED_FIXTURE_RUNTIME;
}
