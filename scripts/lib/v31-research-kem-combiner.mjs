// Research KAT boundary. Neither product imports this module.
import { createHash, webcrypto } from 'node:crypto';
import { assertV3M2QualifiedFixtureRuntime } from './v3-m2-qualified-runtime.mjs';

export const researchSuite = 'QV-RESEARCH-MLKEM1024-HQC5-KMAC256-v1';
const customization = new TextEncoder().encode(researchSuite);

function requireBytes(input, length) {
  if (!(input instanceof Uint8Array) || input.buffer instanceof SharedArrayBuffer || input.byteLength !== length) {
    throw new Error('incorrect research component');
  }
}

export async function combineResearchKemInputs(suite, fields) {
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  if (suite !== researchSuite) throw new Error('research suite unavailable');
  const { mlSecret, hqcSecret, mlCiphertext, hqcCiphertext, mlKey, hqcKey, carrierContextDigest } = fields;
  for (const [value, size] of [[mlSecret, 32], [hqcSecret, 32], [mlCiphertext, 1568], [hqcCiphertext, 14421],
    [mlKey, 1568], [hqcKey, 7237], [carrierContextDigest, 64]]) requireBytes(value, size);
  const digest = (v) => createHash('sha3-512').update(v).digest();
  const message = Buffer.concat([mlCiphertext, hqcCiphertext, digest(mlKey), digest(hqcKey), carrierContextDigest]);
  const keyBytes = Buffer.concat([mlSecret, hqcSecret]);
  try {
    const key = await webcrypto.subtle.importKey('raw-secret', keyBytes, 'KMAC256', false, ['sign']);
    return new Uint8Array(await webcrypto.subtle.sign({ name: 'KMAC256', outputLength: 256, customization }, key, message));
  } finally {
    keyBytes.fill(0);
  }
}
