import * as crypto from 'node:crypto';
import { buildNodePlan, buildNodeSymmetricPlan } from '../../crypto/providers/node-plan.js';
import { buildProviderPlan } from '../../crypto/providers/plan-builder.js';
import { DIGEST_OPERATION_IDS } from '../../crypto/providers/digest-operation.js';
import { createNodeNativeAdapter, createNodeNativeDigestProvider, decapsulateNodeNativeMlKemSeed, expandNodeNativeMlKemSeed }
  from '../../crypto/providers/node-native.js';
import { runQvcsRecoveryProviderPreflight } from '../../crypto/recovery-provider-preflight.js';
import { defineQvcsOperations } from '../../crypto/qvcs.js';
import { definePayloadOperations } from '../../crypto/qenc/payload.js';
import { defineSlotOperations, unwrapDekWithWebCrypto } from '../../crypto/qenc/slots.js';
import { checkCancellation as check } from '../../crypto/common.js';

const SPKI = Buffer.from('30820632300b06096086480165030404030382062100', 'hex');
const subtle = crypto.webcrypto.subtle;
const aes = (key, name, usage, extractable = false) => subtle.importKey('raw', key, name, extractable, [usage]);

// The exact Node/OpenSSL pair every V3 Node path requires. The reader checks it before loading the file adapter,
// which also refuses another runtime, so that a wrong runtime is reported as the runtime.
export function assertNodeRuntime() {
  if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9') {
    throw new Error('V3 requires Node 26.14.0 / OpenSSL 3.5.9');
  }
}

export async function createNodeAuditDigestProvider({ signal }) {
  assertNodeRuntime();
  const resolved = await buildProviderPlan({
    adapters: [createNodeNativeAdapter({ cryptoModule: crypto })],
    requiredOperationIds: DIGEST_OPERATION_IDS, probeOnlyRequiredOperations: true, signal,
  });
  return createNodeNativeDigestProvider({ cryptoModule: crypto, resolved });
}

export async function createNodeRecoveryProvider({ profile = 'sealed', signal } = {}) {
  if (!['sealed', 'transparent'].includes(profile)) throw new TypeError('unsupported V3 provider profile');
  assertNodeRuntime();
  const buildPlan = profile === 'transparent' ? buildNodeSymmetricPlan : buildNodePlan;
  const resolved = await buildPlan({ cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto, signal });
  if (resolved.plan.status !== 'resolved-disabled') throw new Error('unsupported V3 provider plan');
  const digestProvider = createNodeNativeDigestProvider({ cryptoModule: crypto, resolved });
  const operations = {
    randomBytes: ({ bytes, signal: s }) => { check(s); return crypto.randomFillSync(new Uint8Array(bytes)); },
    kmac256: async ({ customization, input, key, outputBytes, signal: s }) => {
      check(s);
      if (![8, 32].includes(outputBytes)) throw new Error('unsupported KMAC length');
      const handle = await subtle.importKey('raw-secret', key, 'KMAC256', false, ['sign']);
      const output = new Uint8Array(await subtle.sign({ name: 'KMAC256', outputLength: outputBytes * 8,
        customization: new TextEncoder().encode(customization) }, handle, input));
      if (s?.aborted) { output.fill(0); check(s); }
      return output;
    },
    encryptRecord: async ({ aad, key, nonce, plaintext, signal: s }) => {
      check(s);
      const combined = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce,
        additionalData: aad, tagLength: 128 }, await aes(key, 'AES-GCM', 'encrypt'), plaintext));
      try { check(s); return { ciphertext: combined.slice(0, -16), tag: combined.slice(-16) }; }
      finally { combined.fill(0); }
    },
    decryptRecord: async ({ aad, key, nonce, ciphertext, tag, signal: s }) => {
      check(s);
      const output = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce,
        additionalData: aad, tagLength: 128 }, await aes(key, 'AES-GCM', 'decrypt'), Buffer.concat([ciphertext, tag])));
      if (s?.aborted) { output.fill(0); check(s); }
      return output;
    },
    unwrapDek: async ({ kek, wrappedDek, signal: s }) => {
      check(s);
      const output = await unwrapDekWithWebCrypto({ subtle, kek, wrappedDek });
      if (s?.aborted) { output?.fill(0); check(s); }
      return output;
    },
  };
  const payloadOperations = definePayloadOperations(operations);
  const slotOperations = defineSlotOperations({ ...operations,
    wrapDek: async ({ dek, kek, signal: s }) => {
      check(s);
      return new Uint8Array(await subtle.wrapKey('raw', await aes(dek, 'AES-GCM', 'encrypt', true),
        await aes(kek, 'AES-KW', 'wrapKey'), 'AES-KW'));
    },
  });
  let carrierOperations;
  if (profile === 'transparent') {
    carrierOperations = Object.freeze({ randomBytes: operations.randomBytes });
  } else {
    carrierOperations = defineQvcsOperations({ ...operations,
      seedExpand: ({ seed, signal: s }) => { check(s); return expandNodeNativeMlKemSeed({ cryptoModule: crypto, seed }); },
      encapsulate: ({ publicKey, signal: s }) => {
        check(s);
        const key = crypto.createPublicKey({ key: Buffer.concat([SPKI, publicKey]), format: 'der', type: 'spki' });
        if (key.asymmetricKeyType !== 'ml-kem-1024') throw new Error('provider imported the wrong KEM key type');
        const { ciphertext, sharedKey } = crypto.encapsulate(key);
        try { return { ciphertext: Uint8Array.from(ciphertext), sharedSecret: Uint8Array.from(sharedKey) }; }
        finally { sharedKey.fill(0); }
      },
      // The private key crosses this boundary only as the 64-byte seed (contract 10).
      decapsulate: ({ ciphertext, seed, signal: s }) => { check(s); return decapsulateNodeNativeMlKemSeed({ cryptoModule: crypto, ciphertext, seed }); },
      preflight: async ({ signal: s }) => (await runQvcsRecoveryProviderPreflight({
        digestProvider, operations: carrierOperations, signal: s })).retained,
    });
  }
  return Object.freeze({ digestProvider, payloadOperations, slotOperations, carrierOperations,
    profile,
    spoolCryptography: Object.freeze({ encryptRecord: operations.encryptRecord,
      decryptRecord: operations.decryptRecord, randomBytes: operations.randomBytes }),
    status: 'exploratory-disabled', productionEligible: false, conformingBytesEnabled: false });
}
