import * as crypto from 'node:crypto';
import { buildNodeV3ExploratoryPlan } from '../../crypto/v3/providers/node-v3-plan.js';
import { createNodeNativeExploratoryDigestProvider, expandNodeNativeV3MlKemSeed } from '../../crypto/v3/providers/node-native.js';
import { runExploratoryV3QvcsRecoveryProviderPreflight } from '../../crypto/v3/m2/recovery-provider-preflight.js';
import { defineExploratoryV3QvcsOperations } from '../../crypto/v3/m2/qvcs.js';
import { defineExploratoryV3PayloadOperations } from '../../crypto/v3/qenc/payload.js';
import { defineExploratoryV3SlotOperations } from '../../crypto/v3/qenc/slots.js';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';

const SPKI = Buffer.from('30820632300b06096086480165030404030382062100', 'hex');
// RFC 9935 expanded choice, exclusively for process-local provider input.
const EXPANDED = Buffer.from('30820c78020100300b060960864801650304040304820c6404820c60', 'hex');
const subtle = crypto.webcrypto.subtle;
const aes = (key, name, usage, extractable = false) => subtle.importKey('raw', key, name, extractable, [usage]);

export async function createExploratoryV3NodeRecoveryProvider({ signal } = {}) {
  if (process.version !== 'v24.20.0' || process.versions.openssl !== '3.5.7') {
    throw new Error('V3 requires Node 24.20.0 / OpenSSL 3.5.7');
  }
  const resolved = await buildNodeV3ExploratoryPlan({ cryptoModule: crypto,
    runtimeCrypto: crypto.webcrypto, signal });
  if (resolved.plan.status !== 'resolved-disabled') throw new Error('unsupported V3 provider plan');
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  const operations = {
    randomBytes: ({ bytes, signal: s }) => { check(s); return crypto.randomFillSync(new Uint8Array(bytes)); },
    sha3_256: ({ bytes, signal: s }) => { check(s); return Uint8Array.from(crypto.createHash('sha3-256').update(bytes).digest()); },
    seedExpand: ({ seed, signal: s }) => { check(s); return expandNodeNativeV3MlKemSeed({ cryptoModule: crypto, seed }); },
    encapsulate: ({ publicKey, signal: s }) => {
      check(s);
      const key = crypto.createPublicKey({ key: Buffer.concat([SPKI, publicKey]), format: 'der', type: 'spki' });
      const { ciphertext, sharedKey } = crypto.encapsulate(key);
      try { return { ciphertext: Uint8Array.from(ciphertext), sharedSecret: Uint8Array.from(sharedKey) }; }
      finally { sharedKey.fill(0); }
    },
    decapsulate: ({ ciphertext, privateKey, signal: s }) => {
      check(s);
      const der = Buffer.concat([EXPANDED, privateKey]);
      let shared;
      try {
        shared = crypto.decapsulate(crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }), ciphertext);
        return Uint8Array.from(shared);
      } finally { der.fill(0); shared?.fill(0); }
    },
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
      const handle = await subtle.unwrapKey('raw', wrappedDek, await aes(kek, 'AES-KW', 'unwrapKey'),
        'AES-KW', 'AES-GCM', true, ['encrypt']);
      const output = new Uint8Array(await subtle.exportKey('raw', handle));
      if (s?.aborted) { output.fill(0); check(s); }
      return output;
    },
  };
  const payloadOperations = defineExploratoryV3PayloadOperations(operations);
  const slotOperations = defineExploratoryV3SlotOperations({ ...operations,
    wrapDek: async ({ dek, kek, signal: s }) => {
      check(s);
      return new Uint8Array(await subtle.wrapKey('raw', await aes(dek, 'AES-GCM', 'encrypt', true),
        await aes(kek, 'AES-KW', 'wrapKey'), 'AES-KW'));
    },
  });
  const carrierOperations = defineExploratoryV3QvcsOperations({ ...operations,
    preflight: async ({ signal: s }) => (await runExploratoryV3QvcsRecoveryProviderPreflight({
      digestProvider, operations: carrierOperations, signal: s })).retained,
  });
  return Object.freeze({ digestProvider, payloadOperations, slotOperations, carrierOperations,
    spoolCryptography: Object.freeze({ encryptRecord: operations.encryptRecord,
      decryptRecord: operations.decryptRecord, randomBytes: operations.randomBytes }),
    status: 'exploratory-disabled', productionEligible: false, conformingBytesEnabled: false });
}
