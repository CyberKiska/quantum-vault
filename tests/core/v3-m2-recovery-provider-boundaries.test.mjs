import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  defineExploratoryV3QvctRecoveryOperations,
  withExploratoryV3QvctRecoveryBatch,
} from '../../src/core/crypto/v3/m2/qvct.js';
import {
  defineExploratoryV3QvcsOperations,
  withExploratoryV3QvcsRecoveryBatch,
} from '../../src/core/crypto/v3/m2/qvcs.js';
import {
  V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  createExploratoryV3RecoveryProviderPlan,
} from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const text = new TextEncoder();
let baseline;
let candidate;
let digestProvider;
let qvcsCarrier;
let qvctCarrier;

function bytesFromHex(value) {
  return Uint8Array.from(Buffer.from(value, 'hex'));
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

async function aesKey(key, algorithm, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, algorithm, false, [usage]);
}

function qvctOperations(overrides = {}) {
  return defineExploratoryV3QvctRecoveryOperations({
    decryptRecord: baseline.decryptRecord,
    encryptRecord: baseline.encryptRecord,
    kmac256: baseline.kmac256,
    randomBytes: baseline.randomBytes,
    unwrapDek: baseline.unwrapDek,
    ...overrides,
  });
}

function qvcsOperations(overrides = {}) {
  return defineExploratoryV3QvcsOperations({ ...baseline, ...overrides });
}

function expectedCounts(trace, prefixLength) {
  const counts = {};
  for (const entry of trace.slice(0, prefixLength)) {
    const operation = entry.slice(entry.indexOf(':') + 1);
    counts[operation] = (counts[operation] ?? 0) + 1;
  }
  return counts;
}

function recoveryPlan(carrierKind, operations) {
  return createExploratoryV3RecoveryProviderPlan({
    carrierKind,
    carrierOperations: operations,
    payloadOperations: operations,
    slotOperations: operations,
    transactionalSpoolOperations: operations,
  });
}

async function expectPreflightFailure({
  carrierKind = 'qvct',
  controller,
  digest = digestProvider,
  expectedCode = V3_M2_ERROR_CODES.PROVIDER_FAILURE,
  expectedPrefixLength,
  id,
  operations,
}) {
  const counter = {};
  let authorizationCalls = 0;
  let consumeCalls = 0;
  const common = {
    authorizeSecretWork: async () => { authorizationCalls += 1; return true; },
    consume: async () => { consumeCalls += 1; },
    digestProvider: digest,
    operations,
    recoveryProviderPlan: recoveryPlan(carrierKind, operations),
    signal: controller?.signal,
    testOnlyWorkCounter: counter,
  };
  const recovery = carrierKind === 'qvcs'
    ? withExploratoryV3QvcsRecoveryBatch({
      ...common,
      candidates: [candidate],
      carriers: [qvcsCarrier],
    })
    : withExploratoryV3QvctRecoveryBatch({ ...common, carriers: [qvctCarrier] });
  await assert.rejects(recovery, m2Error(expectedCode), id);
  assert.equal(authorizationCalls, 1, id);
  assert.equal(counter.preflightCalls, 1, id);
  assert.deepEqual(
    counter.recoveryProviderPreflightOperationCalls ?? {},
    expectedCounts(
      carrierKind === 'qvcs'
        ? V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE
        : V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
      expectedPrefixLength,
    ),
    id,
  );
  assert.equal(counter.recoveryProviderPreflightTrace, undefined, id);
  for (const field of [
    'carrierDecapsulationCalls',
    'gcmDecryptCalls',
    'pairwiseDecapsulationCalls',
    'pairwiseEncapsulationCalls',
    'seedExpandCalls',
  ]) assert.equal(counter[field] ?? 0, 0, `${id}: ${field}`);
  assert.equal(consumeCalls, 0, id);
}

function digestStreamFault(kind, controller) {
  return Object.freeze({
    ...digestProvider,
    createStream: (options) => {
      const inner = digestProvider.createStream(options);
      let stream;
      stream = Object.freeze({
        finalize: () => {
          const output = inner.finalize();
          if (kind === 'finalize-cancel') controller.abort();
          if (kind === 'finalize-wrong-type') return Object.freeze({});
          return output;
        },
        update: (bytes) => {
          if (kind === 'update-throw') throw new Error('injected digest stream failure');
          inner.update(bytes);
          if (kind === 'update-mutate') bytes[0] ^= 1;
          return stream;
        },
      });
      return stream;
    },
  });
}

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  baseline = Object.freeze({
    decapsulate: ({ ciphertext, seed }) => {
      const { secretKey } = ml_kem1024.keygen(seed);
      try { return Uint8Array.from(ml_kem1024.decapsulate(ciphertext, secretKey)); } finally { secretKey.fill(0); }
    },
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      const combined = new Uint8Array(ciphertext.byteLength + tag.byteLength);
      combined.set(ciphertext);
      combined.set(tag, ciphertext.byteLength);
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await aesKey(key, 'AES-GCM', 'decrypt'),
        combined,
      ));
    },
    encryptRecord: async ({ aad, key, nonce, plaintext }) => {
      const combined = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await aesKey(key, 'AES-GCM', 'encrypt'),
        plaintext,
      ));
      return {
        ciphertext: combined.slice(0, -16),
        tag: combined.slice(-16),
      };
    },
    encapsulate: ({ publicKey }) => {
      const output = ml_kem1024.encapsulate(publicKey, new Uint8Array(32).fill(0x66));
      return {
        ciphertext: Uint8Array.from(output.cipherText),
        sharedSecret: Uint8Array.from(output.sharedSecret),
      };
    },
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(
      kmac256(key, input, {
        dkLen: outputBytes,
        personalization: text.encode(customization),
      }),
    ),
    preflight: () => { throw new Error('standalone preflight is forbidden'); },
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill(0x5a),
    seedExpand: ({ seed }) => {
      const output = ml_kem1024.keygen(seed);
      try { return { publicKey: Uint8Array.from(output.publicKey) }; } finally { output.secretKey.fill(0); }
    },
    unwrapDek: async ({ kek, wrappedDek }) => {
      const key = await aesKey(kek, 'AES-KW', 'unwrapKey');
      const unwrapped = await nodeCrypto.webcrypto.subtle.unwrapKey(
        'raw', wrappedDek, key, 'AES-KW', { name: 'AES-GCM' }, true, ['encrypt'],
      );
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.exportKey('raw', unwrapped));
    },
  });
  qvctCarrier = new Uint8Array(await readFile(
    'docs/schema/corpus/v3/m2/structural-readers/qvct-positive.qvct',
  ));
  qvcsCarrier = new Uint8Array(await readFile(
    'docs/schema/corpus/v3/m2/qvcs-open/positive.qvcs',
  ));
  const index = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/qvcs-open/index.json', 'utf8',
  ));
  const { privateKeyDerHex, ...candidateFields } = index.candidate;
  candidate = Object.freeze({
    ...candidateFields,
    privateKeyDer: bytesFromHex(privateKeyDerHex),
  });
});

test('digest stream boundary faults stop before every cryptographic operation', async (t) => {
  for (const vector of [
    { id: 'digest-finalize-wrong-type', kind: 'finalize-wrong-type' },
    { id: 'digest-update-mutates-input', kind: 'update-mutate' },
    { id: 'digest-update-throws', kind: 'update-throw' },
    {
      code: V3_M2_ERROR_CODES.CANCELLED,
      controller: new AbortController(),
      id: 'digest-finalize-cancellation',
      kind: 'finalize-cancel',
    },
  ]) {
    await t.test(vector.id, async () => {
      await expectPreflightFailure({
        controller: vector.controller,
        digest: digestStreamFault(vector.kind, vector.controller),
        expectedCode: vector.code,
        expectedPrefixLength: 0,
        id: vector.id,
        operations: qvctOperations(),
      });
    });
  }
});

test('symmetric-provider faults have an exact fail-stop preflight prefix', async (t) => {
  for (const vector of [
    {
      id: 'kmac-wrong-value',
      overrides: {
        kmac256: (input) => {
          const output = baseline.kmac256(input);
          output[0] ^= 1;
          return output;
        },
      },
      prefixLength: 1,
    },
    {
      id: 'aes-kw-output-aliases-and-mutates-input',
      overrides: {
        unwrapDek: async (input) => {
          const output = await baseline.unwrapDek(input);
          try {
            input.kek.set(output);
            return input.kek;
          } finally { output.fill(0); }
        },
      },
      prefixLength: 2,
    },
    {
      id: 'aes-gcm-decrypt-wrong-length',
      overrides: {
        decryptRecord: async (input) => {
          const output = await baseline.decryptRecord(input);
          const shortened = output.slice(1);
          output.fill(0);
          return shortened;
        },
      },
      prefixLength: 8,
    },
    {
      id: 'aes-gcm-encrypt-mutates-input',
      overrides: {
        encryptRecord: async (input) => {
          const output = await baseline.encryptRecord(input);
          input.plaintext[0] ^= 1;
          return output;
        },
      },
      prefixLength: 9,
    },
    {
      id: 'random-wrong-length',
      overrides: { randomBytes: ({ bytes }) => new Uint8Array(bytes - 1) },
      prefixLength: 11,
    },
  ]) {
    await t.test(vector.id, async () => {
      await expectPreflightFailure({
        expectedPrefixLength: vector.prefixLength,
        id: vector.id,
        operations: qvctOperations(vector.overrides),
      });
    });
  }
});

test('ML-KEM faults stop at seed expansion, encapsulation, or decapsulation', async (t) => {
  for (const vector of [
    {
      id: 'ml-kem-seed-expand-wrong-length',
      overrides: {
        seedExpand: (input) => {
          const output = baseline.seedExpand(input);
          return { publicKey: output.publicKey.slice(1) };
        },
      },
      prefixLength: 12,
    },
    {
      // The private key never crosses the provider boundary (contract 10): a provider that returns one is refused.
      id: 'ml-kem-seed-expand-returns-a-private-key',
      overrides: {
        seedExpand: (input) => ({ ...baseline.seedExpand(input), privateKey: new Uint8Array(3_168) }),
      },
      prefixLength: 12,
    },
    {
      id: 'ml-kem-encapsulation-output-aliases-and-mutates-input',
      overrides: {
        encapsulate: (input) => {
          const output = baseline.encapsulate(input);
          try {
            input.publicKey.set(output.ciphertext);
            return { ciphertext: input.publicKey, sharedSecret: output.sharedSecret };
          } finally { output.ciphertext.fill(0); }
        },
      },
      prefixLength: 13,
    },
    {
      id: 'ml-kem-decapsulation-wrong-value',
      overrides: { decapsulate: () => new Uint8Array(32) },
      prefixLength: 14,
    },
    {
      code: V3_M2_ERROR_CODES.CANCELLED,
      controller: new AbortController(),
      id: 'ml-kem-seed-expand-cancellation',
      overrides(controller) {
        return {
          seedExpand: (input) => {
            const output = baseline.seedExpand(input);
            controller.abort();
            return output;
          },
        };
      },
      prefixLength: 12,
    },
  ]) {
    const overrides = typeof vector.overrides === 'function'
      ? vector.overrides(vector.controller) : vector.overrides;
    await t.test(vector.id, async () => {
      await expectPreflightFailure({
        carrierKind: 'qvcs',
        controller: vector.controller,
        expectedCode: vector.code,
        expectedPrefixLength: vector.prefixLength,
        id: vector.id,
        operations: qvcsOperations(overrides),
      });
    });
  }
});
