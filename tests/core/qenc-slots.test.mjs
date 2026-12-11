import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';
import { QENC_CONTEXTS, encodeQencContext } from '../../src/core/crypto/qenc/contexts.js';
import { encodeEnvelopeFrame } from '../../src/core/crypto/qenc/framing.js';
import {
  SLOT_ERROR_CODES,
  SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT,
  SlotError,
  buildEnvelope,
  defineSlotOperations,
  withAuthenticatedDek,
  unwrapDekWithWebCrypto,
} from '../../src/core/crypto/qenc/slots.js';

const te = new TextEncoder();
let digestProvider;
let kat;
let operations;

before(async () => {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
  kat = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  operations = defineSlotOperations({
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
      dkLen: outputBytes,
      personalization: te.encode(customization),
    })),
    unwrapDek: ({ kek, wrappedDek }) => unwrapDekWithWebCrypto({ subtle: nodeCrypto.webcrypto.subtle, kek, wrappedDek }),
    wrapDek: async ({ dek, kek }) => {
      const key = await nodeCrypto.webcrypto.subtle.importKey('raw', kek, 'AES-KW', false, ['wrapKey']);
      const carrier = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', dek, { name: 'AES-GCM' }, true, ['encrypt'],
      );
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.wrapKey('raw', carrier, key, 'AES-KW'));
    },
  });
});

function payloadRef() {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expected.payloadId,
    objectType: 'immutable-payload',
  };
}

function thresholdInput(overrides = {}) {
  return {
    recoveryRouteRef: kat.source.slot.recoveryRouteRef,
    slotId: kat.inputs.slotId,
    slotKind: 'threshold-recovery',
    slotSecret: fromHex(kat.inputs.recoverySecret),
    ...overrides,
  };
}

function reference(fill) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: fill.repeat(128),
    objectType: 'public-key',
  };
}

function mlKemInput(overrides = {}) {
  return {
    kemCiphertext: 'aa'.repeat(1_568),
    recipientAcceptanceKeyRef: reference('7'),
    recipientKeyRef: reference('8'),
    slotId: '22'.repeat(32),
    slotKind: 'ml-kem-recipient',
    slotSecret: new Uint8Array(32).fill(0x99),
    ...overrides,
  };
}

function slotError(code) {
  return (error) => error instanceof SlotError
    && error.code === code
    && !error.message.includes(kat.inputs.dek)
    && !error.message.includes(kat.inputs.recoverySecret);
}

function declaredOversizeEnvelopeFrame() {
  const frame = Uint8Array.of(0x51, 0x56, 0x45, 0x4e, 0, 1, 0, 0, 0, 0, 0, 0);
  new DataView(frame.buffer).setUint32(8, 1_048_577, false);
  return frame;
}

function absentCandidate(index) {
  return {
    slotId: (0x1_0000 + index).toString(16).padStart(64, '0'),
    slotSecret: new Uint8Array(32).fill(index),
  };
}

async function build(slots = [thresholdInput()]) {
  return buildEnvelope({
    archiveId: kat.inputs.archiveId,
    dek: fromHex(kat.inputs.dek),
    digestProvider,
    operations,
    payloadRef: payloadRef(),
    slots,
  });
}

test('closed QENC context encoder reproduces every ADR 009 slot-tag KAT frame', async () => {
  const archiveId = fromHex(kat.inputs.archiveId);
  const payloadId = fromHex(kat.expected.payloadId);
  const tagKey = encodeQencContext(QENC_CONTEXTS.slotSetTagKey, [
    3,
    kat.source.header.cryptoSuiteId,
    'QV-SLOT-SET-KMAC256-v1',
    archiveId,
    payloadId,
  ]);
  assert.equal(toHex(tagKey), kat.expected.slotTagKeyContextHex);
  const envelope = await build();
  const tagInput = encodeQencContext(QENC_CONTEXTS.slotSetTag, [
    3,
    kat.source.header.cryptoSuiteId,
    'QV-SLOT-SET-KMAC256-v1',
    archiveId,
    payloadId,
    envelope.envelope.manifest,
  ]);
  assert.equal(toHex(tagInput), kat.expected.slotTagInputHex);
});

test('closed QENC context encoder rejects UINT64 aliases and noncanonical JCS bytes', async () => {
  const archiveId = fromHex(kat.inputs.archiveId);
  const payloadId = fromHex(kat.expected.payloadId);
  const base = [3, kat.source.header.cryptoSuiteId, 'QV-SLOT-SET-KMAC256-v1', archiveId, payloadId];
  assert.deepEqual(
    encodeQencContext(QENC_CONTEXTS.slotSetTagKey, [3n, ...base.slice(1)]),
    encodeQencContext(QENC_CONTEXTS.slotSetTagKey, base),
  );
  for (const value of ['3', true, 3.5, -1, Number.MAX_SAFE_INTEGER + 1, -1n, 1n << 64n]) {
    assert.throws(
      () => encodeQencContext(
        QENC_CONTEXTS.slotSetTagKey,
        [value, ...base.slice(1)],
      ),
      TypeError,
    );
  }

  const envelope = await build();
  const tagValues = [...base, envelope.envelope.manifest];
  const canonicalManifest = canonicalizeJsonToBytes(envelope.envelope.manifest);
  assert.deepEqual(
    encodeQencContext(QENC_CONTEXTS.slotSetTag, tagValues),
    encodeQencContext(
      QENC_CONTEXTS.slotSetTag,
      [...base, canonicalManifest],
    ),
  );
  assert.throws(
    () => encodeQencContext(
      QENC_CONTEXTS.slotSetTag,
      [...base, te.encode('{"b":1,"a":2}')],
    ),
    TypeError,
  );
  const oversizedJcs = canonicalizeJsonToBytes({ value: 'a'.repeat(4_096) });
  assert.throws(
    () => encodeQencContext(
      QENC_CONTEXTS.payloadChunkAad,
      [oversizedJcs, 0, 0, 0, 1],
    ),
    TypeError,
  );
});

test('threshold slot creation reproduces exact wrapped DEK, tag, envelope bytes, and identity', async () => {
  const result = await build();
  assert.equal(result.envelope.manifest.slots[0].wrappedDEK, kat.expected.wrappedDekHex);
  assert.equal(result.envelope.slotSetTag, kat.expected.slotSetTagHex);
  assert.equal(toHex(result.frameBytes), kat.expected.envelopeFrameHex);
  assert.equal(result.reference.digestValue, kat.expected.envelopeId);
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    releaseEligible: result.releaseEligible,
    status: result.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('authenticated slot release occurs only after complete tag verification and is wiped afterward', async () => {
  const envelope = await build();
  let retained;
  const result = await withAuthenticatedDek({
    authorizeSecretWork: true,
    candidates: [{ slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) }],
    consume: (dek, context) => {
      retained = dek;
      assert.equal(toHex(dek), kat.inputs.dek);
      assert.equal(context.slotSetAuthenticated, true);
      assert.deepEqual({ ...context.payloadReference }, payloadRef());
      return 'consumed';
    },
    digestProvider,
    envelopeFrame: envelope.frameBytes,
    operations,
  });
  assert.equal(result, 'consumed');
  assert.ok(retained.every((value) => value === 0), 'consumer DEK view must be wiped after use');
});

test('ML-KEM and threshold OR slots use exact distinct contexts and authenticate one DEK', async () => {
  const mlKem = mlKemInput();
  const envelope = await build([thresholdInput(), mlKem]);
  assert.deepEqual(
    envelope.envelope.manifest.slots.map(({ slotId, slotKind }) => ({ slotId, slotKind })),
    [
      { slotId: mlKem.slotId, slotKind: 'ml-kem-recipient' },
      { slotId: kat.inputs.slotId, slotKind: 'threshold-recovery' },
    ],
  );
  let calls = 0;
  await withAuthenticatedDek({
    authorizeSecretWork: true,
    candidates: [
      { slotId: mlKem.slotId, slotSecret: mlKem.slotSecret },
      { slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) },
    ],
    consume: (dek) => {
      calls += 1;
      assert.equal(toHex(dek), kat.inputs.dek);
    },
    digestProvider,
    envelopeFrame: envelope.frameBytes,
    operations,
  });
  assert.equal(calls, 1, 'equal authenticated candidates must produce one secret callback');
});

test('conflicting candidates never release a DEK even if the provider reports matching tags', async () => {
  const mlKem = mlKemInput();
  const threshold = thresholdInput();
  const envelope = await build([threshold, mlKem]);
  let unwraps = 0;
  let releases = 0;
  await assert.rejects(withAuthenticatedDek({
    authorizeSecretWork: true,
    candidates: [mlKem, threshold].map(({ slotId, slotSecret }) => ({ slotId, slotSecret })),
    consume: () => { releases++; }, digestProvider, envelopeFrame: envelope.frameBytes,
    operations: {
      ...operations,
      unwrapDek: async () => new Uint8Array(32).fill(++unwraps),
      kmac256: async input => input.customization === 'QV-v3 slot-set tag'
        ? fromHex(envelope.envelope.slotSetTag) : operations.kmac256(input),
    },
  }), error => error.code === SLOT_ERROR_CODES.CONFLICTING_DEK);
  assert.equal(unwraps, 2);
  assert.equal(releases, 0);
});

test('slot construction uses unsigned decoded-slotId ordering independent of input order', async () => {
  const prefixes = ['09', '0a', '10', '9f', 'a0', 'ff'];
  const inputs = prefixes.map((prefix, index) => mlKemInput({
    kemCiphertext: prefix.repeat(1_568),
    recipientAcceptanceKeyRef: reference('abcdef'[index]),
    recipientKeyRef: reference('123456'[index]),
    slotId: `${prefix}${'00'.repeat(31)}`,
    slotSecret: new Uint8Array(32).fill(index + 1),
  }));
  const forward = await build(inputs);
  const reverse = await build([...inputs].reverse());
  assert.deepEqual(
    forward.envelope.manifest.slots.map((slot) => slot.slotId.slice(0, 2)),
    prefixes,
  );
  assert.equal(toHex(forward.frameBytes), toHex(reverse.frameBytes));
});

test('local key trials accept exactly 64 candidates and reject 65 before secret provider work', async () => {
  assert.equal(SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT, 64);
  const envelope = await build();
  const accepted = Array.from(
    { length: SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT - 1 },
    (_, index) => absentCandidate(index),
  );
  accepted.push({ slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) });
  assert.equal(await withAuthenticatedDek({
    authorizeSecretWork: true,
    candidates: accepted,
    consume: () => 'accepted',
    digestProvider,
    envelopeFrame: envelope.frameBytes,
    operations,
  }), 'accepted');

  let providerCalls = 0;
  const guarded = defineSlotOperations({
    kmac256: (...args) => { providerCalls += 1; return operations.kmac256(...args); },
    unwrapDek: (...args) => { providerCalls += 1; return operations.unwrapDek(...args); },
    wrapDek: operations.wrapDek,
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: Array.from(
        { length: SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT + 1 },
        (_, index) => absentCandidate(index),
      ),
      consume: () => assert.fail('over-limit consume'),
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations: guarded,
    }),
    slotError(SLOT_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(providerCalls, 0);
});

test('envelope resource limits and provider cancellation retain distinct fail-closed errors', async () => {
  let providerCalls = 0;
  const guarded = defineSlotOperations({
    kmac256: (...args) => { providerCalls += 1; return operations.kmac256(...args); },
    unwrapDek: (...args) => { providerCalls += 1; return operations.unwrapDek(...args); },
    wrapDek: operations.wrapDek,
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) }],
      consume: () => assert.fail('oversized consume'),
      digestProvider,
      envelopeFrame: declaredOversizeEnvelopeFrame(),
      operations: guarded,
    }),
    slotError(SLOT_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(providerCalls, 0);

  const envelope = await build();
  const controller = new AbortController();
  let unwrapCalls = 0;
  const cancelling = defineSlotOperations({
    kmac256: operations.kmac256,
    unwrapDek: async () => {
      unwrapCalls += 1;
      controller.abort();
      throw new Error('provider cancellation');
    },
    wrapDek: operations.wrapDek,
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: [
        { slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) },
        absentCandidate(99),
      ],
      consume: () => assert.fail('cancelled consume'),
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations: cancelling,
      signal: controller.signal,
    }),
    slotError(SLOT_ERROR_CODES.CANCELLED),
  );
  assert.equal(unwrapCalls, 1);
});

test('wrong secret, forced wrong KW output, and slot-tag tamper release no DEK', async () => {
  const envelope = await build();
  const wrong = fromHex(kat.inputs.recoverySecret);
  wrong[0] ^= 1;
  let consumed = 0;
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: wrong }],
      consume: () => { consumed += 1; },
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations,
    }),
    slotError(SLOT_ERROR_CODES.SLOT_NOT_OPENED),
  );

  const forcedOperations = defineSlotOperations({
    kmac256: operations.kmac256,
    unwrapDek: async () => new Uint8Array(32).fill(0xa5),
    wrapDek: operations.wrapDek,
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: wrong }],
      consume: () => { consumed += 1; },
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations: forcedOperations,
    }),
    slotError(SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED),
  );

  const tampered = structuredClone(envelope.envelope);
  tampered.slotSetTag = `${tampered.slotSetTag.slice(0, -2)}00`;
  const tamperedFrame = encodeEnvelopeFrame({
    envelopeBytes: canonicalizeJsonToBytes(tampered),
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) }],
      consume: () => { consumed += 1; },
      digestProvider,
      envelopeFrame: tamperedFrame,
      operations,
    }),
    slotError(SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED),
  );
  assert.equal(consumed, 0);
});

test('secret work requires explicit authorization before unwrap or KMAC work', async () => {
  const envelope = await build();
  let secretOperations = 0;
  const guarded = defineSlotOperations({
    kmac256: (...args) => { secretOperations += 1; return operations.kmac256(...args); },
    unwrapDek: (...args) => { secretOperations += 1; return operations.unwrapDek(...args); },
    wrapDek: operations.wrapDek,
  });
  await assert.rejects(
    withAuthenticatedDek({
      authorizeSecretWork: false,
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) }],
      consume: () => assert.fail('unauthorized consume'),
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations: guarded,
    }),
    slotError(SLOT_ERROR_CODES.POLICY_INELIGIBLE),
  );
  assert.equal(secretOperations, 0);
});

test('duplicate routes and IDs fail before provider work', async () => {
  let providerCalls = 0;
  const guarded = defineSlotOperations({
    kmac256: (...args) => { providerCalls += 1; return operations.kmac256(...args); },
    unwrapDek: operations.unwrapDek,
    wrapDek: (...args) => { providerCalls += 1; return operations.wrapDek(...args); },
  });
  const duplicate = thresholdInput();
  await assert.rejects(
    buildEnvelope({
      archiveId: kat.inputs.archiveId,
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      operations: guarded,
      payloadRef: payloadRef(),
      slots: [thresholdInput(), duplicate],
    }),
    slotError(SLOT_ERROR_CODES.FORMAT_INVALID),
  );
  assert.equal(providerCalls, 0);
});

test('same ML-KEM and acceptance key role fails before provider work', async () => {
  let providerCalls = 0;
  const guarded = defineSlotOperations({
    kmac256: (...args) => { providerCalls += 1; return operations.kmac256(...args); },
    unwrapDek: operations.unwrapDek,
    wrapDek: (...args) => { providerCalls += 1; return operations.wrapDek(...args); },
  });
  const recipientKeyRef = reference('9');
  await assert.rejects(
    buildEnvelope({
      archiveId: kat.inputs.archiveId,
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      operations: guarded,
      payloadRef: payloadRef(),
      slots: [mlKemInput({ recipientAcceptanceKeyRef: recipientKeyRef, recipientKeyRef })],
    }),
    slotError(SLOT_ERROR_CODES.FORMAT_INVALID),
  );
  assert.equal(providerCalls, 0);
});

test('slot creation snapshots caller-owned secrets and references before asynchronous provider work', async () => {
  let releaseWrap;
  let signalWrap;
  const enteredWrap = new Promise((resolve) => { signalWrap = resolve; });
  const wrapGate = new Promise((resolve) => { releaseWrap = resolve; });
  const delayed = defineSlotOperations({
    kmac256: operations.kmac256,
    unwrapDek: operations.unwrapDek,
    wrapDek: async (input) => {
      signalWrap();
      await wrapGate;
      return operations.wrapDek(input);
    },
  });
  const dek = fromHex(kat.inputs.dek);
  const slot = thresholdInput({
    recoveryRouteRef: structuredClone(kat.source.slot.recoveryRouteRef),
    slotSecret: fromHex(kat.inputs.recoverySecret),
  });
  const reference = structuredClone(payloadRef());
  const pending = buildEnvelope({
    archiveId: kat.inputs.archiveId,
    dek,
    digestProvider,
    operations: delayed,
    payloadRef: reference,
    slots: [slot],
  });
  await enteredWrap;
  dek.fill(0);
  slot.slotSecret.fill(0);
  slot.recoveryRouteRef.digestValue = 'ff'.repeat(64);
  reference.digestValue = 'ee'.repeat(64);
  releaseWrap();
  const result = await pending;
  assert.equal(toHex(result.frameBytes), kat.expected.envelopeFrameHex);
});

test('a provider fault ends slot work; only a failed integrity check moves to the next candidate', async () => {
  const envelope = await build();
  const right = { slotId: kat.inputs.slotId, slotSecret: fromHex(kat.inputs.recoverySecret) };
  const wrongSecret = fromHex(kat.inputs.recoverySecret);
  wrongSecret[0] ^= 1;
  const wrong = { slotId: kat.inputs.slotId, slotSecret: wrongSecret };
  const open = async (unwrapDek, candidates) => {
    let consumed = 0;
    const result = await withAuthenticatedDek({
      authorizeSecretWork: true,
      candidates,
      consume: (dek) => { consumed += 1; return toHex(dek); },
      digestProvider,
      envelopeFrame: envelope.frameBytes,
      operations: defineSlotOperations({ kmac256: operations.kmac256, unwrapDek, wrapDek: operations.wrapDek }),
    });
    return { consumed, result };
  };
  // A wrong key is null from the provider, and the next candidate still opens the slot.
  let calls = 0;
  const counted = (input) => { calls += 1; return operations.unwrapDek(input); };
  const opened = await open(counted, [wrong, right]);
  assert.deepEqual(opened, { consumed: 1, result: kat.inputs.dek });
  assert.equal(calls, 2);
  // A thrown fault, of any type, or a malformed result is terminal: no later candidate is tried.
  for (const fault of [
    async () => { throw new TypeError('provider fault'); },
    async () => { throw Object.assign(new Error('provider fault'), { name: 'OperationError' }); },
    async () => new Uint8Array(16),
    async () => undefined,
  ]) {
    calls = 0;
    const faulty = (input) => { calls += 1; return calls === 1 ? fault(input) : operations.unwrapDek(input); };
    await assert.rejects(open(faulty, [right, right]), slotError(SLOT_ERROR_CODES.OPERATION_FAILED));
    assert.equal(calls, 1);
  }
});

test('WebCrypto unwrap reports only a failed integrity check as null', async () => {
  const { subtle } = nodeCrypto.webcrypto;
  const kek = new Uint8Array(32).fill(1);
  const wrappingKey = await subtle.importKey('raw', kek, 'AES-KW', false, ['wrapKey']);
  const dek = await subtle.importKey('raw', new Uint8Array(32).fill(2), 'AES-GCM', true, ['encrypt']);
  const wrappedDek = new Uint8Array(await subtle.wrapKey('raw', dek, wrappingKey, 'AES-KW'));
  assert.deepEqual(await unwrapDekWithWebCrypto({ subtle, kek, wrappedDek }), new Uint8Array(32).fill(2));
  assert.equal(await unwrapDekWithWebCrypto({ subtle, kek: new Uint8Array(32).fill(9), wrappedDek }), null);
  const flipped = Uint8Array.from(wrappedDek);
  flipped[39] ^= 1;
  assert.equal(await unwrapDekWithWebCrypto({ subtle, kek, wrappedDek: flipped }), null);
  // A key the provider cannot import is a fault, not a wrong key.
  await assert.rejects(unwrapDekWithWebCrypto({ subtle, kek: new Uint8Array(31), wrappedDek }),
    (error) => error?.name !== 'OperationError');
});
