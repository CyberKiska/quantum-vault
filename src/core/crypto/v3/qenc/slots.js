import { fromHex, timingSafeEqual, toHex } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { compareV3TypedReferences } from '../digest-profile.js';
import {
  V3_ENVELOPE_PROFILE_ID,
  V3_ENVELOPE_SLOT_SCHEMA,
  V3_ENVELOPE_VERSION,
  V3_ML_KEM_SLOT_SUITE_ID,
  V3_SLOT_SET_PROFILE_ID,
} from '../archive-objects/envelope-manifest.js';
import { V3_ARCHIVE_STATE_CRYPTO_SUITE_ID } from '../archive-objects/archive-state.js';
import { V3_THRESHOLD_SLOT_SUITE_ID } from '../archive-objects/recovery-route.js';
import { V3_QENC_CONTEXTS, encodeExploratoryV3QencContext } from './contexts.js';
import {
  V3_QENC_ERROR_CODES,
  V3QencError,
  encodeExploratoryV3EnvelopeFrame,
  payloadReferenceDigestBytes,
  readExploratoryV3EnvelopeFrame,
} from './framing.js';

export const V3_SLOT_OPERATIONS_STATUS = 'exploratory-disabled';
export const V3_SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT = 64;

export const V3_SLOT_ERROR_CODES = Object.freeze({
  CANCELLED: 'cancelled',
  CONFLICTING_DEK: 'conflicting-dek',
  FORMAT_INVALID: 'format-invalid',
  OPERATION_FAILED: 'operation-failed',
  POLICY_INELIGIBLE: 'policy-ineligible',
  RESOURCE_LIMIT: 'resource-limit',
  SLOT_AUTHENTICATION_FAILED: 'slot-authentication-failed',
  SLOT_NOT_OPENED: 'slot-not-opened',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_SLOT_ERROR_CODES.CANCELLED]: 'V3 slot work was cancelled',
  [V3_SLOT_ERROR_CODES.CONFLICTING_DEK]: 'V3 slot candidates conflict',
  [V3_SLOT_ERROR_CODES.FORMAT_INVALID]: 'V3 slot input is invalid',
  [V3_SLOT_ERROR_CODES.OPERATION_FAILED]: 'V3 slot operation failed',
  [V3_SLOT_ERROR_CODES.POLICY_INELIGIBLE]: 'V3 secret work is not authorized',
  [V3_SLOT_ERROR_CODES.RESOURCE_LIMIT]: 'V3 slot resource limit exceeded',
  [V3_SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED]: 'V3 slot set did not authenticate',
  [V3_SLOT_ERROR_CODES.SLOT_NOT_OPENED]: 'V3 slot did not open',
  [V3_SLOT_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 slot suite is unsupported',
});

export class V3SlotError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 slot error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3SlotError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3SlotError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(V3_SLOT_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
}

function bytes(value, length) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

function lowerHex(value, length) {
  if (typeof value !== 'string'
    || value.length !== length * 2
    || !/^[0-9a-f]+$/.test(value)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  return value;
}

function typedReference(value, objectType) {
  exactKeys(value, ['digestAlgorithm', 'digestValue', 'objectType']);
  if (value.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || value.objectType !== objectType
    || !/^[0-9a-f]{128}$/.test(value.digestValue)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  return value;
}

function wipe(...values) {
  for (const value of values) if (value instanceof Uint8Array) value.fill(0);
}

function normalizeOperations(operations) {
  exactKeys(operations, [
    'conformingBytesEnabled',
    'kmac256',
    'operationallyEnabled',
    'productionEligible',
    'releaseEligible',
    'status',
    'unwrapDek',
    'wrapDek',
  ]);
  if (operations.status !== V3_SLOT_OPERATIONS_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || typeof operations.kmac256 !== 'function'
    || typeof operations.unwrapDek !== 'function'
    || typeof operations.wrapDek !== 'function') fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  return operations;
}

// unwrapDek resolves to the 32-byte DEK, or to null when the AES-256-KW integrity check fails:
// that key does not open the slot, and the next candidate may be tried. Any other outcome, a
// thrown error or a malformed result, is a provider fault and ends the slot work; it never falls
// through to another candidate.
export function defineExploratoryV3SlotOperations({ kmac256, unwrapDek, wrapDek }) {
  if (typeof kmac256 !== 'function' || typeof unwrapDek !== 'function' || typeof wrapDek !== 'function') {
    throw new TypeError('slot operations must be functions');
  }
  return Object.freeze({
    conformingBytesEnabled: false,
    kmac256,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_SLOT_OPERATIONS_STATUS,
    unwrapDek,
    wrapDek,
  });
}

// AES-256-KW unwrap through WebCrypto under that contract. WebCrypto reports a failed integrity
// check only as an OperationError from unwrapKey, so that one outcome becomes null. A fault in
// the same cipher operation is indistinguishable from it there; the provider preflight's
// known-answer unwrap bounds that residual. Key import, export and every other error stay faults.
export async function unwrapExploratoryV3DekWithWebCrypto({ subtle, kek, wrappedDek }) {
  const wrappingKey = await subtle.importKey('raw', kek, 'AES-KW', false, ['unwrapKey']);
  let handle;
  try {
    handle = await subtle.unwrapKey('raw', wrappedDek, wrappingKey, 'AES-KW', { name: 'AES-GCM' }, true, ['encrypt']);
  } catch (error) {
    if (error?.name === 'OperationError') return null;
    throw error;
  }
  return new Uint8Array(await subtle.exportKey('raw', handle));
}

function slotContext({ archiveId, payloadRef, slot }) {
  const common = [
    3,
    V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
    slot.slotSuiteId,
    slot.slotKind,
    fromHex(archiveId),
    payloadReferenceDigestBytes(payloadRef),
    fromHex(slot.slotId),
  ];
  if (slot.slotKind === 'threshold-recovery') {
    return encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotKekThreshold, [
      ...common,
      fromHex(slot.recoveryRouteRef.digestValue),
      'wrap-dek',
    ]);
  }
  return encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotKekMlKem, [
    ...common,
    fromHex(slot.recipientKeyRef.digestValue),
    fromHex(slot.recipientAcceptanceKeyRef.digestValue),
    fromHex(slot.kemCiphertext),
    'wrap-dek',
  ]);
}

async function kmac(operations, key, input, customization, signal) {
  checkCancelled(signal);
  let output;
  const keyInput = Uint8Array.from(key);
  const messageInput = Uint8Array.from(input);
  try {
    output = await operations.kmac256({
      customization,
      input: messageInput,
      key: keyInput,
      outputBytes: 32,
      signal,
    });
  } catch (error) {
    if (signal?.aborted) fail(V3_SLOT_ERROR_CODES.CANCELLED);
    if (error instanceof V3SlotError) throw error;
    fail(V3_SLOT_ERROR_CODES.OPERATION_FAILED);
  } finally {
    wipe(keyInput, messageInput);
  }
  checkCancelled(signal);
  if (!(output instanceof Uint8Array) || output.byteLength !== 32) {
    wipe(output);
    fail(V3_SLOT_ERROR_CODES.OPERATION_FAILED);
  }
  return output;
}

function validateSlotInput(input) {
  if (input?.slotKind === 'threshold-recovery') {
    exactKeys(input, ['recoveryRouteRef', 'slotId', 'slotKind', 'slotSecret']);
    lowerHex(input.slotId, 32);
    typedReference(input.recoveryRouteRef, 'recovery-route');
    bytes(input.slotSecret, 32);
    return;
  }
  if (input?.slotKind === 'ml-kem-recipient') {
    exactKeys(input, [
      'kemCiphertext', 'recipientAcceptanceKeyRef', 'recipientKeyRef', 'slotId', 'slotKind',
      'slotSecret',
    ]);
    lowerHex(input.slotId, 32);
    lowerHex(input.kemCiphertext, 1_568);
    typedReference(input.recipientKeyRef, 'public-key');
    typedReference(input.recipientAcceptanceKeyRef, 'public-key');
    if (compareV3TypedReferences(input.recipientKeyRef, input.recipientAcceptanceKeyRef)) {
      fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
    }
    bytes(input.slotSecret, 32);
    return;
  }
  fail(V3_SLOT_ERROR_CODES.UNSUPPORTED_SUITE);
}

function skeletonSlot(input) {
  if (input.slotKind === 'threshold-recovery') {
    return {
      recoveryRouteRef: input.recoveryRouteRef,
      schema: V3_ENVELOPE_SLOT_SCHEMA,
      slotId: input.slotId,
      slotKind: input.slotKind,
      slotSuiteId: V3_THRESHOLD_SLOT_SUITE_ID,
      version: V3_ENVELOPE_VERSION,
    };
  }
  return {
    kemCiphertext: input.kemCiphertext,
    recipientAcceptanceKeyRef: input.recipientAcceptanceKeyRef,
    recipientKeyRef: input.recipientKeyRef,
    schema: V3_ENVELOPE_SLOT_SCHEMA,
    slotId: input.slotId,
    slotKind: input.slotKind,
    slotSuiteId: V3_ML_KEM_SLOT_SUITE_ID,
    version: V3_ENVELOPE_VERSION,
  };
}

function manifestFor({ archiveId, payloadRef, slots }) {
  return {
    archiveId,
    cryptoSuiteId: V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
    payloadRef,
    schema: 'quantum-vault-envelope-manifest/v3',
    slotSetProfileId: V3_SLOT_SET_PROFILE_ID,
    slots,
    version: V3_ENVELOPE_VERSION,
  };
}

async function calculateSlotSetTag({ archiveId, dek, manifest, operations, payloadRef, signal }) {
  const tagKeyContext = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotSetTagKey, [
    3,
    V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
    V3_SLOT_SET_PROFILE_ID,
    fromHex(archiveId),
    payloadReferenceDigestBytes(payloadRef),
  ]);
  let tagKey;
  try {
    tagKey = await kmac(operations, dek, tagKeyContext, 'QV-v3 slot-set tag key', signal);
    const tagInput = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotSetTag, [
      3,
      V3_ARCHIVE_STATE_CRYPTO_SUITE_ID,
      V3_SLOT_SET_PROFILE_ID,
      fromHex(archiveId),
      payloadReferenceDigestBytes(payloadRef),
      manifest,
    ]);
    return await kmac(operations, tagKey, tagInput, 'QV-v3 slot-set tag', signal);
  } finally {
    wipe(tagKey);
  }
}

function validateSlotSetBeforeCrypto(inputs) {
  if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 255) {
    fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  }
  for (const input of inputs) validateSlotInput(input);
  const sorted = [...inputs].sort((left, right) => (
    left.slotId < right.slotId ? -1 : left.slotId > right.slotId ? 1 : 0
  ));
  const ids = new Set();
  const routes = new Set();
  const recipients = new Set();
  for (const input of sorted) {
    if (ids.has(input.slotId)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
    ids.add(input.slotId);
    if (input.slotKind === 'threshold-recovery') {
      if (routes.has(input.recoveryRouteRef.digestValue)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
      routes.add(input.recoveryRouteRef.digestValue);
    } else {
      if (recipients.has(input.recipientKeyRef.digestValue)) fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
      recipients.add(input.recipientKeyRef.digestValue);
    }
  }
  return sorted;
}

function copyReference(reference) {
  return Object.freeze({
    digestAlgorithm: reference.digestAlgorithm,
    digestValue: reference.digestValue,
    objectType: reference.objectType,
  });
}

function snapshotSlotInput(input) {
  if (input.slotKind === 'threshold-recovery') {
    return Object.freeze({
      recoveryRouteRef: copyReference(input.recoveryRouteRef),
      slotId: input.slotId,
      slotKind: input.slotKind,
      slotSecret: Uint8Array.from(input.slotSecret),
    });
  }
  return Object.freeze({
    kemCiphertext: input.kemCiphertext,
    recipientAcceptanceKeyRef: copyReference(input.recipientAcceptanceKeyRef),
    recipientKeyRef: copyReference(input.recipientKeyRef),
    slotId: input.slotId,
    slotKind: input.slotKind,
    slotSecret: Uint8Array.from(input.slotSecret),
  });
}

export async function buildExploratoryV3Envelope({
  archiveId,
  dek,
  digestProvider,
  operations: candidateOperations,
  payloadRef,
  signal,
  slots: slotInputs,
}) {
  checkCancelled(signal);
  lowerHex(archiveId, 32);
  typedReference(payloadRef, 'immutable-payload');
  bytes(dek, 32);
  const operations = normalizeOperations(candidateOperations);
  const inputs = validateSlotSetBeforeCrypto(slotInputs).map(snapshotSlotInput);
  const dekSnapshot = Uint8Array.from(dek);
  const payloadReference = copyReference(payloadRef);
  const slots = [];
  try {
    for (const input of inputs) {
      checkCancelled(signal);
      const slot = skeletonSlot(input);
      let kek;
      let wrapped;
      let dekInput;
      let kekInput;
      try {
        kek = await kmac(operations, input.slotSecret, slotContext({
          archiveId,
          payloadRef: payloadReference,
          slot,
        }), 'QV-v3 slot KEK', signal);
        dekInput = Uint8Array.from(dekSnapshot);
        kekInput = Uint8Array.from(kek);
        wrapped = await operations.wrapDek({
          dek: dekInput,
          kek: kekInput,
          signal,
        });
        checkCancelled(signal);
        bytes(wrapped, 40);
        slots.push(Object.freeze({ ...slot, wrappedDEK: toHex(wrapped) }));
      } catch (error) {
        if (signal?.aborted) fail(V3_SLOT_ERROR_CODES.CANCELLED);
        if (error instanceof V3SlotError) throw error;
        fail(V3_SLOT_ERROR_CODES.OPERATION_FAILED);
      } finally {
        wipe(dekInput, kek, kekInput, wrapped);
      }
    }
    const manifest = manifestFor({ archiveId, payloadRef: payloadReference, slots });
    let tag;
    try {
      tag = await calculateSlotSetTag({
        archiveId,
        dek: dekSnapshot,
        manifest,
        operations,
        payloadRef: payloadReference,
        signal,
      });
      const envelope = {
        envelopeProfileId: V3_ENVELOPE_PROFILE_ID,
        manifest,
        slotSetTag: toHex(tag),
      };
      const frame = encodeExploratoryV3EnvelopeFrame({
        envelopeBytes: canonicalizeJsonToBytes(envelope),
      });
      const parsed = readExploratoryV3EnvelopeFrame({ bytes: frame, digestProvider, signal });
      return Object.freeze({
        conformingBytesEnabled: false,
        envelope,
        get frameBytes() { return parsed.bytes; },
        operationallyEnabled: false,
        productionEligible: false,
        reference: parsed.reference,
        releaseEligible: false,
        status: V3_SLOT_OPERATIONS_STATUS,
      });
    } finally {
      wipe(tag);
    }
  } finally {
    wipe(dekSnapshot, ...inputs.map((input) => input.slotSecret));
  }
}

async function tryCandidate({ candidate, envelope, operations, payloadRef, signal }) {
  lowerHex(candidate?.slotId, 32);
  const slot = envelope.manifest.slots.find((entry) => entry.slotId === candidate.slotId);
  if (!slot) return Object.freeze({ status: 'not-opened' });
  const secret = Uint8Array.from(bytes(candidate?.slotSecret, 32));
  let kek;
  let dek;
  let kekInput;
  let tag;
  let wrappedInput;
  try {
    kek = await kmac(operations, secret, slotContext({
      archiveId: envelope.manifest.archiveId,
      payloadRef,
      slot,
    }), 'QV-v3 slot KEK', signal);
    try {
      kekInput = Uint8Array.from(kek);
      wrappedInput = fromHex(slot.wrappedDEK);
      dek = await operations.unwrapDek({
        kek: kekInput,
        signal,
        wrappedDek: wrappedInput,
      });
    } catch {
      checkCancelled(signal);
      fail(V3_SLOT_ERROR_CODES.OPERATION_FAILED);
    }
    checkCancelled(signal);
    if (dek === null) return Object.freeze({ status: 'not-opened' });
    if (!(dek instanceof Uint8Array) || dek.byteLength !== 32) {
      wipe(dek);
      fail(V3_SLOT_ERROR_CODES.OPERATION_FAILED);
    }
    tag = await calculateSlotSetTag({
      archiveId: envelope.manifest.archiveId,
      dek,
      manifest: envelope.manifest,
      operations,
      payloadRef,
      signal,
    });
    if (!timingSafeEqual(tag, fromHex(envelope.slotSetTag))) {
      return Object.freeze({ status: 'authentication-failed' });
    }
    return Object.freeze({ dek: Uint8Array.from(dek), status: 'authenticated' });
  } finally {
    wipe(secret, kek, kekInput, dek, tag, wrappedInput);
  }
}

export async function withExploratoryV3AuthenticatedDek({
  authorizeSecretWork,
  candidates,
  consume,
  digestProvider,
  envelopeFrame,
  operations: candidateOperations,
  signal,
}) {
  checkCancelled(signal);
  let parsed;
  try {
    parsed = readExploratoryV3EnvelopeFrame({ bytes: envelopeFrame, digestProvider, signal });
  } catch (error) {
    if (error instanceof V3QencError) {
      if (error.code === V3_QENC_ERROR_CODES.CANCELLED) fail(V3_SLOT_ERROR_CODES.CANCELLED);
      if (error.code === V3_QENC_ERROR_CODES.RESOURCE_LIMIT) fail(V3_SLOT_ERROR_CODES.RESOURCE_LIMIT);
      if (error.code === V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE) fail(V3_SLOT_ERROR_CODES.UNSUPPORTED_SUITE);
      fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  if (authorizeSecretWork !== true) fail(V3_SLOT_ERROR_CODES.POLICY_INELIGIBLE);
  if (!Array.isArray(candidates) || candidates.length < 1
    || typeof consume !== 'function') fail(V3_SLOT_ERROR_CODES.FORMAT_INVALID);
  if (candidates.length > V3_SLOT_LOCAL_KEY_TRIAL_MAXIMUM_COUNT) {
    fail(V3_SLOT_ERROR_CODES.RESOURCE_LIMIT);
  }
  const operations = normalizeOperations(candidateOperations);
  for (const candidate of candidates) {
    lowerHex(candidate?.slotId, 32);
    bytes(candidate?.slotSecret, 32);
  }
  const candidateSnapshots = candidates.map((candidate) => {
    return Object.freeze({
      slotId: candidate.slotId,
      slotSecret: Uint8Array.from(bytes(candidate.slotSecret, 32)),
    });
  });
  const { document: parsedDocument } = parsed;
  const envelope = parsedDocument.value;
  const authenticated = [];
  let authenticationFailed = false;
  try {
    for (const candidate of candidateSnapshots) {
      checkCancelled(signal);
      const result = await tryCandidate({
        candidate,
        envelope,
        operations,
        payloadRef: envelope.manifest.payloadRef,
        signal,
      });
      if (result.status === 'authenticated') authenticated.push(result.dek);
      if (result.status === 'authentication-failed') authenticationFailed = true;
    }
    if (authenticated.length === 0) {
      fail(authenticationFailed
        ? V3_SLOT_ERROR_CODES.SLOT_AUTHENTICATION_FAILED
        : V3_SLOT_ERROR_CODES.SLOT_NOT_OPENED);
    }
    const first = authenticated[0];
    if (authenticated.some((candidate) => !timingSafeEqual(first, candidate))) {
      fail(V3_SLOT_ERROR_CODES.CONFLICTING_DEK);
    }
    checkCancelled(signal);
    const consumerDek = Uint8Array.from(first);
    try {
      return await consume(consumerDek, Object.freeze({
        envelopeReference: parsed.reference,
        payloadReference: envelope.manifest.payloadRef,
        slotSetAuthenticated: true,
      }));
    } finally {
      wipe(consumerDek);
    }
  } finally {
    wipe(
      ...authenticated,
      ...candidateSnapshots.map((candidate) => candidate.slotSecret),
    );
  }
}
