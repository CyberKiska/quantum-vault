import { fromHex, timingSafeEqual } from '../../bytes.js';
import {
  V3_QENC_CONTEXTS,
  encodeExploratoryV3LocalRollbackSpoolRecordAad,
  encodeExploratoryV3QencContext,
  encodeExploratoryV3SealedCarrierContext,
} from '../qenc/contexts.js';
import {
  checkV3M2Cancellation,
  requireUnsharedBytes,
} from './common.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';

export const V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS = Object.freeze({
  'aes-256-gcm-decrypt': 2,
  'aes-256-gcm-encrypt': 1,
  'aes-256-kw-unwrap-32': 1,
  'kmac256-l256': 5,
  'kmac256-l64': 1,
  'random-bytes': 1,
});

export const V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS = Object.freeze({
  'aes-256-gcm-decrypt': 3,
  'aes-256-gcm-encrypt': 1,
  'aes-256-kw-unwrap-32': 1,
  'kmac256-l256': 9,
  'kmac256-l64': 2,
  'ml-kem-1024-decapsulate': 1,
  'ml-kem-1024-encapsulate': 1,
  'ml-kem-1024-seed-expand': 1,
  'random-bytes': 1,
});
export const V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE = Object.freeze([
  'slot:kmac256-l256',
  'slot:aes-256-kw-unwrap-32',
  'slot:kmac256-l256',
  'slot:kmac256-l256',
  'payload:kmac256-l256',
  'payload:kmac256-l256',
  'payload:kmac256-l64',
  'payload:aes-256-gcm-decrypt',
  'transactional-spool:aes-256-gcm-encrypt',
  'transactional-spool:aes-256-gcm-decrypt',
  'transactional-spool:random-bytes',
]);
export const V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE = Object.freeze([
  ...V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  'carrier:ml-kem-1024-seed-expand',
  'carrier:ml-kem-1024-encapsulate',
  'carrier:ml-kem-1024-decapsulate',
  'carrier:kmac256-l256',
  'carrier:kmac256-l256',
  'carrier:kmac256-l256',
  'carrier:kmac256-l64',
  'carrier:kmac256-l256',
  'carrier:aes-256-gcm-decrypt',
]);

const text = new TextEncoder();
const PREFLIGHT_RECEIPTS = new WeakMap();
const PREFLIGHT_PLANS = new WeakMap();
const CAPSULE_PREFLIGHT_RECEIPTS = new WeakMap();
const DIGEST_PROVIDER_FIELDS = Object.freeze([
  'conformingBytesEnabled',
  'createStream',
  'format',
  'oneShot',
  'operationallyEnabled',
  'productionEligible',
  'providerId',
  'releaseEligible',
  'status',
]);
const COMPOSITION = Object.freeze({
  aadSha3_512: '3476108edbd53e763b102d653fe3d1ab8efdaf0fec629902479e3d13f21e420365aafb4758f34b8c36de84e97fd57d5aaaed4f1045eeef6c0b765c056889e448',
  archiveId: '11'.repeat(32),
  ciphertext: 'e9a4fb3fcc3632c8953729b5d113c95402125106c93d06a42f5b8a9a11202916f0661429d5ea29793599',
  dek: '00'.repeat(31) + '01',
  gcmTag: 'f9345a1ae419768e7e2451c46d9f8f83',
  kek: '83325d8381af4df13431e27c26523c1254c1c9aa11476f5ea5fb500c3ebcffed',
  kenc: 'fbf9d0856e5085b38e32adba383665e61ec93fff9dc0abc19ad55b84b7390fda',
  kiv: 'c89f1dc5d307abf0bc04fd6e52286504ea1d38938056900c2de26f251f08e8ff',
  kslotTag: '55f11bb28dd2d0244fe95b9024300fbc7407d153099e9b852f99a200e0995474',
  noncePrefix: '7c1cf2ab393e1fac',
  payloadContextSha3_512: '1f6710c1bbd211162f9d7d14f6162c64ab730f6cd0f7ed9e808fb32059d292f4635e21ce84211c8a47a2a3af015074fc6a42029d3c1211280e7f5156a8eee90f',
  payloadDomain: '22'.repeat(32),
  payloadId: '5692d374b2c1000d67bc5eaa39fb17e4b7308bed2f91d8b14885ed9fac8892a5d742d6e8a340270cbd17c460e0c85aecee73fc72b5c131b2d5697e9639e77f1d',
  plaintext: '5175616e74756d205661756c742076332063616e64696461746520636f6d706f736974696f6e204b4154',
  recoveryRouteDigest: '55'.repeat(64),
  recoverySecret: '33'.repeat(32),
  slotContextSha3_512: 'ef9fefc98269cb2b4dcb8e6f5288dfab07dafdd21698bab8fe6b50f59ff83ce87ff18605a174419542dceb5421329e6abc4bebb373f5db915d17dbb41008485d',
  slotId: '44'.repeat(32),
  slotSetTag: '9ab2fd730542065d851c37d5c3b70f22cad8acdd887f727e179668a7fbe6e924',
  slotTagInputSha3_512: '265b111674f4924c608919879c5ccbd5d8aed9ab26342c9cd9061f1b21616556f4b64be14ec671ee1ce9660d0aab68262d05518877444597fc9f9950407fcf74',
  slotTagKeyContextSha3_512: '1549a5cb5dbc6b1a6c4eb4bbb3faf30d3a249b1f9f8fd9f85a68fbe7cea734338c9cba423312ed6f63dfd23e512e95b7a828918c7ac1511be818df64997fba6c',
  wrappedDek: '93e668ba1b237acf0370b86c2c3ac7e85aae15af3d70b0208892da09034fc145203f9f1b480d269e',
});

const SPOOL = Object.freeze({
  aadSha3_512: 'c4008f85fbc75018a7439ce38b7e136b22647f53358d689e88656cc37bb0b4fb3c07e9c56b4e70084a34bb39d3c6bcbc997507a6707e4c0bfbe5dc5b6f8b9744',
  ciphertext: 'af0fc3de621f1e4ab41eb6b4ff065ac5cab825bdefa22ffbaeeb3e0ce57de460dd',
  key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  nonce: 'a0a1a2a3a4a5a6a700000000',
  plaintext: '51562d76332d6c6f63616c2d73706f6f6c2d4b41542d7265636f72642d30303031',
  sourceBinding: '9d3066eed703b0f920f484aea68a5adb0fc46ef7bbb84ff3e859d5b74b1054a76055f3664a132e9e6d264b2976082b4b5847190d9bfb4092474fffe79da007b7',
  tag: '9c108bcf2dd926145f860af727d30b37',
});

const SEALED = Object.freeze({
  aadSha3_512: '4c1bdf48482a3297f50e8d2cb599dcdbff8d836ead86fcac8fa55c89bf7d38ca8dbe2ef611e1399e3fa18f91535f8612b8c453f09e8fb7ea20c17cd1098dd0a4',
  ivKey: 'bb9a975cb7df98105cd520bc942a6a4f3f1dcad8c95f0768179c35c674fbec76',
  keyCheck: 'b129a037741334f8109e5e44a4c602c655a2ad0d41ab27b62d9c38a7681e05b3',
  keyContextSha3_512: '5921de2f2eaa55b94d0118536e5b0eeba8799ee241af2372ac2697a55d2d23532378e144d226f034c3993213c9b4885cd5e9edcc0419e9c889d7271c0e4bb31f',
  noncePrefix: '2c39990c5d035e01',
  plaintextSha3_512: '46508c63a6991fab8efce00613cf768ce469276759d37141c28fb4a5d9b5b24e82ab33832ec5abe151871cf39a1c615fd992fb949d2d5fac21e918229029b364',
  recordKey: '8f60643247abe123a43e422017b750d4f17a5ab6ce96b61e2deaf9f86335775c',
  recordKeyContextSha3_512: '7cc25cef4dbe95042c937d53a6987a5ddcf3b55e05ddf210fcf009364365a00c52ffa164f256a7f26931b9bd33030f8e8500d9235bbbfdc61fec02c147cfb9ea',
  recordRoot: '99a0091543b8627c8aeaeae06878db927e8eed5352d3dc96476c73dd799a3a8e',
  sharedSecret: '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f',
  tag: '73d05280ce2c35d9390dce6b7706fc86',
});

const ML_KEM = Object.freeze({
  ciphertextBase64: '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',
  ciphertextSha3_512: '0b9ddac8f64ab278f35b9ee6e86235cfd5dee3a259b525c02aa93c121194f2e1a31a6d7126272541dfda9fc61a7ad7ca9bfed3013a04b0d69971a9992463713b',
  privateKeySha3_512: 'a1d0bd1cc897b8d250bb45a124abb059df5a3d8f26430675c57b3a46417e053667b3682c7940768e2c8e44a5e016c34ee9dd4a10ba80d89c6d5ae3cdc63cf3af',
  publicKeySha3_512: '51557ffe635255199247df6ce698ff688c3f56e5def423533d543e34dce39d02930b358c150f4300920df104d85b9f62f3a0f525d11c9bb88162a21d36d5af6f',
  sharedSecret: 'c5960fa68784df41af3d9defaf85b76c6363d85595a3c8603a7e1be0ef697ffc',
});

// Public, nonsecret constants exported only so corpus/static gates can prove that
// the browser-safe checked-in mirror has not drifted from its JSON authority.
export const V3_M2_RECOVERY_PROVIDER_PREFLIGHT_VECTOR_SNAPSHOT = Object.freeze({
  composition: COMPOSITION,
  mlKem: ML_KEM,
  qvcsCallCounts: V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
  qvcsTrace: V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  qvctCallCounts: V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
  qvctTrace: V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  randomProbeBytes: 40,
  sealed: SEALED,
  spool: SPOOL,
});

function wipe(...values) {
  for (const value of values) if (value instanceof Uint8Array) value.fill(0);
}

function snapshotDigestProvider(digestProvider) {
  if (!digestProvider || typeof digestProvider !== 'object') {
    throw new TypeError('recovery digest provider is invalid');
  }
  let snapshot;
  try {
    snapshot = Object.freeze(Object.fromEntries(
      DIGEST_PROVIDER_FIELDS.map((field) => [field, digestProvider[field]]),
    ));
    assertV3ExploratoryDigestProvider(snapshot);
  } catch {
    throw new TypeError('recovery digest provider is invalid');
  }
  return Object.freeze({
    digestProvider,
    functions: Object.freeze({
      createStream: snapshot.createStream,
      oneShot: snapshot.oneShot,
    }),
    snapshot,
  });
}

function digestProviderMatches(role, digestProvider) {
  return role?.digestProvider === digestProvider;
}

function stableDigestProvider(role) {
  return role.snapshot;
}

function createReceipt(planState, digest) {
  const receipt = Object.freeze({});
  PREFLIGHT_RECEIPTS.set(receipt, Object.freeze({
    digest,
    plan: planState,
  }));
  return receipt;
}

function requireFunctions(value, names, label) {
  if (!value || typeof value !== 'object'
    || names.some((name) => typeof value[name] !== 'function')) {
    throw new TypeError(`${label} recovery provider operations are invalid`);
  }
}

function snapshotRole(operations, functionNames) {
  return Object.freeze({
    functions: Object.freeze(Object.fromEntries(
      functionNames.map((name) => [name, operations[name]]),
    )),
    operations,
  });
}

function roleMatches(role, operations) {
  return role.operations === operations
    && Object.entries(role.functions).every(([name, operation]) => (
      operations?.[name] === operation
    ));
}

function captureOperationBundle(operations) {
  if (!operations || typeof operations !== 'object' || Array.isArray(operations)) {
    throw new TypeError('recovery provider operation bundle is invalid');
  }
  return Object.freeze({ ...operations });
}

function roleMatchesSnapshot(role, operations, snapshot) {
  return role?.operations === operations
    && Object.entries(role.functions).every(([name, operation]) => (
      snapshot?.[name] === operation
    ));
}

function planRole(plan, role) {
  if (!['carrier', 'payload', 'slot', 'transactionalSpool'].includes(role)) {
    throw new TypeError('recovery provider role is invalid');
  }
  return plan?.[role];
}

export function createExploratoryV3RecoveryProviderPlan({
  carrierKind,
  carrierOperations,
  payloadOperations = carrierOperations,
  slotOperations = carrierOperations,
  transactionalSpoolOperations = carrierOperations,
}) {
  if (!['qvct', 'qvcs'].includes(carrierKind)) {
    throw new TypeError('recovery provider plan carrier kind is invalid');
  }
  requireFunctions(carrierOperations, carrierKind === 'qvcs'
    ? ['decapsulate', 'decryptRecord', 'encapsulate', 'kmac256', 'seedExpand']
    : [], 'carrier');
  requireFunctions(payloadOperations, ['decryptRecord', 'encryptRecord', 'kmac256'], 'payload');
  requireFunctions(slotOperations, ['kmac256', 'unwrapDek'], 'slot');
  requireFunctions(
    transactionalSpoolOperations,
    ['decryptRecord', 'encryptRecord', 'randomBytes'],
    'transactional spool',
  );
  const plan = Object.freeze({});
  PREFLIGHT_PLANS.set(plan, Object.freeze({
    carrier: snapshotRole(carrierOperations, carrierKind === 'qvcs'
      ? ['decapsulate', 'decryptRecord', 'encapsulate', 'kmac256', 'seedExpand'] : []),
    carrierKind,
    carrierOperations,
    payload: snapshotRole(
      payloadOperations, ['decryptRecord', 'encryptRecord', 'kmac256'],
    ),
    slot: snapshotRole(slotOperations, ['kmac256', 'unwrapDek']),
    transactionalSpool: snapshotRole(
      transactionalSpoolOperations, ['decryptRecord', 'encryptRecord', 'randomBytes'],
    ),
  }));
  return plan;
}

function selectPlan({ carrierKind, operationSnapshot, operations, recoveryProviderPlan }) {
  const plan = recoveryProviderPlan ?? createExploratoryV3RecoveryProviderPlan({
    carrierKind, carrierOperations: operations,
  });
  const state = PREFLIGHT_PLANS.get(plan);
  if (state?.carrierKind !== carrierKind
    || !roleMatchesSnapshot(state.carrier, operations, operationSnapshot)) {
    throw new TypeError('recovery provider plan does not bind the carrier operations');
  }
  return state;
}

export function bindExploratoryV3RecoveryProviderPlanOperationRole({
  carrierKind,
  operations,
  recoveryProviderPlan,
  role,
}) {
  const plan = PREFLIGHT_PLANS.get(recoveryProviderPlan);
  const snapshot = captureOperationBundle(operations);
  if (plan?.carrierKind !== carrierKind
    || !roleMatchesSnapshot(planRole(plan, role), operations, snapshot)) {
    throw new TypeError('recovery provider plan role binding is invalid');
  }
  return snapshot;
}

export function isExploratoryV3RecoveryProviderPlanBinding({
  carrierKind,
  carrierOperations,
  payloadOperations,
  recoveryProviderPlan,
  slotOperations,
  transactionalSpoolOperations,
}) {
  const plan = PREFLIGHT_PLANS.get(recoveryProviderPlan);
  return plan?.carrierKind === carrierKind
    && roleMatches(plan.carrier, carrierOperations)
    && (payloadOperations === undefined || roleMatches(plan.payload, payloadOperations))
    && (slotOperations === undefined || roleMatches(plan.slot, slotOperations))
    && (transactionalSpoolOperations === undefined
      || roleMatches(plan.transactionalSpool, transactionalSpoolOperations));
}

export function isExploratoryV3RecoveryProviderPreflightReceipt({
  carrierKind, digestProvider, operationSnapshot, operations, receipt,
}) {
  const retained = PREFLIGHT_RECEIPTS.get(receipt);
  let snapshot;
  try { snapshot = operationSnapshot ?? captureOperationBundle(operations); } catch { return false; }
  return retained?.plan.carrierKind === carrierKind
    && digestProviderMatches(retained.digest, digestProvider)
    && roleMatchesSnapshot(retained.plan.carrier, operations, snapshot);
}

export function bindExploratoryV3RecoveryDigestProvider({ digestProvider, receipt }) {
  const retained = PREFLIGHT_RECEIPTS.get(receipt);
  if (!digestProviderMatches(retained?.digest, digestProvider)) {
    throw new TypeError('recovery digest provider does not match preflight');
  }
  return stableDigestProvider(retained.digest);
}

export function bindExploratoryV3RecoveryProviderPreflightReceipt({
  carrierKind, digestProvider, operationSnapshot, operations, receipt, verifiedCapsule,
}) {
  if ((typeof verifiedCapsule !== 'object' && typeof verifiedCapsule !== 'function')
    || verifiedCapsule === null
    || !isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind, digestProvider, operationSnapshot, operations, receipt,
    })) throw new TypeError('invalid recovery provider preflight binding');
  CAPSULE_PREFLIGHT_RECEIPTS.set(verifiedCapsule, receipt);
  return true;
}

export function bindExploratoryV3RecoveryProviderOperationRole({
  digestProvider,
  operationSnapshot: suppliedOperationSnapshot,
  operations,
  receipt,
  role,
}) {
  const retained = PREFLIGHT_RECEIPTS.get(receipt);
  const snapshot = suppliedOperationSnapshot ?? captureOperationBundle(operations);
  if (!digestProviderMatches(retained?.digest, digestProvider)
    || !roleMatchesSnapshot(planRole(retained?.plan, role), operations, snapshot)) {
    throw new TypeError('recovery provider operation role does not match preflight');
  }
  return snapshot;
}

export function recoveryProviderPreflightReceiptForCapsules(capsules) {
  if (!Array.isArray(capsules) || capsules.length === 0) {
    throw new TypeError('recovery provider preflight binding is absent');
  }
  const receipt = CAPSULE_PREFLIGHT_RECEIPTS.get(capsules[0]);
  if (receipt === undefined) {
    throw new TypeError('recovery provider preflight binding is absent');
  }
  if (capsules.some((capsule) => CAPSULE_PREFLIGHT_RECEIPTS.get(capsule) !== receipt)) {
    throw new TypeError('mixed recovery provider preflight binding');
  }
  return receipt;
}

export function isExploratoryV3RecoveryProviderOperationBinding({
  digestProvider,
  payloadOperations,
  receipt,
  slotOperations,
  transactionalSpoolOperations,
}) {
  const retained = PREFLIGHT_RECEIPTS.get(receipt);
  if (retained === undefined || !digestProviderMatches(retained.digest, digestProvider)) {
    return false;
  }
  const { plan } = retained;
  if (slotOperations !== undefined
    && !roleMatches(plan.slot, slotOperations)) return false;
  if (payloadOperations !== undefined
    && !roleMatches(plan.payload, payloadOperations)) return false;
  if (transactionalSpoolOperations !== undefined
    && !roleMatches(plan.transactionalSpool, transactionalSpoolOperations)) return false;
  return slotOperations !== undefined
    || payloadOperations !== undefined
    || transactionalSpoolOperations !== undefined;
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) {
    throw new Error('provider preflight output shape mismatch');
  }
}

function fromBase64(value) {
  const decoded = atob(value);
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

function createOperationCounter(testOnlyWorkCounter) {
  return { calls: {}, role: 'unassigned', testOnlyWorkCounter, trace: [] };
}

function bump(counter, operationId) {
  counter.calls[operationId] = (counter.calls[operationId] ?? 0) + 1;
  counter.trace.push(`${counter.role}:${operationId}`);
  if (counter.testOnlyWorkCounter === undefined) return;
  const calls = counter.testOnlyWorkCounter.recoveryProviderPreflightOperationCalls ??= {};
  calls[operationId] = (calls[operationId] ?? 0) + 1;
}

function forRole(counter, role) {
  return {
    calls: counter.calls,
    role,
    testOnlyWorkCounter: counter.testOnlyWorkCounter,
    trace: counter.trace,
  };
}

function requireExactOperationCounts(counter, expected) {
  exactKeys(counter.calls, Object.keys(expected));
  for (const [operationId, expectedCount] of Object.entries(expected)) {
    if (counter.calls[operationId] !== expectedCount) {
      throw new Error('provider preflight operation schedule mismatch');
    }
  }
}

function requireExactTrace(counter, expected) {
  if (JSON.stringify(counter.trace) !== JSON.stringify(expected)) {
    throw new Error('provider preflight role schedule mismatch');
  }
  if (counter.testOnlyWorkCounter !== undefined) {
    counter.testOnlyWorkCounter.recoveryProviderPreflightTrace = Object.freeze(
      Array.from(counter.trace),
    );
  }
}

function equal(left, right) {
  try { return timingSafeEqual(left, right); } catch { return false; }
}

function requireExact(value, expected) {
  requireUnsharedBytes(value, expected.byteLength);
  if (!equal(value, expected)) throw new Error('provider preflight KAT mismatch');
}

function digestExact({ bytes, digestProvider, expectedHex, signal }) {
  const input = Uint8Array.from(bytes);
  const expectedInput = Uint8Array.from(input);
  const streamInput = Uint8Array.from(input);
  const expectedStreamInput = Uint8Array.from(streamInput);
  let digest;
  let streamedDigest;
  const expected = fromHex(expectedHex);
  try {
    checkV3M2Cancellation(signal);
    digest = digestProvider.oneShot(input, { signal });
    checkV3M2Cancellation(signal);
    requireExact(digest, expected);
    requireExact(input, expectedInput);
    checkV3M2Cancellation(signal);
    const stream = digestProvider.createStream({ signal });
    checkV3M2Cancellation(signal);
    const split = Math.max(1, Math.floor(streamInput.byteLength / 2));
    checkV3M2Cancellation(signal);
    stream.update(streamInput.subarray(0, split));
    checkV3M2Cancellation(signal);
    stream.update(streamInput.subarray(split));
    checkV3M2Cancellation(signal);
    streamedDigest = stream.finalize();
    checkV3M2Cancellation(signal);
    requireExact(streamedDigest, expected);
    requireExact(streamInput, expectedStreamInput);
  } finally {
    wipe(digest, streamedDigest, expected, expectedInput, expectedStreamInput, input, streamInput);
  }
}

async function callKmac({
  counter, customization, expectedHex, input, key, operations, outputBytes, signal,
}) {
  const inputCopy = Uint8Array.from(input);
  const inputExpected = Uint8Array.from(inputCopy);
  const keyCopy = Uint8Array.from(key);
  const keyExpected = Uint8Array.from(keyCopy);
  const expected = fromHex(expectedHex);
  let output;
  try {
    bump(counter, outputBytes === 8 ? 'kmac256-l64' : 'kmac256-l256');
    checkV3M2Cancellation(signal);
    output = await operations.kmac256({
      customization, input: inputCopy, key: keyCopy, outputBytes, signal,
    });
    checkV3M2Cancellation(signal);
    requireExact(output, expected);
    requireExact(inputCopy, inputExpected);
    requireExact(keyCopy, keyExpected);
    return Uint8Array.from(output);
  } finally { wipe(expected, inputCopy, inputExpected, keyCopy, keyExpected, output); }
}

async function callDecrypt({ aad, ciphertext, counter, digestProvider, expected,
  expectedSha3_512, key, nonce, operations, signal, tag }) {
  const values = [aad, ciphertext, key, nonce, tag].map((value) => Uint8Array.from(value));
  const snapshots = values.map((value) => Uint8Array.from(value));
  let plaintext;
  try {
    bump(counter, 'aes-256-gcm-decrypt');
    checkV3M2Cancellation(signal);
    plaintext = await operations.decryptRecord({
      aad: values[0], ciphertext: values[1], key: values[2], nonce: values[3], signal,
      tag: values[4],
    });
    checkV3M2Cancellation(signal);
    if (expected !== undefined) requireExact(plaintext, expected);
    else if (expectedSha3_512 !== undefined) {
      requireUnsharedBytes(plaintext, ciphertext.byteLength);
      digestExact({ bytes: plaintext, digestProvider, expectedHex: expectedSha3_512, signal });
    } else throw new Error('provider preflight plaintext expectation is missing');
    for (let index = 0; index < values.length; index += 1) {
      requireExact(values[index], snapshots[index]);
    }
  } finally { wipe(plaintext, ...snapshots, ...values); }
}

async function callEncrypt({ aad, counter, expectedCiphertextHex, expectedCiphertextSha3_512,
  expectedTagHex, key, nonce, operations, plaintext, digestProvider, signal }) {
  const values = [aad, key, nonce, plaintext].map((value) => Uint8Array.from(value));
  const snapshots = values.map((value) => Uint8Array.from(value));
  let output;
  try {
    bump(counter, 'aes-256-gcm-encrypt');
    checkV3M2Cancellation(signal);
    output = await operations.encryptRecord({
      aad: values[0], key: values[1], nonce: values[2], plaintext: values[3], signal,
    });
    checkV3M2Cancellation(signal);
    exactKeys(output, ['ciphertext', 'tag']);
    requireUnsharedBytes(output.ciphertext, plaintext.byteLength);
    requireExact(output.tag, fromHex(expectedTagHex));
    if (expectedCiphertextHex !== undefined) {
      requireExact(output.ciphertext, fromHex(expectedCiphertextHex));
    } else {
      digestExact({
        bytes: output.ciphertext,
        digestProvider,
        expectedHex: expectedCiphertextSha3_512,
        signal,
      });
    }
    for (let index = 0; index < values.length; index += 1) {
      requireExact(values[index], snapshots[index]);
    }
    return Object.freeze({
      ciphertext: Uint8Array.from(output.ciphertext),
      tag: Uint8Array.from(output.tag),
    });
  } finally { wipe(output?.ciphertext, output?.tag, ...snapshots, ...values); }
}

function compositionTuple() {
  const payloadRef = Object.freeze({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: COMPOSITION.payloadId,
    objectType: 'immutable-payload',
  });
  const header = Object.freeze({
    archiveId: COMPOSITION.archiveId,
    chunkCount: 1,
    chunkPlaintextMaximumBytes: 1_048_576,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: COMPOSITION.payloadDomain,
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength: 42,
    representationRootRef: Object.freeze({
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: '66'.repeat(64),
      objectType: 'representation-manifest',
    }),
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  });
  const slot = Object.freeze({
    recoveryRouteRef: Object.freeze({
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: COMPOSITION.recoveryRouteDigest,
      objectType: 'recovery-route',
    }),
    schema: 'quantum-vault-envelope-slot/v3',
    slotId: COMPOSITION.slotId,
    slotKind: 'threshold-recovery',
    slotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
    version: 3,
    wrappedDEK: COMPOSITION.wrappedDek,
  });
  const manifest = Object.freeze({
    archiveId: COMPOSITION.archiveId,
    cryptoSuiteId: header.cryptoSuiteId,
    payloadRef,
    schema: 'quantum-vault-envelope-manifest/v3',
    slotSetProfileId: 'QV-SLOT-SET-KMAC256-v1',
    slots: Object.freeze([slot]),
    version: 3,
  });
  const archiveId = fromHex(COMPOSITION.archiveId);
  const payloadDigest = fromHex(COMPOSITION.payloadId);
  const payloadDomain = fromHex(COMPOSITION.payloadDomain);
  const slotContext = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotKekThreshold, [
    3, header.cryptoSuiteId, slot.slotSuiteId, slot.slotKind, archiveId, payloadDigest,
    fromHex(slot.slotId), fromHex(slot.recoveryRouteRef.digestValue), 'wrap-dek',
  ]);
  const slotTagKeyContext = encodeExploratoryV3QencContext(
    V3_QENC_CONTEXTS.slotSetTagKey,
    [3, header.cryptoSuiteId, manifest.slotSetProfileId, archiveId, payloadDigest],
  );
  const slotTagInput = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.slotSetTag, [
    3, header.cryptoSuiteId, manifest.slotSetProfileId, archiveId, payloadDigest, manifest,
  ]);
  const payloadContext = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadKey, [
    header.cryptoSuiteId, header.payloadSuiteId, archiveId, payloadDomain, header,
  ]);
  const aad = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadChunkAad, [
    header, 0, 42, 42, 1,
  ]);
  return { aad, payloadContext, payloadDomain, slotContext, slotTagInput, slotTagKeyContext };
}

async function qvctTuple({ counter, digestProvider, providerPlan, signal }) {
  const tuple = compositionTuple();
  const payloadCounter = forRole(counter, 'payload');
  const slotCounter = forRole(counter, 'slot');
  const spoolCounter = forRole(counter, 'transactional-spool');
  const payloadOperations = providerPlan.payload.functions;
  const slotOperations = providerPlan.slot.functions;
  const spoolOperations = providerPlan.transactionalSpool.functions;
  const recoverySecret = fromHex(COMPOSITION.recoverySecret);
  const dekExpected = fromHex(COMPOSITION.dek);
  let kek;
  let dek;
  let slotTagKey;
  let slotTag;
  let kenc;
  let kiv;
  let noncePrefix;
  let spoolEncrypted;
  try {
    digestExact({ bytes: tuple.slotContext, digestProvider,
      expectedHex: COMPOSITION.slotContextSha3_512, signal });
    digestExact({ bytes: tuple.slotTagKeyContext, digestProvider,
      expectedHex: COMPOSITION.slotTagKeyContextSha3_512, signal });
    digestExact({ bytes: tuple.slotTagInput, digestProvider,
      expectedHex: COMPOSITION.slotTagInputSha3_512, signal });
    digestExact({ bytes: tuple.payloadContext, digestProvider,
      expectedHex: COMPOSITION.payloadContextSha3_512, signal });
    digestExact({ bytes: tuple.aad, digestProvider,
      expectedHex: COMPOSITION.aadSha3_512, signal });
    kek = await callKmac({ counter: slotCounter, customization: 'QV-v3 slot KEK',
      expectedHex: COMPOSITION.kek, input: tuple.slotContext, key: recoverySecret,
      operations: slotOperations,
      outputBytes: 32, signal });
    const kekInput = Uint8Array.from(kek);
    const wrappedInput = fromHex(COMPOSITION.wrappedDek);
    const kekSnapshot = Uint8Array.from(kekInput);
    const wrappedSnapshot = Uint8Array.from(wrappedInput);
    try {
      bump(slotCounter, 'aes-256-kw-unwrap-32');
      dek = await slotOperations.unwrapDek({
        kek: kekInput, signal, wrappedDek: wrappedInput,
      });
      checkV3M2Cancellation(signal);
      requireExact(dek, dekExpected);
      requireExact(kekInput, kekSnapshot);
      requireExact(wrappedInput, wrappedSnapshot);
    } finally { wipe(kekInput, kekSnapshot, wrappedInput, wrappedSnapshot); }
    slotTagKey = await callKmac({ counter: slotCounter,
      customization: 'QV-v3 slot-set tag key',
      expectedHex: COMPOSITION.kslotTag, input: tuple.slotTagKeyContext, key: dekExpected,
      operations: slotOperations, outputBytes: 32, signal });
    slotTag = await callKmac({ counter: slotCounter, customization: 'QV-v3 slot-set tag',
      expectedHex: COMPOSITION.slotSetTag, input: tuple.slotTagInput, key: slotTagKey,
      operations: slotOperations, outputBytes: 32, signal });
    kenc = await callKmac({ counter: payloadCounter,
      customization: 'QV-v3 payload encryption key',
      expectedHex: COMPOSITION.kenc, input: tuple.payloadContext, key: dekExpected,
      operations: payloadOperations, outputBytes: 32, signal });
    kiv = await callKmac({ counter: payloadCounter, customization: 'QV-v3 payload IV key',
      expectedHex: COMPOSITION.kiv, input: tuple.payloadContext, key: dekExpected,
      operations: payloadOperations, outputBytes: 32, signal });
    noncePrefix = await callKmac({ counter: payloadCounter,
      customization: 'QV-v3 payload nonce prefix',
      expectedHex: COMPOSITION.noncePrefix, input: tuple.payloadDomain, key: kiv,
      operations: payloadOperations, outputBytes: 8, signal });
    const nonce = new Uint8Array(12);
    nonce.set(noncePrefix);
    await callDecrypt({
      aad: tuple.aad,
      ciphertext: fromHex(COMPOSITION.ciphertext),
      counter: payloadCounter,
      expected: fromHex(COMPOSITION.plaintext),
      key: kenc,
      nonce,
      operations: payloadOperations,
      signal,
      tag: fromHex(COMPOSITION.gcmTag),
    });

    const spoolAad = encodeExploratoryV3LocalRollbackSpoolRecordAad([
      'reconstructed-qvpl-before-payload-authentication',
      fromHex(SPOOL.sourceBinding), 0, 1, 33, 33,
    ]);
    digestExact({ bytes: spoolAad, digestProvider, expectedHex: SPOOL.aadSha3_512, signal });
    spoolEncrypted = await callEncrypt({
      aad: spoolAad,
      counter: spoolCounter,
      digestProvider,
      expectedCiphertextHex: SPOOL.ciphertext,
      expectedTagHex: SPOOL.tag,
      key: fromHex(SPOOL.key),
      nonce: fromHex(SPOOL.nonce),
      operations: spoolOperations,
      plaintext: fromHex(SPOOL.plaintext),
      signal,
    });
    await callDecrypt({
      aad: spoolAad,
      ciphertext: spoolEncrypted.ciphertext,
      counter: spoolCounter,
      expected: fromHex(SPOOL.plaintext),
      key: fromHex(SPOOL.key),
      nonce: fromHex(SPOOL.nonce),
      operations: spoolOperations,
      signal,
      tag: spoolEncrypted.tag,
    });
    let randomOutput;
    try {
      bump(spoolCounter, 'random-bytes');
      randomOutput = await spoolOperations.randomBytes({ bytes: 40, signal });
      checkV3M2Cancellation(signal);
      requireUnsharedBytes(randomOutput, 40);
    } finally { wipe(randomOutput); }
  } finally {
    wipe(dek, dekExpected, kek, kenc, kiv, noncePrefix, recoverySecret, slotTag, slotTagKey,
      spoolEncrypted?.ciphertext, spoolEncrypted?.tag, ...Object.values(tuple));
  }
}

function sealedTuple() {
  const header = new Uint8Array(1_668);
  const view = new DataView(header.buffer);
  header.set(text.encode('QVCS'));
  view.setUint16(4, 3, false);
  view.setUint16(8, 1, false);
  view.setUint16(10, 1, false);
  view.setUint32(12, 1, false);
  view.setUint32(16, 1_048_576, false);
  view.setBigUint64(20, 65_536n, false);
  view.setBigUint64(28, 65_560n, false);
  for (let index = 0; index < 1_568; index += 1) header[36 + index] = (index * 13 + 7) & 0xff;
  for (let index = 0; index < 32; index += 1) {
    header[1_604 + index] = 0xa0 + index;
    header[1_636 + index] = 0xc0 + index;
  }
  const keyContext = encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierKeyContext',
    [
      3, 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1',
      'QV-SEALED-CAPSULE-CONTEXT-v1', header.subarray(0, 1_636),
      Object.freeze({
        digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
        digestValue: '11'.repeat(64),
        objectType: 'public-key',
      }),
    ],
  );
  const recordKeyContext = encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierRecordKeyContext', [header, 0, 65_536, 65_536, 1],
  );
  const aad = encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierRecordAad', [header, 0, 65_536, 65_536, 1],
  );
  return { aad, header, keyContext, recordKeyContext };
}

async function mlKemTuple({ counter, digestProvider, operations, signal }) {
  const seed = Uint8Array.from({ length: 64 }, (_, index) => index);
  const seedInput = Uint8Array.from(seed);
  const seedSnapshot = Uint8Array.from(seedInput);
  let expanded;
  let encapsulated;
  let recovered;
  let publicInput;
  let ciphertextInput;
  let privateInput;
  try {
    bump(counter, 'ml-kem-1024-seed-expand');
    expanded = await operations.seedExpand({ seed: seedInput, signal });
    checkV3M2Cancellation(signal);
    exactKeys(expanded, ['privateKey', 'publicKey']);
    requireUnsharedBytes(expanded.publicKey, 1_568);
    requireUnsharedBytes(expanded.privateKey, 3_168);
    requireExact(seedInput, seedSnapshot);
    digestExact({ bytes: expanded.publicKey, digestProvider,
      expectedHex: ML_KEM.publicKeySha3_512, signal });
    digestExact({ bytes: expanded.privateKey, digestProvider,
      expectedHex: ML_KEM.privateKeySha3_512, signal });

    publicInput = Uint8Array.from(expanded.publicKey);
    const publicSnapshot = Uint8Array.from(publicInput);
    try {
      bump(counter, 'ml-kem-1024-encapsulate');
      encapsulated = await operations.encapsulate({ publicKey: publicInput, signal });
      checkV3M2Cancellation(signal);
      exactKeys(encapsulated, ['ciphertext', 'sharedSecret']);
      requireUnsharedBytes(encapsulated.ciphertext, 1_568);
      requireUnsharedBytes(encapsulated.sharedSecret, 32);
      requireExact(publicInput, publicSnapshot);
    } finally { wipe(publicSnapshot); }
    ciphertextInput = Uint8Array.from(encapsulated.ciphertext);
    privateInput = Uint8Array.from(expanded.privateKey);
    const ciphertextSnapshot = Uint8Array.from(ciphertextInput);
    const privateSnapshot = Uint8Array.from(privateInput);
    try {
      bump(counter, 'ml-kem-1024-decapsulate');
      recovered = await operations.decapsulate({
        ciphertext: ciphertextInput, privateKey: privateInput, signal,
      });
      checkV3M2Cancellation(signal);
      requireUnsharedBytes(recovered, 32);
      if (!equal(recovered, encapsulated.sharedSecret)) {
        throw new Error('ML-KEM recovery preflight pairwise mismatch');
      }
      requireExact(ciphertextInput, ciphertextSnapshot);
      requireExact(privateInput, privateSnapshot);
    } finally { wipe(ciphertextSnapshot, privateSnapshot); }

    const fixedCiphertext = fromBase64(ML_KEM.ciphertextBase64);
    const fixedSharedSecret = fromHex(ML_KEM.sharedSecret);
    digestExact({ bytes: fixedCiphertext, digestProvider,
      expectedHex: ML_KEM.ciphertextSha3_512, signal });
    return Object.freeze({
      ciphertext: fixedCiphertext,
      privateKey: Uint8Array.from(expanded.privateKey),
      publicKey: Uint8Array.from(expanded.publicKey),
      sharedSecret: fixedSharedSecret,
    });
  } finally {
    wipe(ciphertextInput, encapsulated?.ciphertext, encapsulated?.sharedSecret,
      expanded?.privateKey, expanded?.publicKey, privateInput, publicInput, recovered, seed,
      seedInput, seedSnapshot);
  }
}

async function sealedCompositionTuple({ counter, digestProvider, operations, signal }) {
  const tuple = sealedTuple();
  const sharedSecret = fromHex(SEALED.sharedSecret);
  let keyCheck;
  let recordRoot;
  let ivKey;
  let noncePrefix;
  let recordKey;
  try {
    digestExact({ bytes: tuple.keyContext, digestProvider,
      expectedHex: SEALED.keyContextSha3_512, signal });
    digestExact({ bytes: tuple.recordKeyContext, digestProvider,
      expectedHex: SEALED.recordKeyContextSha3_512, signal });
    digestExact({ bytes: tuple.aad, digestProvider, expectedHex: SEALED.aadSha3_512, signal });
    keyCheck = await callKmac({ counter, customization: 'QV-v3 sealed carrier key check',
      expectedHex: SEALED.keyCheck, input: tuple.keyContext, key: sharedSecret, operations,
      outputBytes: 32, signal });
    recordRoot = await callKmac({ counter, customization: 'QV-v3 sealed carrier record root',
      expectedHex: SEALED.recordRoot, input: tuple.keyContext, key: sharedSecret, operations,
      outputBytes: 32, signal });
    ivKey = await callKmac({ counter, customization: 'QV-v3 sealed carrier IV key',
      expectedHex: SEALED.ivKey, input: tuple.keyContext, key: sharedSecret, operations,
      outputBytes: 32, signal });
    noncePrefix = await callKmac({ counter, customization: 'QV-v3 sealed carrier nonce prefix',
      expectedHex: SEALED.noncePrefix, input: tuple.keyContext, key: ivKey, operations,
      outputBytes: 8, signal });
    recordKey = await callKmac({ counter, customization: 'QV-v3 sealed carrier record key',
      expectedHex: SEALED.recordKey, input: tuple.recordKeyContext, key: recordRoot, operations,
      outputBytes: 32, signal });
    const nonce = new Uint8Array(12);
    nonce.set(noncePrefix);
    await callDecrypt({
      aad: tuple.aad,
      ciphertext: new Uint8Array(65_536),
      counter,
      digestProvider,
      expectedSha3_512: SEALED.plaintextSha3_512,
      key: recordKey,
      nonce,
      operations,
      signal,
      tag: fromHex(SEALED.tag),
    });
  } finally {
    wipe(ivKey, keyCheck, noncePrefix, recordKey, recordRoot, sharedSecret,
      ...Object.values(tuple));
  }
}

export async function runExploratoryV3QvctRecoveryProviderPreflight({
  digestProvider, operationSnapshot: suppliedOperationSnapshot, operations,
  recoveryProviderPlan, signal, testOnlyWorkCounter,
}) {
  const digest = snapshotDigestProvider(digestProvider);
  const stableDigest = stableDigestProvider(digest);
  const operationSnapshot = suppliedOperationSnapshot ?? captureOperationBundle(operations);
  const providerPlan = selectPlan({
    carrierKind: 'qvct', operationSnapshot, operations, recoveryProviderPlan,
  });
  const counter = createOperationCounter(testOnlyWorkCounter);
  await qvctTuple({
    counter, digestProvider: stableDigest, providerPlan, signal,
  });
  requireExactOperationCounts(counter, V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS);
  requireExactTrace(counter, V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE);
  return createReceipt(providerPlan, digest);
}

export async function runExploratoryV3QvcsRecoveryProviderPreflight({
  digestProvider, operationSnapshot: suppliedOperationSnapshot, operations,
  recoveryProviderPlan, signal, testOnlyWorkCounter,
}) {
  const digest = snapshotDigestProvider(digestProvider);
  const stableDigest = stableDigestProvider(digest);
  const operationSnapshot = suppliedOperationSnapshot ?? captureOperationBundle(operations);
  const providerPlan = selectPlan({
    carrierKind: 'qvcs', operationSnapshot, operations, recoveryProviderPlan,
  });
  const counter = createOperationCounter(testOnlyWorkCounter);
  await qvctTuple({
    counter, digestProvider: stableDigest, providerPlan, signal,
  });
  let retained;
  try {
    const carrierCounter = forRole(counter, 'carrier');
    retained = await mlKemTuple({
      counter: carrierCounter,
      digestProvider: stableDigest,
      operations: providerPlan.carrier.functions,
      signal,
    });
    await sealedCompositionTuple({
      counter: carrierCounter,
      digestProvider: stableDigest,
      operations: providerPlan.carrier.functions,
      signal,
    });
    requireExactOperationCounts(counter, V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS);
    requireExactTrace(counter, V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE);
    return Object.freeze({
      receipt: createReceipt(providerPlan, digest),
      retained,
    });
  } catch (error) {
    wipe(retained?.ciphertext, retained?.privateKey, retained?.publicKey,
      retained?.sharedSecret);
    throw error;
  }
}
