import * as nodeCrypto from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../src/core/crypto/v3/digest-profile.js';
import {
  createExploratoryV3Qvcs,
  createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations,
  openExploratoryV3Qvcs,
} from '../src/core/crypto/v3/m2/qvcs.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../src/core/crypto/v3/providers/browser-v3-plan.js';

const OUTPUT = 'docs/schema/corpus/v3/m2/qvcs-open';
const SEALED_RECOVERY_OUTPUT = 'docs/schema/corpus/v3/m2/sealed-recovery';
const PRIVATE_PREFIX = Uint8Array.from(Buffer.from(
  '3054020100300b060960864801650304040304428040', 'hex',
));
const te = new TextEncoder();
const digest = (bytes) => nodeCrypto.createHash('sha3-512').update(bytes).digest('hex');

function seedDer(seed) {
  const output = new Uint8Array(86);
  output.set(PRIVATE_PREFIX);
  output.set(seed, PRIVATE_PREFIX.byteLength);
  return output;
}

async function aesKey(key, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, [usage]);
}

const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
const preflightSeed = new Uint8Array(64).fill(0x55);
const preflightKeys = ml_kem1024.keygen(preflightSeed);
const preflightPair = ml_kem1024.encapsulate(
  preflightKeys.publicKey,
  new Uint8Array(32).fill(0x66),
);
let encapsulationCounter = 0;
let randomCounter = 0;
const operations = defineExploratoryV3QvcsOperations({
  decapsulate: ({ ciphertext, seed }) => {
    const { secretKey } = ml_kem1024.keygen(seed);
    try { return Uint8Array.from(ml_kem1024.decapsulate(ciphertext, secretKey)); } finally { secretKey.fill(0); }
  },
  decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
    const combined = new Uint8Array(ciphertext.byteLength + 16);
    combined.set(ciphertext);
    combined.set(tag, ciphertext.byteLength);
    return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt(
      { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
      await aesKey(key, 'decrypt'),
      combined,
    ));
  },
  encryptRecord: async ({ aad, key, nonce, plaintext }) => {
    const combined = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt(
      { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
      await aesKey(key, 'encrypt'),
      plaintext,
    ));
    return { ciphertext: combined.slice(0, -16), tag: combined.slice(-16) };
  },
  encapsulate: ({ publicKey }) => {
    const result = ml_kem1024.encapsulate(
      publicKey,
      new Uint8Array(32).fill((++encapsulationCounter) & 0xff),
    );
    return {
      ciphertext: Uint8Array.from(result.cipherText),
      sharedSecret: Uint8Array.from(result.sharedSecret),
    };
  },
  kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(
    kmac256(key, input, { dkLen: outputBytes, personalization: te.encode(customization) }),
  ),
  preflight: () => ({
    ciphertext: Uint8Array.from(preflightPair.cipherText),
    publicKey: Uint8Array.from(preflightKeys.publicKey),
    seed: Uint8Array.from(preflightSeed),
    sharedSecret: Uint8Array.from(preflightPair.sharedSecret),
  }),
  randomBytes: ({ bytes }) => new Uint8Array(bytes).fill((++randomCounter) & 0xff),
  seedExpand: ({ seed }) => {
    const keys = ml_kem1024.keygen(seed);
    try { return { publicKey: Uint8Array.from(keys.publicKey) }; } finally { keys.secretKey.fill(0); }
  },
  unwrapDek: async ({ kek, wrappedDek }) => {
    const wrappingKey = await nodeCrypto.webcrypto.subtle.importKey(
      'raw', kek, 'AES-KW', false, ['unwrapKey'],
    );
    const unwrapped = await nodeCrypto.webcrypto.subtle.unwrapKey(
      'raw', wrappedDek, wrappingKey, 'AES-KW', { name: 'AES-GCM' }, true, ['encrypt'],
    );
    return new Uint8Array(await nodeCrypto.webcrypto.subtle.exportKey('raw', unwrapped));
  },
});

const seed = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
const keys = ml_kem1024.keygen(seed);
const publicKeyDigest = digestExploratoryV3HashFrame({
  digestProvider,
  fields: Object.freeze([
    Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-KEY-OBJECT-GENERATION-1' }),
    Object.freeze({ id: 2, type: 'ASCII_ID', value: 'ML-KEM-1024-FIPS203-v1' }),
    Object.freeze({ id: 3, type: 'ASCII_ID', value: 'ML-KEM-1024-RAW-EK-v1' }),
    Object.freeze({ id: 4, type: 'OCTETS', value: keys.publicKey }),
  ]),
  purpose: V3_DIGEST_PURPOSES.publicKeyRef,
});
const claimedPublicKeyRef = createExploratoryV3TypedReference({
  digest: publicKeyDigest,
  purpose: V3_DIGEST_PURPOSES.publicKeyRef,
});
const candidate = {
  claimedPublicKeyRef,
  kemSuiteId: 'ML-KEM-1024-FIPS203-v1',
  keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
  privateKeyDerHex: Buffer.from(seedDer(seed)).toString('hex'),
  privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1',
};
const openCandidate = {
  claimedPublicKeyRef,
  kemSuiteId: candidate.kemSuiteId,
  keyObjectGeneration: candidate.keyObjectGeneration,
  privateKeyDer: Uint8Array.from(Buffer.from(candidate.privateKeyDerHex, 'hex')),
  privateKeyEncodingId: candidate.privateKeyEncodingId,
};
const inner = new Uint8Array(await readFile(
  'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
));
const positive = (await createExploratoryV3Qvcs({
  authorizeCreation: async () => true,
  creationTransaction: createExploratoryV3QvcsCreationTransaction(),
  digestProvider,
  innerCapsuleBytes: inner,
  operations,
  participantBindingKind: 0,
  participantId: new Uint8Array(32),
  participantSetReferenceDigest: new Uint8Array(64),
  recipientPublicKey: keys.publicKey,
  recipientPublicKeyRef: claimedPublicKeyRef,
})).bytes;
const keyCheckTamper = Uint8Array.from(positive);
keyCheckTamper[1_636] ^= 1;
const recordTagTamper = Uint8Array.from(positive);
recordTagTamper[recordTagTamper.byteLength - 1] ^= 1;

const definitions = [
  ['positive.qvcs', positive, 'positive', null, null],
  ['key-check-tamper.qvcs', keyCheckTamper, 'negative', 6, 'locked-or-corrupt'],
  ['record-tag-tamper.qvcs', recordTagTamper, 'negative', 7, 'locked-or-corrupt'],
  ['obsolete-closure-profile.qvcs', new Uint8Array(await readFile(
    `${OUTPUT}/obsolete-closure-profile.qvcs`,
  )), 'negative', 9, 'locked-or-corrupt'],
];
await mkdir(OUTPUT, { recursive: true });
const vectors = [];
async function recordVector([file, bytes, outcome, firstFailingStage, publicErrorClass]) {
  await writeFile(`${OUTPUT}/${file}`, bytes);
  const work = {};
  let callbackCount = 0;
  try {
    await openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true,
      bytes,
      candidates: [openCandidate],
      digestProvider,
      operations,
      testOnlyWorkCounter: work,
    });
    callbackCount = 1;
  } catch {
    callbackCount = 0;
  }
  vectors.push({
    allocationCeilingBytes: 17 * 1024 * 1024,
    cancellationInjectionPoint: null,
    expectedInnerCapsuleCallbackCount: callbackCount,
    expectedPlaintextCallbackCount: 0,
    expectedProviderCallCount: Object.values(work).reduce((sum, count) => sum + count, 0),
    expectedWorkCount: work.gcmDecryptCalls ?? 0,
    expectedWork: work,
    file,
    firstFailingStage,
    outcome,
    publicErrorClass,
    quarantineTreatment: outcome === 'positive' ? 'not-applicable' : 'terminal-no-release',
    sha3_512: digest(bytes),
  });
}
for (const definition of definitions) await recordVector(definition);
// Siblings and reseals may share a class larger than the smallest fit; readers accept any class that holds the
// inner capsule. Both counters are restored so that every other vector stays byte-identical.
const savedCounters = [randomCounter, encapsulationCounter];
await recordVector(['nonminimal-class.qvcs', (await createExploratoryV3Qvcs({
  authorizeCreation: async () => true,
  creationTransaction: createExploratoryV3QvcsCreationTransaction(),
  digestProvider,
  innerCapsuleBytes: inner,
  operations,
  paddedSizeClassId: 2,
  participantBindingKind: 0,
  participantId: new Uint8Array(32),
  participantSetReferenceDigest: new Uint8Array(64),
  recipientPublicKey: keys.publicKey,
  recipientPublicKeyRef: claimedPublicKeyRef,
})).bytes, 'positive', null, null]);
[randomCounter, encapsulationCounter] = savedCounters;
const index = {
  candidate,
  corpus: 'quantum-vault-v3-m2-qvcs-open/v1',
  innerCapsuleSha3_512: digest(inner),
  networkResolutionCount: 0,
  status: 'exploratory-disabled',
  vectors,
};
await writeFile(`${OUTPUT}/index.json`, `${JSON.stringify(index, null, 2)}\n`);

const recoveryIndex = JSON.parse(await readFile(
  'docs/schema/corpus/v3/m2/recovery-pipeline/index.json',
  'utf8',
));
const transaction = createExploratoryV3QvcsCreationTransaction();
const sealedCapsules = [];
await mkdir(SEALED_RECOVERY_OUTPUT, { recursive: true });
for (let capsuleIndex = 0; capsuleIndex < 3; capsuleIndex += 1) {
  const innerCapsuleBytes = new Uint8Array(await readFile(
    `docs/schema/corpus/v3/m2/recovery-pipeline/positive-capsule-${capsuleIndex}.qvic`,
  ));
  const bytes = (await createExploratoryV3Qvcs({
    authorizeCreation: async () => true,
    creationTransaction: transaction,
    digestProvider,
    innerCapsuleBytes,
    operations,
    participantBindingKind: 0,
    participantId: new Uint8Array(32),
    participantSetReferenceDigest: new Uint8Array(64),
    recipientPublicKey: keys.publicKey,
    recipientPublicKeyRef: claimedPublicKeyRef,
  })).bytes;
  const file = `capsule-${capsuleIndex}.qvcs`;
  await writeFile(`${SEALED_RECOVERY_OUTPUT}/${file}`, bytes);
  sealedCapsules.push({ file, sha3_512: digest(bytes) });
}
const sealedRecoveryIndex = {
  candidate,
  corpus: 'quantum-vault-v3-m2-sealed-recovery/v1',
  expectedEntryHex: recoveryIndex.expectedEntryHex,
  expectedCohortRef: recoveryIndex.expectedCohortRef,
  networkResolutionCount: 0,
  status: 'exploratory-disabled',
  vectors: [{
    allocationCeilingBytes: 17 * 1024 * 1024,
    cancellationInjectionPoint: null,
    capsules: sealedCapsules,
    expectedPlaintextCallbackCount: 1,
    expectedProviderWorkCount: 44,
    expectedWorkCount: 24_592,
    firstFailingStage: null,
    id: 'sealed-three-capsule-stage-11',
    outcome: 'positive',
    publicErrorClass: null,
    quarantineTreatment: 'not-applicable',
  }],
};
await writeFile(
  `${SEALED_RECOVERY_OUTPUT}/index.json`,
  `${JSON.stringify(sealedRecoveryIndex, null, 2)}\n`,
);
