import * as nodeCrypto from 'node:crypto';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
} from '../../src/core/crypto/v3/digest-profile.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3CustodyCohort } from '../../src/core/crypto/v3/archive-objects/custody-cohort.js';
import { readExploratoryV3RecoveryRoute } from '../../src/core/crypto/v3/archive-objects/recovery-route.js';
import { buildExploratoryV3CohortMerkleTree } from '../../src/core/crypto/v3/qcont/cohort-merkle.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import {
  createExploratoryV3Qvcs,
  createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations,
} from '../../src/core/crypto/v3/m2/qvcs.js';
import { defineExploratoryV3QvctRecoveryOperations } from '../../src/core/crypto/v3/m2/qvct.js';
import {
  bindExploratoryV3RecoveryProviderPreflightReceipt,
  createExploratoryV3RecoveryProviderPlan,
  runExploratoryV3QvcsRecoveryProviderPreflight,
  runExploratoryV3QvctRecoveryProviderPreflight,
} from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';
import {
  V3_QVFR_SYMBOL_BYTES,
  readExploratoryV3Qvfr,
  readExploratoryV3QvfrSource,
  V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES,
  writeExploratoryV3QvfrSet,
} from '../../src/core/crypto/v3/m2/qvfr.js';
import { writeExploratoryV3QvshSet } from '../../src/core/crypto/v3/m2/qvsh.js';
import {
  readExploratoryV3RepresentationManifest,
  writeExploratoryV3Qvrp,
} from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  createExploratoryV3MemoryByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { assertV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';
import {
  V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
  defineExploratoryV3PayloadOperations,
  encryptExploratoryV3Payload,
} from '../../src/core/crypto/v3/qenc/payload.js';
import {
  encodeExploratoryV3EnvelopeFrame,
  readExploratoryV3EnvelopeFrame,
  readExploratoryV3PayloadFrame,
  readExploratoryV3PayloadFrameSource,
} from '../../src/core/crypto/v3/qenc/framing.js';
import {
  V3_QENC_CONTEXTS,
  encodeExploratoryV3QencContext,
} from '../../src/core/crypto/v3/qenc/contexts.js';
import {
  buildExploratoryV3Envelope,
  defineExploratoryV3SlotOperations,
  unwrapExploratoryV3DekWithWebCrypto,
} from '../../src/core/crypto/v3/qenc/slots.js';

const text = new TextEncoder();
const ML_KEM_SEED_PRIVATE_KEY_PREFIX = Uint8Array.from(Buffer.from(
  '3054020100300b060960864801650304040304428040', 'hex',
));
export const V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION =
  'public-deterministic-nonsecret-vector';
const V3_M2_ADVERTISED_REPRESENTATION_MAXIMUM_BYTES = 8 * 1024 * 1024;

function checkFixtureCancellation(signal) {
  if (signal?.aborted === true) throw new Error('M2 fixture generation cancelled');
}

export async function bindV3M2TestRecoveryProvider({
  digestProvider,
  payloadOperations,
  slotOperations,
  transactionalSpoolOperations,
  verifiedCapsules,
}) {
  if (!Array.isArray(verifiedCapsules) || verifiedCapsules.length === 0) {
    throw new TypeError('test recovery provider binding requires verified capsules');
  }
  const carrierKind = verifiedCapsules[0].carrierKind;
  if (!['qvct', 'qvcs'].includes(carrierKind)
    || verifiedCapsules.some((capsule) => capsule.carrierKind !== carrierKind)) {
    throw new TypeError('test recovery provider binding requires one carrier kind');
  }
  let randomCounter = 0;
  const common = {
    decryptRecord: payloadOperations.decryptRecord,
    encryptRecord: payloadOperations.encryptRecord,
    kmac256: payloadOperations.kmac256,
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill((++randomCounter) & 0xff),
    unwrapDek: slotOperations.unwrapDek,
  };
  let operations;
  let receipt;
  let recoveryProviderPlan;
  const spoolOperations = transactionalSpoolOperations ?? Object.freeze({
    decryptRecord: payloadOperations.decryptRecord,
    encryptRecord: payloadOperations.encryptRecord,
    randomBytes: common.randomBytes,
  });
  if (carrierKind === 'qvct') {
    operations = defineExploratoryV3QvctRecoveryOperations(common);
    recoveryProviderPlan = createExploratoryV3RecoveryProviderPlan({
      carrierKind,
      carrierOperations: operations,
      payloadOperations,
      slotOperations,
      transactionalSpoolOperations: spoolOperations,
    });
    receipt = await runExploratoryV3QvctRecoveryProviderPreflight({
      digestProvider, operations, recoveryProviderPlan,
    });
  } else {
    let encapsulationCounter = 0;
    operations = defineExploratoryV3QvcsOperations({
      ...common,
      decapsulate: ({ ciphertext, seed }) => {
        const { secretKey } = ml_kem1024.keygen(seed);
        try { return Uint8Array.from(ml_kem1024.decapsulate(ciphertext, secretKey)); } finally { secretKey.fill(0); }
      },
      encapsulate: ({ publicKey }) => {
        const pair = ml_kem1024.encapsulate(
          publicKey, new Uint8Array(32).fill((++encapsulationCounter) & 0xff),
        );
        return {
          ciphertext: Uint8Array.from(pair.cipherText),
          sharedSecret: Uint8Array.from(pair.sharedSecret),
        };
      },
      preflight: () => { throw new Error('standalone preflight is forbidden in test facade'); },
      seedExpand: ({ seed }) => {
        const keys = ml_kem1024.keygen(seed);
        try { return { publicKey: Uint8Array.from(keys.publicKey) }; } finally { keys.secretKey.fill(0); }
      },
    });
    recoveryProviderPlan = createExploratoryV3RecoveryProviderPlan({
      carrierKind,
      carrierOperations: operations,
      payloadOperations,
      slotOperations,
      transactionalSpoolOperations: spoolOperations,
    });
    ({ receipt } = await runExploratoryV3QvcsRecoveryProviderPreflight({
      digestProvider, operations, recoveryProviderPlan,
    }));
  }
  for (const verifiedCapsule of verifiedCapsules) {
    bindExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind, digestProvider, operations, receipt, verifiedCapsule,
    });
  }
  return Object.freeze({ operations, receipt, recoveryProviderPlan });
}

function integer(width, value) {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 2) view.setUint16(0, Number(value), false);
  else if (width === 4) view.setUint32(0, Number(value), false);
  else view.setBigUint64(0, BigInt(value), false);
  return bytes;
}

function rfc5510Multiply(left, right) {
  let a = left;
  let b = right;
  let result = 0;
  for (let round = 0; round < 8; round += 1) {
    if (b & 1) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high) a ^= 0x1d;
    b >>>= 1;
  }
  return result;
}

function referenceKey(value) {
  return `${value.objectType}\0${value.digestAlgorithm}\0${value.digestValue}`;
}

function encodeQvcl(closure, snapshot, records) {
  const area = concatBytes(records.flatMap((bytes) => [integer(8, bytes.length), bytes]));
  return concatBytes([
    text.encode('QVCL'), integer(2, 3), integer(2, 0), integer(4, closure.length),
    integer(4, snapshot.length), integer(4, records.length), integer(8, area.length),
    closure, snapshot, area,
  ]);
}

function encodeQvic(descriptor, share, closure, fragment) {
  return concatBytes([
    text.encode('QVIC'), integer(2, 3), integer(2, 0), integer(4, descriptor.length),
    integer(2, 41), integer(2, 0), integer(8, closure.length), integer(8, fragment.length),
    descriptor, share, closure, fragment,
  ]);
}

function entryReference(bytes, digestProvider) {
  const digest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

async function largeEntryReference(bytes, digestProvider, signal) {
  async function* chunks() {
    for (let offset = 0; offset < bytes.byteLength; offset += 1024 * 1024) {
      checkFixtureCancellation(signal);
      yield bytes.subarray(offset, Math.min(bytes.byteLength, offset + (1024 * 1024)));
    }
  }
  return createExploratoryV3TypedReference({
    digest: await digestExploratoryV3HashFrameStreaming({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
        Object.freeze({
          byteLength: BigInt(bytes.byteLength),
          chunks: chunks(),
          id: 3,
          type: 'OCTETS',
        }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
      signal,
    }),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

function recordNonce(prefix, index) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix);
  new DataView(nonce.buffer).setUint32(8, index, false);
  return nonce;
}

function copyKmacOutput(key, input, options) {
  const providerOutput = kmac256(key, input, options);
  try { return Uint8Array.from(providerOutput); } finally { providerOutput.fill(0); }
}

function buildLargePayloadFrame({ archiveId, dek, plaintext, representationRootRef, signal }) {
  checkFixtureCancellation(signal);
  const chunkCount = Math.ceil(plaintext.byteLength / V3_PAYLOAD_RECORD_MAXIMUM_BYTES);
  const header = {
    archiveId,
    chunkCount,
    chunkPlaintextMaximumBytes: V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: '44'.repeat(32),
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength: plaintext.byteLength,
    representationRootRef,
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  };
  const keyContext = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadKey, [
    header.cryptoSuiteId,
    header.payloadSuiteId,
    Uint8Array.from(Buffer.from(header.archiveId, 'hex')),
    Uint8Array.from(Buffer.from(header.payloadDomain, 'hex')),
    header,
  ]);
  const encryptionKey = copyKmacOutput(dek, keyContext, {
    dkLen: 32,
    personalization: text.encode('QV-v3 payload encryption key'),
  });
  const ivKey = copyKmacOutput(dek, keyContext, {
    dkLen: 32,
    personalization: text.encode('QV-v3 payload IV key'),
  });
  const noncePrefix = copyKmacOutput(
    ivKey,
    Uint8Array.from(Buffer.from(header.payloadDomain, 'hex')),
    { dkLen: 8, personalization: text.encode('QV-v3 payload nonce prefix') },
  );
  const headerBytes = canonicalizeJsonToBytes(header);
  const records = [];
  try {
    for (let index = 0; index < chunkCount; index += 1) {
      checkFixtureCancellation(signal);
      const start = index * V3_PAYLOAD_RECORD_MAXIMUM_BYTES;
      const part = plaintext.subarray(
        start,
        Math.min(plaintext.byteLength, start + V3_PAYLOAD_RECORD_MAXIMUM_BYTES),
      );
      const aad = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadChunkAad, [
        header,
        index,
        part.byteLength,
        part.byteLength,
        chunkCount,
      ]);
      const cipher = nodeCrypto.createCipheriv(
        'aes-256-gcm',
        encryptionKey,
        recordNonce(noncePrefix, index),
        { authTagLength: 16 },
      );
      cipher.setAAD(aad);
      const ciphertext = Uint8Array.from(Buffer.concat([
        cipher.update(part),
        cipher.final(),
      ]));
      records.push(concatBytes([
        integer(4, index),
        integer(4, ciphertext.byteLength),
        ciphertext,
        Uint8Array.from(cipher.getAuthTag()),
      ]));
    }
    return concatBytes([
      text.encode('QVPL'),
      integer(2, 1),
      integer(2, 0),
      integer(4, headerBytes.byteLength),
      integer(4, chunkCount),
      integer(8, plaintext.byteLength),
      headerBytes,
      ...records,
    ]);
  } finally {
    encryptionKey.fill(0);
    ivKey.fill(0);
    noncePrefix.fill(0);
  }
}

async function buildLargeSystematicFragments(source, digestProvider, tamperParity, signal) {
  const recoveryCount = 2;
  const fragmentCount = 3;
  const blockCount = Math.ceil(source.byteLength / (recoveryCount * V3_QVFR_SYMBOL_BYTES));
  const bodyBytes = blockCount * V3_QVFR_SYMBOL_BYTES;
  const fragments = [];
  const multiplyByTwo = Uint8Array.from(
    { length: 256 },
    (_, value) => rfc5510Multiply(value, 2),
  );
  const multiplyByThree = Uint8Array.from(
    { length: 256 },
    (_, value) => rfc5510Multiply(value, 3),
  );
  for (let fragmentIndex = 0; fragmentIndex < fragmentCount; fragmentIndex += 1) {
    checkFixtureCancellation(signal);
    const frame = new Uint8Array(36 + bodyBytes);
    const view = new DataView(frame.buffer);
    frame.set(text.encode('QVFR'));
    view.setUint16(4, 1, false);
    view.setUint16(8, 1, false);
    view.setUint8(10, fragmentIndex);
    view.setUint8(11, recoveryCount);
    view.setUint8(12, fragmentCount);
    view.setUint8(13, 8);
    view.setUint32(16, V3_QVFR_SYMBOL_BYTES, false);
    view.setBigUint64(20, BigInt(source.byteLength), false);
    view.setBigUint64(28, BigInt(blockCount), false);
    if (fragmentIndex < recoveryCount) {
      for (let block = 0; block < blockCount; block += 1) {
        checkFixtureCancellation(signal);
        const sourceOffset = (block * recoveryCount * V3_QVFR_SYMBOL_BYTES)
          + (fragmentIndex * V3_QVFR_SYMBOL_BYTES);
        frame.set(source.subarray(
          sourceOffset,
          Math.min(source.byteLength, sourceOffset + V3_QVFR_SYMBOL_BYTES),
        ), 36 + (block * V3_QVFR_SYMBOL_BYTES));
      }
    } else {
      for (let block = 0; block < blockCount; block += 1) {
        checkFixtureCancellation(signal);
        const sourceBlock = block * recoveryCount * V3_QVFR_SYMBOL_BYTES;
        const targetBlock = 36 + (block * V3_QVFR_SYMBOL_BYTES);
        for (let offset = 0; offset < V3_QVFR_SYMBOL_BYTES; offset += 1) {
          const first = source[sourceBlock + offset] ?? 0;
          const second = source[sourceBlock + V3_QVFR_SYMBOL_BYTES + offset] ?? 0;
          frame[targetBlock + offset] = multiplyByTwo[first] ^ multiplyByThree[second];
        }
      }
      if (tamperParity) frame[36] ^= 1;
    }
    try {
      if (frame.length <= V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES) {
        fragments.push(await readExploratoryV3Qvfr({ bytes: frame, digestProvider }));
      } else {
        const fragment = await readExploratoryV3QvfrSource({ source: createExploratoryV3MemoryByteSource(frame), digestProvider, signal });
        fragments.push({ fragmentReference: fragment.fragmentReference, totalBytes: fragment.totalBytes, frameChunks: [frame.slice()] });
      }
    } finally { frame.fill(0); }
  }
  return Object.freeze(fragments);
}

async function importAesKey(key, algorithm, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, algorithm, false, [usage]);
}

function cryptoOperations(workCounter) {
  const kmac = ({ customization, input, key, outputBytes }) => {
    workCounter.kmacCalls += 1;
    const providerOutput = kmac256(
      key,
      input,
      { dkLen: outputBytes, personalization: text.encode(customization) },
    );
    try { return Uint8Array.from(providerOutput); } finally { providerOutput.fill(0); }
  };
  const payloadOperations = defineExploratoryV3PayloadOperations({
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      workCounter.gcmDecryptCalls += 1;
      const combined = concatBytes([ciphertext, tag]);
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await importAesKey(key, 'AES-GCM', 'decrypt'), combined,
      ));
    },
    encryptRecord: async ({ aad, key, nonce, plaintext }) => {
      workCounter.gcmEncryptCalls += 1;
      const combined = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await importAesKey(key, 'AES-GCM', 'encrypt'), plaintext,
      ));
      return { ciphertext: combined.slice(0, -16), tag: combined.slice(-16) };
    },
    kmac256: kmac,
  });
  const slotOperations = defineExploratoryV3SlotOperations({
    kmac256: kmac,
    unwrapDek: async ({ kek, wrappedDek }) => {
      workCounter.unwrapCalls += 1;
      return unwrapExploratoryV3DekWithWebCrypto({ subtle: nodeCrypto.webcrypto.subtle, kek, wrappedDek });
    },
    wrapDek: async ({ dek, kek }) => {
      workCounter.wrapCalls += 1;
      const wrappingKey = await importAesKey(kek, 'AES-KW', 'wrapKey');
      const contentKey = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', dek, 'AES-GCM', true, ['encrypt'],
      );
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.wrapKey(
        'raw', contentKey, wrappingKey, 'AES-KW',
      ));
    },
  });
  return { payloadOperations, slotOperations };
}

export async function buildV3M2RecoveryFixture({
  archiveStateProfileId = 'QV-ARCHIVE-STATE-v1',
  extraThresholdRoute = false,
  distributionNonce = '66'.repeat(32),
  // Write QV-INNER-CAPSULE-INVENTORY-v1 descriptors. 'altered' or 'reordered' corrupts the listed leaf hashes;
  // 'unprofiled' keeps the list under the ordinary profile and 'missing' drops it from the inventory profile.
  listInventory = false,
  inventoryTamper,
  entryByteLength,
  entryText = 'authenticated recovery output\n',
  multiEntry = false,
  largeEntry = false,
  largeParityTamper = false,
  manifestCommitmentTamper,
  payloadTagTamper = false,
  qvrpByteLength,
  qvrpEntryTamper = false,
  shareCount = 3,
  shareThreshold = 2,
  fragmentRecoveryCount = 2,
  signal,
  slotTagTamper = false,
} = {}) {
  checkFixtureCancellation(signal);
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  const workCounter = {
    gcmDecryptCalls: 0,
    gcmEncryptCalls: 0,
    kmacCalls: 0,
    unwrapCalls: 0,
    wrapCalls: 0,
  };
  const { payloadOperations, slotOperations } = cryptoOperations(workCounter);
  const archiveId = '11'.repeat(32);
  const recoverySecret = new Uint8Array(32).fill(0x72);
  const dek = new Uint8Array(32).fill(0xd3);
  if ([largeEntry, entryByteLength !== undefined, qvrpByteLength !== undefined]
    .filter(Boolean).length > 1) {
    throw new TypeError('largeEntry, entryByteLength, and qvrpByteLength are mutually exclusive');
  }
  if (entryByteLength !== undefined
    && (!Number.isSafeInteger(entryByteLength) || entryByteLength < 1)) {
    throw new TypeError('entryByteLength must be a positive safe integer');
  }
  if (qvrpByteLength !== undefined
    && (!Number.isSafeInteger(qvrpByteLength) || qvrpByteLength < 1_024)) {
    throw new TypeError('qvrpByteLength must be a safe fixture size');
  }
  const streamedEntry = largeEntry || entryByteLength !== undefined || qvrpByteLength !== undefined;
  let entry;
  let manifest;
  let manifestBytes;
  let targetEntryLength = largeEntry
    ? 8 * 1024 * 1024
    : (entryByteLength ?? (qvrpByteLength === undefined ? undefined : qvrpByteLength - 512));
  do {
    entry?.fill(0);
    entry = streamedEntry
      ? new Uint8Array(targetEntryLength).fill(0x5a)
      : text.encode(entryText);
    manifest = {
      entries: [{
        digest: streamedEntry
          ? await largeEntryReference(entry, digestProvider, signal)
          : entryReference(entry, digestProvider),
        length: entry.byteLength,
        logicalName: 'restored/output.txt',
        mediaType: 'text/plain',
      }],
      profile: 'QV-PRIVATE-REPRESENTATION-v1',
      salt: 'a5'.repeat(32),
      schema: 'quantum-vault-private-representation-manifest/v3',
      version: 3,
    };
    if (multiEntry) manifest.entries.unshift({ digest: entryReference(new Uint8Array(0), digestProvider), length: 0,
      logicalName: 'empty.bin', mediaType: null });
    manifestBytes = canonicalizeJsonToBytes(manifest);
    if (qvrpByteLength === undefined) break;
    const exactEntryLength = qvrpByteLength - 32 - manifestBytes.byteLength;
    if (exactEntryLength < 0) throw new RangeError('qvrpByteLength is too small');
    if (exactEntryLength === entry.byteLength) break;
    targetEntryLength = exactEntryLength;
  } while (true);
  const qvrp = streamedEntry
    ? {
      bytes: concatBytes([
        text.encode('QVRP'),
        integer(2, 1),
        integer(2, 0),
        integer(4, manifestBytes.byteLength),
        integer(4, 1),
        integer(8, entry.byteLength),
        manifestBytes,
        integer(8, entry.byteLength),
        entry,
      ]),
      manifestBytes,
    }
    : writeExploratoryV3Qvrp({ digestProvider, entries: multiEntry ? [new Uint8Array(0), entry] : [entry], manifest });
  if (qvrpByteLength !== undefined && qvrp.bytes.byteLength !== qvrpByteLength) {
    throw new Error('failed to construct exact-length QVRP fixture');
  }
  if (entryByteLength !== undefined && entry.byteLength !== entryByteLength) {
    throw new Error('failed to construct exact-length representation entry fixture');
  }
  const qvrpPlaintext = qvrp.bytes;
  if (qvrpEntryTamper) qvrpPlaintext[qvrpPlaintext.byteLength - 1] ^= 1;
  const representationBytes = qvrp.manifestBytes;
  const representation = readExploratoryV3RepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });
  const substitutedManifestRef = { ...representation.reference, digestValue: 'ab'.repeat(64) };
  const payloadManifestRef = ['payload', 'both'].includes(manifestCommitmentTamper)
    ? substitutedManifestRef : representation.reference;
  const payloadFrameBytes = streamedEntry
    ? buildLargePayloadFrame({
      archiveId,
      dek,
      plaintext: qvrpPlaintext,
      representationRootRef: payloadManifestRef,
      signal,
    })
    : (await encryptExploratoryV3Payload({
      archiveId,
      dek,
      digestProvider,
      operations: payloadOperations,
      payloadDomain: new Uint8Array(32).fill(0x44),
      plaintext: qvrpPlaintext,
      representationRootRef: payloadManifestRef,
    })).frameBytes;
  if (payloadTagTamper) payloadFrameBytes[payloadFrameBytes.byteLength - 1] ^= 1;
  const payloadForPackage = streamedEntry
    ? await readExploratoryV3PayloadFrameSource({
      digestProvider,
      source: createExploratoryV3MemoryByteSource(payloadFrameBytes),
    })
    : readExploratoryV3PayloadFrame({ bytes: payloadFrameBytes, digestProvider });
  const routeValue = {
    archiveId,
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    routeNonce: '33'.repeat(32),
    schema: 'quantum-vault-recovery-route/v3',
    thresholdSlotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
    version: 3,
  };
  const routeBytes = canonicalizeJsonToBytes(routeValue);
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider });
  const extraRouteBytes = extraThresholdRoute ? canonicalizeJsonToBytes({ ...routeValue, routeNonce: '34'.repeat(32) }) : null;
  const extraRoute = extraRouteBytes && readExploratoryV3RecoveryRoute({ bytes: extraRouteBytes, digestProvider });
  const builtEnvelope = await buildExploratoryV3Envelope({
    archiveId,
    dek,
    digestProvider,
    operations: slotOperations,
    payloadRef: payloadForPackage.reference,
    slots: [{
      recoveryRouteRef: route.reference,
      slotId: '55'.repeat(32),
      slotKind: 'threshold-recovery',
      slotSecret: recoverySecret,
    }, ...(extraRoute ? [{ recoveryRouteRef: extraRoute.reference, slotId: '56'.repeat(32),
      slotKind: 'threshold-recovery', slotSecret: new Uint8Array(32).fill(0x75) }] : [])],
  });
  let envelopeFrameBytes = builtEnvelope.frameBytes;
  if (slotTagTamper) {
    const document = structuredClone(builtEnvelope.envelope);
    const first = document.slotSetTag[0] === '0' ? '1' : '0';
    document.slotSetTag = `${first}${document.slotSetTag.slice(1)}`;
    envelopeFrameBytes = encodeExploratoryV3EnvelopeFrame({
      envelopeBytes: canonicalizeJsonToBytes(document),
    });
  }
  const envelope = readExploratoryV3EnvelopeFrame({
    bytes: envelopeFrameBytes,
    digestProvider,
  });
  const stateValue = {
    archiveApprovalPolicyRef: null,
    archiveId,
    archiveStateProfileId,
    canonicalizationProfileId: 'QV-JSON-RFC8785-v1',
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    disclosurePolicyId: 'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1',
    envelopeRef: envelope.reference,
    formatGeneration: 3,
    governanceRootRef: null,
    minimumDisclosureProfileId: 'QV-DISCLOSURE-TRANSPARENT-AUDIT-v1',
    operatingProfileId: 'QV-OPERATING-PERSONAL-BACKUP-v1',
    payloadRef: payloadForPackage.reference,
    publicDescriptionRef: null,
    representationManifestRef: ['state', 'both'].includes(manifestCommitmentTamper)
      ? substitutedManifestRef : representation.reference,
    representationProfileId: 'QV-PRIVATE-REPRESENTATION-v1',
    schema: 'quantum-vault-archive-state/v3',
    version: 3,
  };
  const stateBytes = canonicalizeJsonToBytes(stateValue);
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });
  const shares = await writeExploratoryV3QvshSet({
    digestProvider,
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill(0x29),
    secret: recoverySecret,
    shareCount,
    threshold: shareThreshold,
  });
  // The independent maximum-size oracle implements the 2-of-3 matrix. Other
  // geometries use the existing writer within its per-fragment allocation cap.
  const fragments = streamedEntry && shareCount === 3 && fragmentRecoveryCount === 2
    ? await buildLargeSystematicFragments(
      payloadFrameBytes,
      digestProvider,
      largeParityTamper,
      signal,
    )
    : await writeExploratoryV3QvfrSet({
      digestProvider,
      fragmentCount: shareCount,
      recoveryCount: fragmentRecoveryCount,
      source: payloadFrameBytes,
    });
  const leaves = shares.map((share, index) => ({
    capsuleIndex: index,
    distributionNonce,
    fragmentDigest: fragments[index].fragmentReference,
    fragmentIndex: index,
    fragmentLength: fragments[index].totalBytes,
    holderKind: 'personal',
    leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
    participantAuthenticationKeyRef: null,
    participantId: null,
    participantSetRef: null,
    shareCoordinate: index + 1,
    shareDigest: share.shareCommitment,
    shareLength: share.bytes.byteLength,
    stateRef: state.reference,
  }));
  const merkle = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves.map(canonicalizeJsonToBytes),
    digestProvider,
  });
  const cohortValue = {
    archiveId,
    ceremonyResultRef: null,
    custodySchemeId: 'dealer-shamir',
    distributionNonce,
    fragmentCount: shareCount,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: shareCount,
    participantSetRef: null,
    recoveryRouteRef: route.reference,
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: merkle.descriptor,
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount,
    shareEpoch: 0,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    shareThreshold,
    stateRef: state.reference,
    version: 3,
  };
  const cohortBytes = canonicalizeJsonToBytes(cohortValue);
  const cohort = readExploratoryV3CustodyCohort({ bytes: cohortBytes, digestProvider });
  const records = [
    { bytes: stateBytes, reference: state.reference },
    { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeFrameBytes, reference: envelope.reference },
    { bytes: routeBytes, reference: route.reference },
    ...(extraRoute ? [{ bytes: extraRouteBytes, reference: extraRoute.reference }] : []),
  ].sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference }) => reference);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: state.reference, role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
    dependencies: inventory,
    requiredRoots: roots,
    schema: 'quantum-vault-recovery-closure/v3',
    version: 3,
  });
  const snapshotBytes = canonicalizeJsonToBytes({
    criticalRoots: roots,
    inventory,
    predecessorSnapshotRef: null,
    schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
    snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1',
    snapshotStage: 'pre-acceptance',
    version: 3,
  });
  const qvcl = encodeQvcl(closureBytes, snapshotBytes, records.map(({ bytes }) => bytes));
  const parsedClosure = readExploratoryV3Qvcl({ bytes: qvcl, digestProvider });
  const listed = merkle.leafHashes.map((hash) => Buffer.from(hash).toString('hex'));
  if (inventoryTamper === 'altered') listed[listed.length - 1] = listed[listed.length - 1].replace(/^./u, (c) => (c === '0' ? '1' : '0'));
  else if (inventoryTamper === 'reordered') [listed[1], listed[2]] = [listed[2], listed[1]];
  else if (![undefined, 'unprofiled', 'missing'].includes(inventoryTamper)) throw new TypeError('unknown inventory tamper');
  const capsules = leaves.map((leaf, index) => {
    checkFixtureCancellation(signal);
    const descriptor = canonicalizeJsonToBytes({
      ...(listInventory && inventoryTamper !== 'missing' ? { cohortLeafHashesHex: listed } : {}),
      capsuleIndex: index,
      closureRef: parsedClosure.closure.reference,
      cohortRef: cohort.reference,
      fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
      merkleLeaf: leaf,
      merkleProofHex: Buffer.from(merkle.proofs[index]).toString('hex'),
      packageSnapshotRef: parsedClosure.snapshot.reference,
      profileId: listInventory && inventoryTamper !== 'unprofiled' ? 'QV-INNER-CAPSULE-INVENTORY-v1' : 'QV-INNER-CAPSULE-v1',
      recoveryRouteRef: route.reference,
      schema: 'quantum-vault-inner-capsule-descriptor/v3',
      shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
      version: 3,
    });
    return encodeQvic(
      descriptor,
      shares[index].bytes,
      qvcl,
      concatBytes(fragments[index].frameChunks),
    );
  });
  return Object.freeze({
    capsules: Object.freeze(capsules),
    digestProvider,
    expectedEntry: Uint8Array.from(entry),
    expectedCohortRef: cohort.reference,
    expectedStateRef: state.reference,
    payloadFrameByteLength: payloadFrameBytes.byteLength,
    payloadOperations,
    qvrpByteLength: qvrpPlaintext.byteLength,
    slotOperations,
    workCounter,
  });
}

function mlKemPublicKeyReference(publicKey, digestProvider) {
  const digest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-KEY-OBJECT-GENERATION-1' }),
      Object.freeze({ id: 2, type: 'ASCII_ID', value: 'ML-KEM-1024-FIPS203-v1' }),
      Object.freeze({ id: 3, type: 'ASCII_ID', value: 'ML-KEM-1024-RAW-EK-v1' }),
      Object.freeze({ id: 4, type: 'OCTETS', value: publicKey }),
    ]),
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
}

function mlKemSeedPrivateKey(seed) {
  const output = new Uint8Array(ML_KEM_SEED_PRIVATE_KEY_PREFIX.byteLength + seed.byteLength);
  output.set(ML_KEM_SEED_PRIVATE_KEY_PREFIX);
  output.set(seed, ML_KEM_SEED_PRIVATE_KEY_PREFIX.byteLength);
  return output;
}

export async function buildV3M2MaximumSealedRecoveryCorpusFixture({
  qvrpByteLength = V3_M2_ADVERTISED_REPRESENTATION_MAXIMUM_BYTES,
  signal,
} = {}) {
  checkFixtureCancellation(signal);
  assertV3M2QualifiedFixtureRuntime({
    node: process.version,
    openssl: process.versions.openssl,
  });
  if (!Number.isSafeInteger(qvrpByteLength)
    || qvrpByteLength < 1_024
    || qvrpByteLength > V3_M2_ADVERTISED_REPRESENTATION_MAXIMUM_BYTES) {
    throw new TypeError('qvrpByteLength exceeds the advertised bounded fixture range');
  }
  const fixture = await buildV3M2RecoveryFixture({
    qvrpByteLength,
    signal,
  });
  if (fixture.qvrpByteLength !== qvrpByteLength
    || fixture.expectedEntry.byteLength >= qvrpByteLength) {
    throw new Error('maximum fixture did not preserve encoded-representation sizing semantics');
  }
  const seed = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
  const keys = ml_kem1024.keygen(seed);
  const recipientPublicKey = Uint8Array.from(keys.publicKey);
  keys.secretKey.fill(0);
  const claimedPublicKeyRef = mlKemPublicKeyReference(
    recipientPublicKey,
    fixture.digestProvider,
  );
  const preflightSeed = new Uint8Array(64).fill(0x55);
  const preflightKeys = ml_kem1024.keygen(preflightSeed);
  const preflightPair = ml_kem1024.encapsulate(
    preflightKeys.publicKey,
    new Uint8Array(32).fill(0x66),
  );
  const workCounter = {
    gcmDecryptCalls: 0,
    gcmEncryptCalls: 0,
    kmacCalls: 0,
    unwrapCalls: 0,
    wrapCalls: 0,
  };
  const { payloadOperations, slotOperations } = cryptoOperations(workCounter);
  let encapsulationCounter = 0;
  let randomCounter = 0;
  const operations = defineExploratoryV3QvcsOperations({
    decapsulate: ({ ciphertext, seed: inputSeed }) => {
      const { secretKey } = ml_kem1024.keygen(inputSeed);
      const providerOutput = ml_kem1024.decapsulate(ciphertext, secretKey);
      try { return Uint8Array.from(providerOutput); } finally { providerOutput.fill(0); secretKey.fill(0); }
    },
    decryptRecord: payloadOperations.decryptRecord,
    encryptRecord: payloadOperations.encryptRecord,
    encapsulate: ({ publicKey }) => {
      const randomness = new Uint8Array(32).fill((++encapsulationCounter) & 0xff);
      const pair = ml_kem1024.encapsulate(publicKey, randomness);
      try {
        return {
          ciphertext: Uint8Array.from(pair.cipherText),
          sharedSecret: Uint8Array.from(pair.sharedSecret),
        };
      } finally {
        randomness.fill(0);
        pair.cipherText.fill(0);
        pair.sharedSecret.fill(0);
      }
    },
    kmac256: payloadOperations.kmac256,
    preflight: () => ({
      ciphertext: Uint8Array.from(preflightPair.cipherText),
      publicKey: Uint8Array.from(preflightKeys.publicKey),
      seed: Uint8Array.from(preflightSeed),
      sharedSecret: Uint8Array.from(preflightPair.sharedSecret),
    }),
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill((++randomCounter) & 0xff),
    seedExpand: ({ seed: inputSeed }) => {
      const pair = ml_kem1024.keygen(inputSeed);
      try {
        return { publicKey: Uint8Array.from(pair.publicKey) };
      } finally {
        pair.secretKey.fill(0);
        pair.publicKey.fill(0);
      }
    },
    unwrapDek: slotOperations.unwrapDek,
  });
  const capsules = [];
  let privateKeyDer;
  try {
    for (const innerCapsuleBytes of fixture.capsules) {
      checkFixtureCancellation(signal);
      const sealed = await createExploratoryV3Qvcs({
        authorizeCreation: async () => true,
        creationTransaction: createExploratoryV3QvcsCreationTransaction(),
        digestProvider: fixture.digestProvider,
        innerCapsuleBytes,
        operations,
        participantBindingKind: 0,
        participantId: new Uint8Array(32),
        participantSetReferenceDigest: new Uint8Array(64),
        recipientPublicKey,
        recipientPublicKeyRef: claimedPublicKeyRef,
      });
      capsules.push(sealed.bytes);
    }
    privateKeyDer = mlKemSeedPrivateKey(seed);
    return Object.freeze({
      candidate: Object.freeze({
        claimedPublicKeyRef,
        kemSuiteId: 'ML-KEM-1024-FIPS203-v1',
        keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
        privateKeyDer,
        privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1',
      }),
      capsules: Object.freeze(capsules),
      dispose() {
        privateKeyDer.fill(0);
        recipientPublicKey.fill(0);
        for (const bytes of capsules) bytes.fill(0);
        fixture.expectedEntry.fill(0);
        for (const bytes of fixture.capsules) bytes.fill(0);
      },
      expectedEntry: fixture.expectedEntry,
      expectedCohortRef: fixture.expectedCohortRef,
      digestProvider: fixture.digestProvider,
      qvrpByteLength: fixture.qvrpByteLength,
      testMaterialClassification: V3_M2_PUBLIC_TEST_MATERIAL_CLASSIFICATION,
    });
  } catch (error) {
    privateKeyDer?.fill(0);
    recipientPublicKey.fill(0);
    for (const bytes of capsules) bytes.fill(0);
    fixture.expectedEntry.fill(0);
    for (const bytes of fixture.capsules) bytes.fill(0);
    throw error;
  } finally {
    seed.fill(0);
    preflightSeed.fill(0);
    preflightKeys.secretKey.fill(0);
    preflightKeys.publicKey.fill(0);
    preflightPair.cipherText.fill(0);
    preflightPair.sharedSecret.fill(0);
  }
}
