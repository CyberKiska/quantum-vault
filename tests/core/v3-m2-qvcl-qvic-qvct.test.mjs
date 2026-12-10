import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_M2_ERROR_CODES,
  V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  createExploratoryV3MemoryByteSource,
  createExploratoryV3VerifiedSnapshotByteSource,
  defineExploratoryV3ImmutableByteSource,
  readExploratoryV3ByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { readExploratoryV3Qvfr, writeExploratoryV3Qvfr } from '../../src/core/crypto/v3/m2/qvfr.js';
import {
  disposeExploratoryV3Qvsh,
  readExploratoryV3Qvsh,
  writeExploratoryV3Qvsh,
} from '../../src/core/crypto/v3/m2/qvsh.js';
import { readExploratoryV3Qvrp } from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  V3_QVIC_LOCAL_MAXIMUM_BYTES,
  V3_QVIC_HEADER_BYTES,
  disposeExploratoryV3VerifiedQvic,
  readExploratoryV3Qvic,
  readExploratoryV3QvicSource,
  isExploratoryV3VerifiedQvic,
  verifyExploratoryV3Qvic,
  verifyExploratoryV3QvicSource,
} from '../../src/core/crypto/v3/m2/qvic.js';
import {
  V3_QVCT_LOCAL_MAXIMUM_BYTES,
  V3_QVCT_WIRE_MAXIMUM_BYTES,
  defineExploratoryV3QvctRecoveryOperations,
  openExploratoryV3QvctSource,
  readExploratoryV3Qvct,
  readExploratoryV3QvctSource,
  readExploratoryV3QvctStructureSource,
  withExploratoryV3QvctRecoveryBatch,
  withExploratoryV3QvctCreationSource,
  withExploratoryV3QvctSourceRecoveryBatch,
} from '../../src/core/crypto/v3/m2/qvct.js';
import { readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';
import {
  V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
  V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  isExploratoryV3RecoveryProviderPreflightReceipt,
} from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { unwrapExploratoryV3DekWithWebCrypto } from '../../src/core/crypto/v3/qenc/slots.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

let digestProvider;
let fixture;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  fixture = await buildFixture();
});

function reference(objectType, byte) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: byte.toString(16).padStart(2, '0').repeat(64),
    objectType,
  };
}

function u16(value) {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value, false);
  return bytes;
}

function u32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

function u64(value) {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), false);
  return bytes;
}

async function importAesKey(key, algorithm, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, algorithm, false, [usage]);
}

const qvctRecoveryFunctions = Object.freeze({
  decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
    const combined = concatBytes([ciphertext, tag]);
    return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt(
      { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
      await importAesKey(key, 'AES-GCM', 'decrypt'),
      combined,
    ));
  },
  encryptRecord: async ({ aad, key, nonce, plaintext }) => {
    const combined = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt(
      { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
      await importAesKey(key, 'AES-GCM', 'encrypt'),
      plaintext,
    ));
    return { ciphertext: combined.slice(0, -16), tag: combined.slice(-16) };
  },
  kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(
    kmac256(key, input, {
      dkLen: outputBytes,
      personalization: new TextEncoder().encode(customization),
    }),
  ),
  randomBytes: ({ bytes }) => new Uint8Array(bytes).fill(0x5a),
  unwrapDek: ({ kek, wrappedDek }) => unwrapExploratoryV3DekWithWebCrypto({ subtle: nodeCrypto.webcrypto.subtle, kek, wrappedDek }),
});

function qvctRecoveryOperations(overrides = {}) {
  return defineExploratoryV3QvctRecoveryOperations({
    ...qvctRecoveryFunctions,
    ...overrides,
  });
}

function invalidDigestProviders(provider) {
  const { createStream: _createStream, ...missingCreateStream } = provider;
  return [
    {
      id: 'descriptor',
      provider: { ...provider, format: `${provider.format}-invalid` },
    },
    { id: 'member', provider: missingCreateStream },
    {
      id: 'status',
      provider: { ...provider, status: 'operational' },
    },
  ];
}

function cancellingStreamingDigestProvider(provider, boundary, controller) {
  let updateCalls = 0;
  return Object.freeze({
    ...provider,
    createStream: (options) => {
      const inner = provider.createStream(options);
      if (boundary === 'create-stream') controller.abort();
      let stream;
      stream = Object.freeze({
        finalize: () => {
          const output = inner.finalize();
          if (boundary === 'finalize') controller.abort();
          return output;
        },
        update: (bytes) => {
          inner.update(bytes);
          updateCalls += 1;
          if (boundary === `update-${updateCalls}`) controller.abort();
          return stream;
        },
      });
      return stream;
    },
  });
}

function qvclBytes(closureBytes, snapshotBytes, records) {
  const area = concatBytes(records.flatMap((bytes) => [u64(bytes.byteLength), bytes]));
  return concatBytes([
    new TextEncoder().encode('QVCL'), u16(3), u16(0),
    u32(closureBytes.byteLength), u32(snapshotBytes.byteLength), u32(records.length),
    u64(area.byteLength), closureBytes, snapshotBytes, area,
  ]);
}

async function buildFixture() {
  const inventory = [
    reference('archive-state', 0x11),
    reference('custody-cohort', 0x22),
    reference('envelope', 0x33),
    reference('recovery-route', 0x44),
  ];
  const roots = [
    { reference: inventory[1], role: 'cohort' },
    { reference: inventory[2], role: 'envelope' },
    { reference: inventory[3], role: 'recovery-route' },
    { reference: inventory[0], role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId: '66'.repeat(32),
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
  const qvcl = qvclBytes(
    closureBytes,
    snapshotBytes,
    inventory.map((_, index) => Uint8Array.of(0x7b, index, 0x7d)),
  );
  const parsedQvcl = readExploratoryV3Qvcl({ bytes: qvcl, digestProvider });
  const qvsh = writeExploratoryV3Qvsh({
    coordinate: 1,
    digestProvider,
    evaluations: Uint8Array.from({ length: 32 }, (_, index) => index),
  });
  const qvfr = await writeExploratoryV3Qvfr({
    blockCount: 1,
    body: new Uint8Array(4_096),
    digestProvider,
    fragmentCount: 3,
    fragmentIndex: 0,
    originalLength: 1,
    recoveryCount: 2,
  });
  const descriptorBytes = canonicalizeJsonToBytes({
    capsuleIndex: 0,
    closureRef: parsedQvcl.closure.reference,
    cohortRef: inventory[1],
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    merkleLeaf: {
      capsuleIndex: 0,
      distributionNonce: '77'.repeat(32),
      fragmentDigest: qvfr.fragmentReference,
      fragmentIndex: 0,
      fragmentLength: 4_132,
      holderKind: 'personal',
      leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
      participantAuthenticationKeyRef: null,
      participantId: null,
      participantSetRef: null,
      shareCoordinate: 1,
      shareDigest: qvsh.shareCommitment,
      shareLength: 41,
      stateRef: inventory[0],
    },
    merkleProofHex: '00',
    packageSnapshotRef: parsedQvcl.snapshot.reference,
    profileId: 'QV-INNER-CAPSULE-v1',
    recoveryRouteRef: inventory[3],
    schema: 'quantum-vault-inner-capsule-descriptor/v3',
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    version: 3,
  });
  const qvic = concatBytes([
    new TextEncoder().encode('QVIC'), u16(3), u16(0), u32(descriptorBytes.byteLength),
    u16(41), u16(0), u64(qvcl.byteLength), u64(4_132), descriptorBytes,
    qvsh.bytes, qvcl, ...qvfr.frameChunks,
  ]);
  const qvct = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0), u64(qvic.byteLength), qvic,
  ]);
  return { descriptorBytes, qvcl, qvct, qvic };
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

test('QVCL validates exact bounded carrier structure without claiming graph closure', () => {
  const parsed = readExploratoryV3Qvcl({ bytes: fixture.qvcl, digestProvider });
  assert.equal(parsed.recordCount, 4);
  assert.equal(parsed.records.length, 4);
  assert.equal(parsed.standaloneFramingValidated, true);
  assert.equal(parsed.inventoryRecordsSemanticallyValidated, false);
  assert.equal(parsed.inventoryIdentityEvaluated, false);
  assert.equal(parsed.graphClosureEvaluated, false);
  assert.equal(parsed.conformingBytesEnabled, false);
  const exposed = parsed.records;
  exposed[0].bytes.fill(0);
  assert.equal(parsed.records[0].bytes[0], 0x7b);
});

test('QVIC parses canonical descriptor and exact QVSH/QVCL/QVFR body order', async () => {
  const parsed = await readExploratoryV3Qvic({ bytes: fixture.qvic, digestProvider });
  assert.equal(parsed.descriptor.capsuleIndex, 0);
  assert.equal(parsed.share.coordinate, 1);
  assert.equal(parsed.fragment.fragmentIndex, 0);
  assert.equal(parsed.closureCarrier.recordCount, 4);
  assert.deepEqual(parsed.merkleProof, Uint8Array.of(0));
  assert.equal(parsed.standaloneFramingValidated, true);
  assert.equal(parsed.orderedJoinsEvaluated, false);
  assert.equal(parsed.plaintextReleaseEnabled, false);

  const shareInvalid = Uint8Array.from(fixture.qvic);
  const descriptorLength = new DataView(
    shareInvalid.buffer, shareInvalid.byteOffset, shareInvalid.byteLength,
  ).getUint32(8, false);
  shareInvalid[32 + descriptorLength] ^= 0xff;
  await assert.rejects(
    readExploratoryV3Qvic({ bytes: shareInvalid, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
});

test('QVIC verification has one QVCL owner on success and post-QVCL join failure', async () => {
  const bytes = Uint8Array.from(await readFile(
    'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
  ));
  const success = {};
  const verified = await verifyExploratoryV3Qvic({
    bytes,
    digestProvider,
    testOnlyCleanupCounter: success,
  });
  assert.equal(verified.closure.qvcl, verified.capsule.closureCarrier);
  assert.equal(success.qvclVerificationCount, 1);
  assert.equal(success.qvclReusedParsedObject, true);
  disposeExploratoryV3VerifiedQvic({ verifiedCapsule: verified });
  assert.deepEqual(success, {
    qvclDisposalCount: 1,
    qvclRawClosureWiped: true,
    qvclRawRecordsWiped: true,
    qvclRawSnapshotWiped: true,
    qvclReusedParsedObject: true,
    qvclVerificationCount: 1,
    qvicRetainedClosureWiped: true,
  });

  const descriptorLength = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    .getUint32(8, false);
  const descriptor = JSON.parse(new TextDecoder().decode(
    bytes.subarray(V3_QVIC_HEADER_BYTES, V3_QVIC_HEADER_BYTES + descriptorLength),
  ));
  descriptor.closureRef.digestValue = `${descriptor.closureRef.digestValue[0] === '0' ? '1' : '0'}${
    descriptor.closureRef.digestValue.slice(1)}`;
  const substitutedDescriptor = canonicalizeJsonToBytes(descriptor);
  assert.equal(substitutedDescriptor.byteLength, descriptorLength);
  const joinFailureBytes = Uint8Array.from(bytes);
  joinFailureBytes.set(substitutedDescriptor, V3_QVIC_HEADER_BYTES);
  substitutedDescriptor.fill(0);
  const failure = {};
  await assert.rejects(verifyExploratoryV3Qvic({
    bytes: joinFailureBytes,
    digestProvider,
    testOnlyCleanupCounter: failure,
  }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
  assert.deepEqual(failure, {
    qvclDisposalCount: 1,
    qvclRawClosureWiped: true,
    qvclRawRecordsWiped: true,
    qvclRawSnapshotWiped: true,
    qvclReusedParsedObject: true,
    qvclVerificationCount: 1,
    qvicRetainedClosureWiped: true,
  });
});

test('QVCT exposes only an explicitly transparent, still-disabled QVIC result', async () => {
  const parsed = await readExploratoryV3Qvct({ bytes: fixture.qvct, digestProvider });
  assert.equal(parsed.innerCapsuleLength, fixture.qvic.byteLength);
  assert.equal(parsed.disclosure, 'complete-inner-capsule-public');
  assert.equal(parsed.disclosureFloorEvaluated, false);
  assert.equal(parsed.releaseEligible, false);
});

test('QVIC and QVCT source readers preserve exact framing without whole-source reads', async () => {
  let maximumRead = 0;
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(fixture.qvct.byteLength),
    read: ({ length, offset }) => {
      maximumRead = Math.max(maximumRead, length);
      return fixture.qvct.slice(Number(offset), Number(offset) + length);
    },
  });
  const parsed = await readExploratoryV3QvctSource({ source, digestProvider });
  assert.equal(parsed.innerCapsuleLength, fixture.qvic.byteLength);
  assert.equal(parsed.innerCapsule.sourceNative, true);
  assert.equal(maximumRead <= 1_048_576, true);

  const qvic = await readExploratoryV3QvicSource({
    source: createExploratoryV3MemoryByteSource(fixture.qvic),
    digestProvider,
  });
  assert.equal(qvic.fragment.fragmentIndex, 0);
  assert.equal(qvic.sourceNative, true);
  assert.equal(qvic.plaintextReleaseEnabled, false);
});

test('source-native QVCT revalidates one exact transparent carrier before stage 9', async () => {
  const inner = Uint8Array.from(await readFile(
    'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
  ));
  const bytes = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0), u64(inner.byteLength), inner,
  ]);
  const opened = await openExploratoryV3QvctSource({
    source: createExploratoryV3MemoryByteSource(bytes),
    digestProvider,
  });
  assert.equal(opened.carrierIdentityRevalidated, true);
  assert.equal(opened.verifiedCapsule.stage9Eligible, true);
  assert.equal(opened.sourceNative, true);
  assert.equal(opened.plaintextReleaseEnabled, false);

  let completeReads = 0;
  const changingSource = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(bytes.byteLength),
    read: ({ length, offset }) => {
      const output = bytes.slice(Number(offset), Number(offset) + length);
      if (offset === 0n && length === bytes.byteLength) {
        completeReads += 1;
        if (completeReads === 2) output[output.byteLength - 1] ^= 1;
      }
      return output;
    },
  });
  await assert.rejects(
    openExploratoryV3QvctSource({ source: changingSource, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.STAGING_FAILED),
  );
  assert.equal(completeReads, 2);

  const truncated = createExploratoryV3MemoryByteSource(bytes.subarray(0, bytes.byteLength - 1));
  await assert.rejects(
    readExploratoryV3QvctSource({ source: truncated, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(openExploratoryV3QvctSource({
    source: createExploratoryV3MemoryByteSource(bytes),
    digestProvider,
    signal: controller.signal,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
});

test('the transparent source batch distinguishes duplicate, ineligible and changed sources', async () => {
  const dir = 'docs/schema/corpus/v3/m2/deep-archive/';
  const positive = Uint8Array.from(await readFile(dir + 'positive-0.qvct'));
  const extraSlot = Uint8Array.from(await readFile(dir + 'extra-slot-0.qvct'));
  const raw = defineExploratoryV3ImmutableByteSource({
    byteLength: positive.length,
    read: ({ length, offset }) => positive.slice(Number(offset), Number(offset) + length),
  });
  const { source } = await createExploratoryV3VerifiedSnapshotByteSource({ digestProvider, source: raw });
  const report = {};
  const options = { digestProvider, excludeUnopened: true, operations: qvctRecoveryOperations(), report,
    sources: [source, source, createExploratoryV3MemoryByteSource(extraSlot)] };
  await withExploratoryV3QvctSourceRecoveryBatch({
    ...options, authorizeSecretWork: async () => true, consume: (opened) => assert.equal(opened.length, 1),
  });
  assert.deepEqual(report.carrierStatuses, ['opened', 'duplicate', 'policy-ineligible']);
  const second = createExploratoryV3MemoryByteSource(await readFile(dir + 'positive-1.qvct'));
  const oversized = Uint8Array.from(positive);
  new DataView(oversized.buffer).setUint32(16 + 8, 0xffff_ffff, false);
  const oversizeOptions = { ...options, sources: [source, second, createExploratoryV3MemoryByteSource(oversized)],
    authorizeSecretWork: async () => true };
  await withExploratoryV3QvctSourceRecoveryBatch({ ...oversizeOptions,
    consume: (opened) => assert.equal(opened.length, 2) });
  assert.deepEqual(report.carrierStatuses, ['opened', 'opened', 'resource-limit']);
  await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({ ...oversizeOptions,
    excludeUnopened: false, consume: () => { throw new Error('must not publish'); } }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  let consumed = false;
  await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({
    ...options,
    authorizeSecretWork: async ({ carrierIndex }) => { if (carrierIndex === 0) positive[16] ^= 1; return true; },
    consume: () => { consumed = true; },
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(consumed, false);
});

test('a QVFR read or Merkle digest fault on a spare cannot be excluded after an intact pair', async () => {
  const dir = 'docs/schema/corpus/v3/m2/deep-archive/';
  const files = await Promise.all([0, 1, 2].map((i) => readFile(dir + `positive-${i}.qvct`)));
  for (const fault of ['fragment-read', 'merkle-provider', 'merkle-digest']) {
    let activeInput, armRead = false, injected = 0, consumed = false;
    function frameContains(bytes, purpose) {
      return Buffer.from(bytes.buffer, bytes.byteOffset, Math.min(128, bytes.byteLength)).includes(purpose);
    }
    const provider = Object.freeze({
      ...digestProvider,
      createStream(options) {
        const stream = digestProvider.createStream(options);
        return { ...stream, update(bytes) {
          if (activeInput === 2 && fault === 'fragment-read' && bytes.length < 128
            && frameContains(bytes, 'payload-fragment-commitment/v1')) armRead = true;
          return stream.update(bytes);
        } };
      },
      oneShot(bytes, options) {
        if (activeInput === 2 && fault !== 'fragment-read' && frameContains(bytes, 'cohort-merkle-leaf/v1')) {
          injected++;
          if (fault === 'merkle-provider') throw new V3M2Error(V3_M2_ERROR_CODES.FORMAT_INVALID);
          return new Uint8Array(64);
        }
        return digestProvider.oneShot(bytes, options);
      },
    });
    const sources = [];
    for (const [i, bytes] of files.entries()) {
      const raw = defineExploratoryV3ImmutableByteSource({ byteLength: bytes.length, read: ({ offset, length }) => {
        activeInput = i;
        if (armRead && i === 2) { injected++; throw new Error('simulated lost input'); }
        return Uint8Array.from(bytes.subarray(Number(offset), Number(offset) + length));
      } });
      sources.push((await createExploratoryV3VerifiedSnapshotByteSource({ source: raw, digestProvider: provider })).source);
    }
    activeInput = undefined;
    const report = {};
    await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({
      authorizeSecretWork: async () => true, consume: () => { consumed = true; },
      digestProvider: provider, excludeUnopened: true, operations: qvctRecoveryOperations(), report, sources,
    }), fault === 'fragment-read' ? m2Error(V3_M2_ERROR_CODES.STAGING_FAILED) : undefined);
    assert.ok(injected > 0, fault);
    assert.deepEqual(report.carrierStatuses, ['opened', 'opened']);
    assert.equal(consumed, false);
  }
});

test('QVCT recovery batches run one full-recovery preflight after every authorization',
  async () => {
    const inner = Uint8Array.from(await readFile(
      'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
    ));
    const bytes = concatBytes([
      new TextEncoder().encode('QVCT'), u16(3), u16(0), u64(inner.byteLength), inner,
    ]);
    const operations = qvctRecoveryOperations();

    for (const sourceNative of [false, true]) {
      const authorizationOrder = [];
      const counter = {};
      let retained;
      let retainedQvcl;
      let info;
      const common = {
        authorizeSecretWork: async ({ carrierIndex, carrierKind }) => {
          assert.equal(carrierKind, 'qvct');
          authorizationOrder.push(carrierIndex);
          return true;
        },
        consume: async (capsules, batchInfo) => {
          retained = capsules;
          info = batchInfo;
          assert.ok(capsules.every((capsule) => capsule.stage9Eligible));
          retainedQvcl = capsules[0].closure.qvcl;
          assert.equal(retainedQvcl, capsules[0].capsule.closureCarrier);
          return true;
        },
        digestProvider,
        operations,
        testOnlyWorkCounter: counter,
      };
      if (sourceNative) {
        await withExploratoryV3QvctSourceRecoveryBatch({
          ...common,
          sources: [
            createExploratoryV3MemoryByteSource(bytes),
            createExploratoryV3MemoryByteSource(bytes),
          ],
        });
      } else {
        await withExploratoryV3QvctRecoveryBatch({
          ...common,
          carriers: [bytes, bytes],
        });
      }
      assert.deepEqual(authorizationOrder, [0, 1]);
      assert.equal(counter.preflightCalls, 1);
      assert.deepEqual(
        counter.recoveryProviderPreflightOperationCalls,
        V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
      );
      assert.deepEqual(
        counter.recoveryProviderPreflightTrace,
        V3_QVCT_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
      );
      assert.equal(info.providerPreflightCalls, 1);
      assert.equal(info.recoveryWideProviderPreflight, true);
      assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
        carrierKind: 'qvct',
        digestProvider,
        operations,
        receipt: info.providerPreflightReceipt,
      }), true);
      assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
        carrierKind: 'qvct',
        digestProvider,
        operations,
        receipt: Object.freeze({}),
      }), false);
      assert.ok(retained.every((capsule) => !isExploratoryV3VerifiedQvic(capsule)));
      assert.ok(retained.every(({ capsule }) => (
        capsule.share.evaluations.every((byte) => byte === 0)
      )));
      assert.ok(retained.every(({ capsule }) => (
        capsule.closureCarrierBytes.every((byte) => byte === 0)
      )));
      assert.ok(retainedQvcl.closureBytes.every((byte) => byte === 0));
      assert.ok(retainedQvcl.snapshotBytes.every((byte) => byte === 0));
      assert.ok(retainedQvcl.records.every(({ bytes: recordBytes }) => (
        recordBytes.every((byte) => byte === 0)
      )));
    }

    const authorizationMutable = Uint8Array.from(bytes);
    const preflightMutable = Uint8Array.from(bytes);
    let mutationConsumerCalls = 0;
    await withExploratoryV3QvctRecoveryBatch({
      authorizeSecretWork: async ({ carrierIndex }) => {
        if (carrierIndex === 0) authorizationMutable.fill(0);
        return true;
      },
      carriers: [authorizationMutable, preflightMutable],
      consume: async () => { mutationConsumerCalls += 1; return true; },
      digestProvider,
      operations: qvctRecoveryOperations({
        kmac256: async (input) => {
          preflightMutable.fill(0);
          return qvctRecoveryFunctions.kmac256(input);
        },
      }),
    });
    assert.equal(mutationConsumerCalls, 1);
    assert.ok(authorizationMutable.every((byte) => byte === 0));
    assert.ok(preflightMutable.every((byte) => byte === 0));

    for (const vector of [
      {
        authorizeSecretWork: async ({ carrierIndex }) => carrierIndex === 0,
        operations,
        expected: V3_M2_ERROR_CODES.POLICY_INELIGIBLE,
        expectedPreflight: 0,
      },
      {
        authorizeSecretWork: async () => true,
        operations: qvctRecoveryOperations({
          kmac256: async () => { throw new Error('provider unavailable'); },
        }),
        expected: V3_M2_ERROR_CODES.PROVIDER_FAILURE,
        expectedPreflight: 1,
      },
    ]) {
      const counter = {};
      let consumeCalls = 0;
      await assert.rejects(withExploratoryV3QvctRecoveryBatch({
        authorizeSecretWork: vector.authorizeSecretWork,
        carriers: [bytes, bytes],
        consume: async () => { consumeCalls += 1; },
        digestProvider,
        operations: vector.operations,
        testOnlyWorkCounter: counter,
      }), m2Error(vector.expected));
      assert.equal(counter.preflightCalls ?? 0, vector.expectedPreflight);
      assert.equal(consumeCalls, 0);
    }

    let cleanupCapsules;
    await assert.rejects(withExploratoryV3QvctRecoveryBatch({
      authorizeSecretWork: async () => true,
      carriers: [bytes, bytes],
      consume: async (capsules) => {
        cleanupCapsules = capsules;
        disposeExploratoryV3Qvsh({ share: capsules[0].capsule.share });
        return true;
      },
      digestProvider,
      operations,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    assert.ok(cleanupCapsules.every((capsule) => !isExploratoryV3VerifiedQvic(capsule)));

    const cancellation = new AbortController();
    const cancellationCounter = {};
    let cancellationConsumers = 0;
    await assert.rejects(withExploratoryV3QvctRecoveryBatch({
      authorizeSecretWork: async () => true,
      carriers: [bytes, bytes],
      consume: async () => { cancellationConsumers += 1; },
      digestProvider,
      operations: qvctRecoveryOperations({
        kmac256: async (input) => {
          const output = await qvctRecoveryFunctions.kmac256(input);
          cancellation.abort();
          return output;
        },
      }),
      signal: cancellation.signal,
      testOnlyWorkCounter: cancellationCounter,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(cancellationCounter.preflightCalls, 1);
    assert.equal(cancellationConsumers, 0);
  });

test('QVCT stage 5 maps invalid digest descriptor, member, and status to provider failure',
  async () => {
    const inner = Uint8Array.from(await readFile(
      'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
    ));
    const bytes = concatBytes([
      new TextEncoder().encode('QVCT'), u16(3), u16(0), u64(inner.byteLength), inner,
    ]);
    const operations = qvctRecoveryOperations();
    for (const vector of invalidDigestProviders(digestProvider)) {
      const counter = {};
      let authorizationCalls = 0;
      let consumeCalls = 0;
      await assert.rejects(withExploratoryV3QvctRecoveryBatch({
        authorizeSecretWork: async () => { authorizationCalls += 1; return true; },
        carriers: [bytes],
        consume: async () => { consumeCalls += 1; },
        digestProvider: vector.provider,
        operations,
        testOnlyWorkCounter: counter,
      }), m2Error(V3_M2_ERROR_CODES.PROVIDER_FAILURE), vector.id);
      assert.equal(authorizationCalls, 1, vector.id);
      assert.equal(counter.preflightCalls, 1, vector.id);
      assert.equal(counter.recoveryProviderPreflightTrace, undefined, vector.id);
      assert.equal(consumeCalls, 0, vector.id);
    }
  });

test('QVCT stage 5 observes cancellation at every streaming digest boundary', async () => {
  const inner = Uint8Array.from(await readFile(
    'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
  ));
  const bytes = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0), u64(inner.byteLength), inner,
  ]);
  for (const boundary of ['create-stream', 'update-1', 'update-2', 'finalize']) {
    const controller = new AbortController();
    const counter = {};
    let consumeCalls = 0;
    await assert.rejects(withExploratoryV3QvctRecoveryBatch({
      authorizeSecretWork: async () => true,
      carriers: [bytes],
      consume: async () => { consumeCalls += 1; },
      digestProvider: cancellingStreamingDigestProvider(
        digestProvider, boundary, controller,
      ),
      operations: qvctRecoveryOperations(),
      signal: controller.signal,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED), boundary);
    assert.equal(counter.preflightCalls, 1, boundary);
    assert.equal(counter.recoveryProviderPreflightTrace, undefined, boundary);
    assert.equal(consumeCalls, 0, boundary);
  }
});

test('operational source opens reject excessive geometry before bulk reads', async () => {
  const aggregateExcessCarrier = new Uint8Array(
    (V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES / 4) + 1,
  );
  let aggregateAuthorizations = 0;
  const aggregateCounter = {};
  await assert.rejects(withExploratoryV3QvctRecoveryBatch({
    authorizeSecretWork: async () => { aggregateAuthorizations += 1; return true; },
    carriers: Array(4).fill(aggregateExcessCarrier),
    consume: async () => { throw new Error('must not be reached'); },
    digestProvider,
    operations: qvctRecoveryOperations(),
    testOnlyWorkCounter: aggregateCounter,
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(aggregateAuthorizations, 0);
  assert.equal(aggregateCounter.preflightCalls ?? 0, 0);

  const aggregateExcessSource = createExploratoryV3MemoryByteSource(
    aggregateExcessCarrier,
  );
  aggregateAuthorizations = 0;
  await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({
    authorizeSecretWork: async () => { aggregateAuthorizations += 1; return true; },
    consume: async () => { throw new Error('must not be reached'); },
    digestProvider,
    operations: qvctRecoveryOperations(),
    sources: Array(4).fill(aggregateExcessSource),
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(aggregateAuthorizations, 0);

  const exactAggregateSource = createExploratoryV3MemoryByteSource(
    aggregateExcessCarrier.subarray(
      0, V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES / 4,
    ),
  );
  await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({
    authorizeSecretWork: async () => { aggregateAuthorizations += 1; return true; },
    consume: async () => { throw new Error('must not be reached'); },
    digestProvider,
    operations: qvctRecoveryOperations(),
    sources: Array(4).fill(exactAggregateSource),
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(aggregateAuthorizations, 0);

  let unverifiedSourceReads = 0;
  const unverifiedSource = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(fixture.qvct.byteLength),
    read: ({ length, offset }) => {
      unverifiedSourceReads += 1;
      return fixture.qvct.slice(Number(offset), Number(offset) + length);
    },
  });
  await assert.rejects(withExploratoryV3QvctSourceRecoveryBatch({
    authorizeSecretWork: async () => { aggregateAuthorizations += 1; return true; },
    consume: async () => { throw new Error('must not be reached'); },
    digestProvider,
    operations: qvctRecoveryOperations(),
    sources: [unverifiedSource],
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(unverifiedSourceReads, 0);
  assert.equal(aggregateAuthorizations, 0);

  let wireReads = 0;
  const wireHeader = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0),
    u64(V3_QVCT_WIRE_MAXIMUM_BYTES - 16n),
  ]);
  const wireMaximum = defineExploratoryV3ImmutableByteSource({
    byteLength: V3_QVCT_WIRE_MAXIMUM_BYTES,
    read: ({ length, offset }) => {
      wireReads += 1;
      assert.equal(offset, 0n);
      assert.equal(length, 16);
      return Uint8Array.from(wireHeader);
    },
  });
  const structural = await readExploratoryV3QvctStructureSource({ source: wireMaximum });
  assert.equal(structural.innerCapsuleLength, Number(V3_QVCT_WIRE_MAXIMUM_BYTES - 16n));
  assert.equal(wireReads, 1);

  const localExcessHeader = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0),
    u64(BigInt(V3_QVCT_LOCAL_MAXIMUM_BYTES) + 1n - 16n),
  ]);
  for (const operation of ['read', 'open', 'batch']) {
    let reads = 0;
    let authorizations = 0;
    const workCounter = {};
    let consumers = 0;
    const source = defineExploratoryV3ImmutableByteSource({
      byteLength: BigInt(V3_QVCT_LOCAL_MAXIMUM_BYTES) + 1n,
      read: ({ length }) => {
        reads += 1;
        return localExcessHeader.slice(0, length);
      },
    });
    const controller = new AbortController();
    controller.abort();
    const call = operation === 'read'
      ? readExploratoryV3QvctSource({ source, digestProvider, signal: controller.signal })
      : operation === 'open'
        ? openExploratoryV3QvctSource({ source, digestProvider, signal: controller.signal })
        : withExploratoryV3QvctSourceRecoveryBatch({
          authorizeSecretWork: async () => { authorizations += 1; return true; },
          consume: async () => { consumers += 1; },
          digestProvider,
          operations: qvctRecoveryOperations(),
          signal: controller.signal,
          sources: [source],
          testOnlyWorkCounter: workCounter,
        });
    await assert.rejects(call, m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
    assert.equal(reads, 0);
    assert.equal(authorizations, 0);
    assert.equal(workCounter.preflightCalls ?? 0, 0);
    assert.equal(consumers, 0);
  }

  let malformedReads = 0;
  const malformed = defineExploratoryV3ImmutableByteSource({
    byteLength: V3_QVCT_WIRE_MAXIMUM_BYTES,
    read: ({ length }) => {
      malformedReads += 1;
      return new Uint8Array(length);
    },
  });
  await assert.rejects(
    openExploratoryV3QvctSource({ source: malformed, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(malformedReads, 0);

  const oversizedHeader = concatBytes([
    new TextEncoder().encode('QVCT'), u16(3), u16(0),
    u64(BigInt(V3_QVCT_LOCAL_MAXIMUM_BYTES) + 1n - 16n),
  ]);
  let oversizedReads = 0;
  const oversized = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(V3_QVCT_LOCAL_MAXIMUM_BYTES) + 1n,
    read: ({ length, offset }) => {
      oversizedReads += 1;
      assert.equal(offset, 0n);
      assert.equal(length, 16);
      return Uint8Array.from(oversizedHeader);
    },
  });
  await assert.rejects(
    openExploratoryV3QvctSource({ source: oversized, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(oversizedReads, 0);

  let qvicReads = 0;
  const oversizedQvic = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(V3_QVIC_LOCAL_MAXIMUM_BYTES) + 1n,
    read: ({ length }) => {
      qvicReads += 1;
      return new Uint8Array(length);
    },
  });
  await assert.rejects(
    verifyExploratoryV3QvicSource({ source: oversizedQvic, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(qvicReads, 0);
});

test('carrier negatives declare failure stage, work, allocation, and no plaintext callback', async () => {
  const vectors = [
    {
      allocationCeilingBytes: 8 * 1024 * 1024,
      bytes: concatBytes([fixture.qvcl, Uint8Array.of(0)]),
      expectedSecretProviderCallCount: 0,
      expectedWorkCount: 0,
      firstFailingStage: 9,
      parse: (bytes) => readExploratoryV3Qvcl({ bytes, digestProvider }),
      plaintextCallbackCount: 0,
      publicErrorClass: 'format-invalid',
    },
    {
      allocationCeilingBytes: 17 * 1024 * 1024,
      bytes: (() => {
        const value = Uint8Array.from(fixture.qvic);
        const proofOffset = 32 + fixture.descriptorBytes.byteLength - 3;
        value[proofOffset] = 0x30;
        return value;
      })(),
      expectedSecretProviderCallCount: 0,
      expectedWorkCount: 0,
      firstFailingStage: 9,
      parse: (bytes) => readExploratoryV3Qvic({ bytes, digestProvider }),
      plaintextCallbackCount: 0,
      publicErrorClass: 'format-invalid',
    },
    {
      allocationCeilingBytes: 17 * 1024 * 1024,
      bytes: fixture.qvct.subarray(0, fixture.qvct.byteLength - 1),
      expectedSecretProviderCallCount: 0,
      expectedWorkCount: 0,
      firstFailingStage: 1,
      parse: (bytes) => readExploratoryV3Qvct({ bytes, digestProvider }),
      plaintextCallbackCount: 0,
      publicErrorClass: 'format-invalid',
    },
  ];
  for (const vector of vectors) {
    for (const field of [
      'allocationCeilingBytes', 'expectedSecretProviderCallCount', 'expectedWorkCount',
      'firstFailingStage', 'plaintextCallbackCount', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field));
    await assert.rejects(async () => vector.parse(vector.bytes), m2Error(vector.publicErrorClass));
  }
});

test('structural readers fail closed on resource preflight and cancellation', async () => {
  const oversizedQvcl = new Uint8Array(28);
  oversizedQvcl.set(new TextEncoder().encode('QVCL'));
  new DataView(oversizedQvcl.buffer).setUint32(16, 4_095, false);
  assert.throws(
    () => readExploratoryV3Qvcl({ bytes: oversizedQvcl, digestProvider }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    readExploratoryV3Qvct({ bytes: fixture.qvct, digestProvider, signal: controller.signal }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
});

test('JavaScript consumes the immutable structural corpus with pinned negative metadata', async () => {
  const root = 'docs/schema/corpus/v3/m2/structural-readers';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  assert.equal(index.status, 'exploratory-disabled');
  assert.equal(index.implementationScope, 'standalone-structural-framing-only');
  for (const vector of index.vectors) {
    const bytes = Uint8Array.from(await readFile(`${root}/${vector.file}`));
    assert.equal(createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512);
    for (const field of [
      'allocationCeilingBytes', 'expectedSecretProviderCallCount', 'expectedWorkCount',
      'firstFailingStage', 'plaintextCallbackCount', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field));
    const parse = vector.file.endsWith('.qvrp')
      ? () => readExploratoryV3Qvrp({ bytes, digestProvider })
      : vector.file.endsWith('.qvsh')
        ? () => readExploratoryV3Qvsh({ bytes, digestProvider })
        : vector.file.endsWith('.qvfr')
          ? () => readExploratoryV3Qvfr({ bytes, digestProvider })
          : vector.file.endsWith('.qvcl')
            ? () => readExploratoryV3Qvcl({ bytes, digestProvider })
            : vector.file.endsWith('.qvic')
              ? () => readExploratoryV3Qvic({ bytes, digestProvider })
              : vector.file.endsWith('.qvct')
                ? () => readExploratoryV3Qvct({ bytes, digestProvider })
                : () => readExploratoryV3QvcsStructure({ bytes });
    if (vector.outcome === 'positive') await parse();
    else await assert.rejects(async () => parse(), m2Error(vector.publicErrorClass));
  }
});

test('a streamed transparent carrier matches the public corpus and revokes the borrowed view', async () => {
  const capsule = await readFile(new URL('../../docs/schema/corpus/v3/m2/deep-archive/positive-0.qvct', import.meta.url));
  const inner = capsule.subarray(16);
  const descriptorEnd = 32 + inner.readUInt32BE(8);
  const shareEnd = descriptorEnd + inner.readUInt16BE(12);
  const closureEnd = shareEnd + Number(inner.readBigUInt64BE(16));
  const options = { digestProvider, descriptorBytes: inner.subarray(32, descriptorEnd),
    closureCarrierBytes: inner.subarray(shareEnd, closureEnd), shareBytes: inner.subarray(descriptorEnd, shareEnd),
    fragmentSource: createExploratoryV3MemoryByteSource(inner.subarray(closureEnd)) };
  let escaped;
  await withExploratoryV3QvctCreationSource(options, async source => {
    escaped = source;
    assert.equal(source.byteLength, BigInt(capsule.length));
    const view = await readExploratoryV3ByteSource({ source, offset: 0n, length: capsule.length });
    assert.ok(capsule.equals(view));
  });
  await assert.rejects(readExploratoryV3ByteSource({ source: escaped, offset: 0n, length: 1 }),
    { code: V3_M2_ERROR_CODES.STAGING_FAILED });
  const altered = Uint8Array.from(options.shareBytes);
  altered[altered.length - 1] ^= 1;
  await assert.rejects(withExploratoryV3QvctCreationSource({ ...options, shareBytes: altered }, assert.fail));
  let reads = 0;
  const fragmentSource = defineExploratoryV3ImmutableByteSource({ byteLength: options.fragmentSource.byteLength,
    read() { reads++; throw new Error(); } });
  await assert.rejects(withExploratoryV3QvctCreationSource({ ...options, fragmentSource }, assert.fail));
  assert.equal(reads, 0);
});
