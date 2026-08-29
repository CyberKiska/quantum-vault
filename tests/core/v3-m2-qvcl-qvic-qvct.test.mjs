import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { readExploratoryV3Qvfr, writeExploratoryV3Qvfr } from '../../src/core/crypto/v3/m2/qvfr.js';
import { readExploratoryV3Qvsh, writeExploratoryV3Qvsh } from '../../src/core/crypto/v3/m2/qvsh.js';
import { readExploratoryV3Qvrp } from '../../src/core/crypto/v3/m2/qvrp.js';
import { readExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import { readExploratoryV3Qvct } from '../../src/core/crypto/v3/m2/qvct.js';
import { readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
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
    reference('representation-manifest', 0x55),
  ];
  const roots = [
    { reference: inventory[1], role: 'cohort' },
    { reference: inventory[2], role: 'envelope' },
    { reference: inventory[3], role: 'recovery-route' },
    { reference: inventory[4], role: 'representation-manifest' },
    { reference: inventory[0], role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId: '66'.repeat(32),
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1',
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
  assert.equal(parsed.recordCount, 5);
  assert.equal(parsed.records.length, 5);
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
  assert.equal(parsed.closureCarrier.recordCount, 5);
  assert.deepEqual(parsed.merkleProof, Uint8Array.of(0));
  assert.equal(parsed.standaloneFramingValidated, true);
  assert.equal(parsed.orderedJoinsEvaluated, false);
  assert.equal(parsed.plaintextReleaseEnabled, false);
});

test('QVCT exposes only an explicitly transparent, still-disabled QVIC result', async () => {
  const parsed = await readExploratoryV3Qvct({ bytes: fixture.qvct, digestProvider });
  assert.equal(parsed.innerCapsuleLength, fixture.qvic.byteLength);
  assert.equal(parsed.disclosure, 'complete-inner-capsule-public');
  assert.equal(parsed.disclosureFloorEvaluated, false);
  assert.equal(parsed.releaseEligible, false);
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
