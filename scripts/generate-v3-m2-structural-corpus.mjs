import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { concatBytes } from '../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../src/core/crypto/v3/digest-profile.js';
import { readExploratoryV3Qvcl } from '../src/core/crypto/v3/m2/qvcl.js';
import { writeExploratoryV3Qvfr } from '../src/core/crypto/v3/m2/qvfr.js';
import { writeExploratoryV3Qvsh } from '../src/core/crypto/v3/m2/qvsh.js';
import { writeExploratoryV3Qvrp } from '../src/core/crypto/v3/m2/qvrp.js';
import { createBrowserBundledExploratoryDigestProvider } from '../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';

const OUTPUT = 'docs/schema/corpus/v3/m2/structural-readers';
const text = new TextEncoder();

function integer(width, value) {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 2) view.setUint16(0, Number(value), false);
  else if (width === 4) view.setUint32(0, Number(value), false);
  else view.setBigUint64(0, BigInt(value), false);
  return bytes;
}

function reference(objectType, byte) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: byte.toString(16).padStart(2, '0').repeat(64),
    objectType,
  };
}

function encodeQvcl(closure, snapshot, records) {
  const area = concatBytes(records.flatMap((bytes) => [integer(8, bytes.length), bytes]));
  return concatBytes([
    text.encode('QVCL'), integer(2, 3), integer(2, 0), integer(4, closure.length),
    integer(4, snapshot.length), integer(4, records.length), integer(8, area.length),
    closure, snapshot, area,
  ]);
}

function encodeQvcs() {
  const bytes = new Uint8Array(1_668 + 8 + 65_536 + 16);
  const view = new DataView(bytes.buffer);
  bytes.set(text.encode('QVCS'));
  view.setUint16(4, 3, false);
  view.setUint16(8, 1, false);
  view.setUint16(10, 1, false);
  view.setUint32(12, 1, false);
  view.setUint32(16, 1_048_576, false);
  view.setBigUint64(20, 65_536n, false);
  view.setBigUint64(28, 65_560n, false);
  view.setUint32(1_672, 65_536, false);
  bytes.fill(0xa5, 36, 1_604);
  bytes.fill(0x5a, 1_604, 1_636);
  bytes.fill(0x3c, 1_636, 1_668);
  bytes.fill(0x81, 1_676, 1_676 + 65_536);
  bytes.fill(0x42, bytes.length - 16);
  return bytes;
}

async function fixtures() {
  const plan = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved: plan });
  const entry = Uint8Array.of(0x00, 0x80, 0xff);
  const entryDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: entry.byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: entry }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  const qvrp = writeExploratoryV3Qvrp({
    digestProvider,
    entries: [entry],
    manifest: {
      entries: [{
        digest: createExploratoryV3TypedReference({
          digest: entryDigest,
          purpose: V3_DIGEST_PURPOSES.representationEntryId,
        }),
        length: entry.byteLength,
        logicalName: 'entry.bin',
        mediaType: 'application/octet-stream',
      }],
      profile: 'QV-PRIVATE-REPRESENTATION-v1',
      salt: 'a5'.repeat(32),
      schema: 'quantum-vault-private-representation-manifest/v3',
      version: 3,
    },
  }).bytes;
  const inventory = [
    reference('archive-state', 0x11), reference('custody-cohort', 0x22),
    reference('envelope', 0x33), reference('recovery-route', 0x44),
    reference('representation-manifest', 0x55),
  ];
  const roots = [
    { reference: inventory[1], role: 'cohort' },
    { reference: inventory[2], role: 'envelope' },
    { reference: inventory[3], role: 'recovery-route' },
    { reference: inventory[4], role: 'representation-manifest' },
    { reference: inventory[0], role: 'state' },
  ];
  const closure = canonicalizeJsonToBytes({
    archiveId: '66'.repeat(32),
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1',
    dependencies: inventory,
    requiredRoots: roots,
    schema: 'quantum-vault-recovery-closure/v3',
    version: 3,
  });
  const snapshot = canonicalizeJsonToBytes({
    criticalRoots: roots,
    inventory,
    predecessorSnapshotRef: null,
    schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
    snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1',
    snapshotStage: 'pre-acceptance',
    version: 3,
  });
  const qvcl = encodeQvcl(
    closure, snapshot, inventory.map((_, index) => Uint8Array.of(0x7b, index, 0x7d)),
  );
  const parsedClosure = readExploratoryV3Qvcl({ bytes: qvcl, digestProvider });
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
  const descriptor = canonicalizeJsonToBytes({
    capsuleIndex: 0,
    closureRef: parsedClosure.closure.reference,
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
    packageSnapshotRef: parsedClosure.snapshot.reference,
    profileId: 'QV-INNER-CAPSULE-v1',
    recoveryRouteRef: inventory[3],
    schema: 'quantum-vault-inner-capsule-descriptor/v3',
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    version: 3,
  });
  const qvic = concatBytes([
    text.encode('QVIC'), integer(2, 3), integer(2, 0), integer(4, descriptor.length),
    integer(2, 41), integer(2, 0), integer(8, qvcl.length), integer(8, 4_132),
    descriptor, qvsh.bytes, qvcl, ...qvfr.frameChunks,
  ]);
  const qvct = concatBytes([
    text.encode('QVCT'), integer(2, 3), integer(2, 0), integer(8, qvic.length), qvic,
  ]);
  const badProof = Uint8Array.from(qvic);
  badProof[32 + descriptor.length - 3] = 0x30;
  const resourceQvcl = new Uint8Array(28);
  resourceQvcl.set(text.encode('QVCL'));
  new DataView(resourceQvcl.buffer).setUint32(16, 4_095, false);
  const badQvsh = Uint8Array.from(qvsh.bytes);
  badQvsh[7] = 1;
  const badQvfr = Uint8Array.from(qvfr.frameChunks[0]);
  new DataView(badQvfr.buffer).setBigUint64(28, 2n, false);
  const badQvrp = Uint8Array.from(qvrp);
  badQvrp[badQvrp.length - 1] ^= 1;
  const qvcs = encodeQvcs();
  const badQvcsIndex = Uint8Array.from(qvcs);
  new DataView(badQvcsIndex.buffer).setUint32(1_668, 1, false);
  return [
    ['qvrp-positive.qvrp', qvrp, 'positive', null],
    ['qvrp-trailing-byte.qvrp', concatBytes([qvrp, Uint8Array.of(0)]), 'negative', 'format-invalid'],
    ['qvrp-entry-fixity.qvrp', badQvrp, 'negative', 'fixity-failed'],
    ['qvsh-positive.qvsh', qvsh.bytes, 'positive', null],
    ['qvsh-flags.qvsh', badQvsh, 'negative', 'format-invalid'],
    ['qvfr-positive.qvfr', qvfr.frameChunks[0], 'positive', null],
    ['qvfr-block-count.qvfr', badQvfr, 'negative', 'format-invalid'],
    ['qvcl-positive.qvcl', qvcl, 'positive', null],
    ['qvcl-trailing-byte.qvcl', concatBytes([qvcl, Uint8Array.of(0)]), 'negative', 'format-invalid'],
    ['qvcl-record-count-over-limit.qvcl', resourceQvcl, 'boundary-negative', 'resource-limit'],
    ['qvic-positive.qvic', qvic, 'positive', null],
    ['qvic-proof-grammar.qvic', badProof, 'negative', 'format-invalid'],
    ['qvct-positive.qvct', qvct, 'positive', null],
    ['qvct-truncated.qvct', qvct.slice(0, -1), 'negative', 'format-invalid'],
    ['qvcs-positive.qvcs', qvcs, 'positive', null],
    ['qvcs-record-index.qvcs', badQvcsIndex, 'negative', 'format-invalid'],
  ];
}

await mkdir(OUTPUT, { recursive: true });
const entries = [];
for (const [file, bytes, outcome, publicErrorClass] of await fixtures()) {
  await writeFile(`${OUTPUT}/${file}`, bytes);
  entries.push({
    allocationCeilingBytes: file.startsWith('qvic')
      || file.startsWith('qvct')
      || file.startsWith('qvcs')
      ? 17_825_792 : 8_388_608,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount: 0,
    file,
    firstFailingStage: outcome === 'positive' ? null
      : file.startsWith('qvct') || file.startsWith('qvcs') ? 1
        : file.startsWith('qvrp') ? 11 : 9,
    outcome,
    plaintextCallbackCount: 0,
    publicErrorClass,
    sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  });
}
await writeFile(`${OUTPUT}/index.json`, `${JSON.stringify({
  corpus: 'quantum-vault-v3-m2-structural-readers/v1',
  implementationScope: 'standalone-structural-framing-only',
  laterPhasesEvaluated: false,
  status: 'exploratory-disabled',
  vectors: entries,
}, null, 2)}\n`);
