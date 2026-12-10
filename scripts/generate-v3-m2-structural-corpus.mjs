import * as nodeCrypto from 'node:crypto';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { concatBytes } from '../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../src/core/crypto/v3/digest-profile.js';
import { readExploratoryV3ArchiveState } from '../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3CustodyCohort } from '../src/core/crypto/v3/archive-objects/custody-cohort.js';
import { readExploratoryV3PublicDescription } from '../src/core/crypto/v3/archive-objects/public-description.js';
import { readExploratoryV3RecoveryRoute } from '../src/core/crypto/v3/archive-objects/recovery-route.js';
import { buildExploratoryV3CohortMerkleTree } from '../src/core/crypto/v3/qcont/cohort-merkle.js';
import { readExploratoryV3Qvcl } from '../src/core/crypto/v3/m2/qvcl.js';
import { writeExploratoryV3Qvfr } from '../src/core/crypto/v3/m2/qvfr.js';
import { writeExploratoryV3Qvsh } from '../src/core/crypto/v3/m2/qvsh.js';
import {
  readExploratoryV3RepresentationManifest,
  writeExploratoryV3Qvrp,
} from '../src/core/crypto/v3/m2/qvrp.js';
import {
  encodeExploratoryV3EnvelopeFrame,
  readExploratoryV3EnvelopeFrame,
} from '../src/core/crypto/v3/qenc/framing.js';
import { createBrowserBundledExploratoryDigestProvider } from '../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../src/core/crypto/v3/providers/browser-v3-plan.js';

const OUTPUT = 'docs/schema/corpus/v3/m2/structural-readers';
const GRAPH_OUTPUT = 'docs/schema/corpus/v3/m2/qvcl-graph';
const JOIN_OUTPUT = 'docs/schema/corpus/v3/m2/qvic-joins';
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
  const emptyEntry = new Uint8Array(0);
  const emptyEntryDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: emptyEntry.byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: emptyEntry }),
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
  const multiEntryQvrp = writeExploratoryV3Qvrp({
    digestProvider,
    entries: [emptyEntry, entry],
    manifest: {
      entries: [
        {
          digest: createExploratoryV3TypedReference({
            digest: emptyEntryDigest,
            purpose: V3_DIGEST_PURPOSES.representationEntryId,
          }),
          length: emptyEntry.byteLength,
          logicalName: '0.bin',
          mediaType: null,
        },
        {
          digest: createExploratoryV3TypedReference({
            digest: entryDigest,
            purpose: V3_DIGEST_PURPOSES.representationEntryId,
          }),
          length: entry.byteLength,
          logicalName: '1.bin',
          mediaType: null,
        },
      ],
      profile: 'QV-PRIVATE-REPRESENTATION-v1',
      salt: 'a5'.repeat(32),
      schema: 'quantum-vault-private-representation-manifest/v3',
      version: 3,
    },
  }).bytes;
  const inventory = [
    reference('archive-state', 0x11), reference('custody-cohort', 0x22),
    reference('envelope', 0x33), reference('recovery-route', 0x44),
  ];
  const roots = [
    { reference: inventory[1], role: 'cohort' },
    { reference: inventory[2], role: 'envelope' },
    { reference: inventory[3], role: 'recovery-route' },
    { reference: inventory[0], role: 'state' },
  ];
  const closure = canonicalizeJsonToBytes({
    archiveId: '66'.repeat(32),
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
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
  const futureQvct = Uint8Array.from(qvct);
  futureQvct[5] = 4;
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
    ['qvrp-stream-multi-positive.qvrp', multiEntryQvrp, 'positive', null],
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
    ['qvct-generation.qvct', futureQvct, 'negative', 'unsupported-generation'],
    ['qvcs-positive.qvcs', qvcs, 'positive', null],
    ['qvcs-record-index.qvcs', badQvcsIndex, 'negative', 'format-invalid'],
  ];
}

function referenceKey(value) {
  return `${value.objectType}\0${value.digestAlgorithm}\0${value.digestValue}`;
}

async function graphSources() {
  const root = 'docs/schema/corpus/v3/preimages';
  const [state, cohort, route, representation, composition] = await Promise.all([
    'stateId', 'cohortId', 'recoveryRouteId', 'representationManifestRef',
  ].map((id) => readFile(`${root}/${id}.source.json`, 'utf8').then(JSON.parse))
    .concat(readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8')
      .then(JSON.parse)));
  return {
    cohort: cohort.source,
    envelope: JSON.parse(new TextDecoder().decode(
      Uint8Array.from(Buffer.from(composition.expected.envelopeFrameHex, 'hex')).subarray(12),
    )),
    representation: representation.source,
    route: route.source,
    state: state.source,
  };
}

function buildGraph({ digestProvider, sources, extra = false, missing = false, injectedPrivateRecord }) {
  const routeBytes = canonicalizeJsonToBytes(sources.route);
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider });
  const representationBytes = canonicalizeJsonToBytes(sources.representation);
  const representation = readExploratoryV3RepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });
  const stateValue = structuredClone(sources.state);
  const envelopeValue = structuredClone(sources.envelope);
  envelopeValue.manifest.archiveId = stateValue.archiveId;
  envelopeValue.manifest.payloadRef = structuredClone(stateValue.payloadRef);
  envelopeValue.manifest.slots[0].recoveryRouteRef = structuredClone(route.reference);
  const envelopeBytes = encodeExploratoryV3EnvelopeFrame({
    envelopeBytes: canonicalizeJsonToBytes(envelopeValue),
  });
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider });
  stateValue.envelopeRef = structuredClone(envelope.reference);
  stateValue.representationManifestRef = structuredClone(representation.reference);
  if (missing) {
    stateValue.publicDescriptionRef = {
      digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
      digestValue: 'ab'.repeat(64),
      objectType: 'public-description',
    };
  }
  const stateBytes = canonicalizeJsonToBytes(stateValue);
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });
  const cohortValue = structuredClone(sources.cohort);
  cohortValue.archiveId = stateValue.archiveId;
  cohortValue.recoveryRouteRef = structuredClone(route.reference);
  cohortValue.stateRef = structuredClone(state.reference);
  const cohortBytes = canonicalizeJsonToBytes(cohortValue);
  const cohort = readExploratoryV3CustodyCohort({
    bytes: cohortBytes,
    digestProvider,
  });
  const records = [
    { bytes: stateBytes, reference: state.reference },
    { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeBytes, reference: envelope.reference },
    { bytes: routeBytes, reference: route.reference },
  ];
  if (injectedPrivateRecord === 'representation-manifest') {
    records.push({ bytes: representationBytes, reference: representation.reference });
  } else if (injectedPrivateRecord === 'representation-entry') {
    records.push({ bytes: Uint8Array.of(0), reference: sources.representation.entries[0].digest });
  } else if (injectedPrivateRecord === 'archive-package-snapshot') {
    // A snapshot is a control object, never a closure dependency; its bytes are never reached.
    records.push({
      bytes: Uint8Array.of(0),
      reference: { digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue: 'ac'.repeat(64), objectType: 'archive-package-snapshot' },
    });
  }
  if (extra) {
    const bytes = canonicalizeJsonToBytes({
      description: null,
      disclosureAcknowledged: true,
      mediaTypeHint: null,
      schema: 'quantum-vault-public-description/v3',
      title: 'Unreachable',
      version: 3,
    });
    const parsed = readExploratoryV3PublicDescription({ bytes, digestProvider });
    records.push({ bytes, reference: parsed.reference });
  }
  records.sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference: value }) => value);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: state.reference, role: 'state' },
  ];
  const closure = canonicalizeJsonToBytes({
    archiveId: stateValue.archiveId,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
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
  return { bytes: encodeQvcl(closure, snapshot, records.map((record) => record.bytes)), records };
}

async function graphFixtures() {
  const plan = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved: plan });
  const sources = await graphSources();
  const positive = buildGraph({ digestProvider, sources });
  const substituted = Uint8Array.from(positive.bytes);
  const routeIndex = positive.records.findIndex(
    ({ reference: value }) => value.objectType === 'recovery-route',
  );
  const view = new DataView(substituted.buffer);
  let offset = 28 + view.getUint32(8, false) + view.getUint32(12, false);
  for (let index = 0; index < routeIndex; index += 1) {
    offset += 8 + Number(view.getBigUint64(offset, false));
  }
  const length = Number(view.getBigUint64(offset, false));
  offset += 8;
  const route = JSON.parse(new TextDecoder().decode(substituted.subarray(offset, offset + length)));
  route.routeNonce = '13'.repeat(32);
  const replacement = canonicalizeJsonToBytes(route);
  if (replacement.byteLength !== length) throw new Error('substitution changed record geometry');
  substituted.set(replacement, offset);
  return [
    ['four-root-dag.qvcl', positive.bytes, 'positive', null, 4],
    // Preserve the dated five-root bytes solely as an obsolete-profile rejection vector.
    ['five-root-dag.qvcl', new Uint8Array(await readFile(`${GRAPH_OUTPUT}/five-root-dag.qvcl`)),
      'negative', 'format-invalid', 0],
    ...['representation-manifest', 'representation-entry', 'archive-package-snapshot'].map((injectedPrivateRecord) => [
      `injected-${injectedPrivateRecord}.qvcl`,
      buildGraph({ digestProvider, sources, injectedPrivateRecord }).bytes,
      'negative', 'format-invalid', 0,
    ]),
    ['identity-substitution.qvcl', substituted, 'negative', 'fixity-failed', 4],
    ['unreachable-inventory.qvcl', buildGraph({ digestProvider, sources, extra: true }).bytes,
      'negative', 'fixity-failed', 5],
    ['missing-registered-record.qvcl', buildGraph({ digestProvider, sources, missing: true }).bytes,
      'negative', 'fixity-failed', 4],
  ];
}

function encodeQvic(descriptor, share, closure, fragment) {
  return concatBytes([
    text.encode('QVIC'), integer(2, 3), integer(2, 0), integer(4, descriptor.length),
    integer(2, 41), integer(2, 0), integer(8, closure.length), integer(8, fragment.length),
    descriptor, share, closure, fragment,
  ]);
}

async function joinedCapsuleFixture() {
  const plan = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved: plan });
  const sources = await graphSources();
  const routeBytes = canonicalizeJsonToBytes(sources.route);
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider });
  const representationBytes = canonicalizeJsonToBytes(sources.representation);
  const representation = readExploratoryV3RepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });
  const stateValue = structuredClone(sources.state);
  const envelopeValue = structuredClone(sources.envelope);
  envelopeValue.manifest.archiveId = stateValue.archiveId;
  envelopeValue.manifest.payloadRef = structuredClone(stateValue.payloadRef);
  envelopeValue.manifest.slots[0].recoveryRouteRef = structuredClone(route.reference);
  const envelopeBytes = encodeExploratoryV3EnvelopeFrame({
    envelopeBytes: canonicalizeJsonToBytes(envelopeValue),
  });
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider });
  stateValue.envelopeRef = structuredClone(envelope.reference);
  stateValue.representationManifestRef = structuredClone(representation.reference);
  const stateBytes = canonicalizeJsonToBytes(stateValue);
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });

  const shares = [];
  const fragments = [];
  const leaves = [];
  for (let index = 0; index < 3; index += 1) {
    const share = writeExploratoryV3Qvsh({
      coordinate: index + 1,
      digestProvider,
      evaluations: new Uint8Array(32).fill(index + 1),
    });
    const fragment = await writeExploratoryV3Qvfr({
      blockCount: 1,
      body: new Uint8Array(4_096).fill(index),
      digestProvider,
      fragmentCount: 3,
      fragmentIndex: index,
      originalLength: 1,
      recoveryCount: 2,
    });
    shares.push(share);
    fragments.push(fragment);
    leaves.push({
      capsuleIndex: index,
      distributionNonce: sources.cohort.distributionNonce,
      fragmentDigest: fragment.fragmentReference,
      fragmentIndex: index,
      fragmentLength: fragment.totalBytes,
      holderKind: 'personal',
      leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1',
      participantAuthenticationKeyRef: null,
      participantId: null,
      participantSetRef: null,
      shareCoordinate: index + 1,
      shareDigest: share.shareCommitment,
      shareLength: share.bytes.byteLength,
      stateRef: state.reference,
    });
  }
  const merkle = buildExploratoryV3CohortMerkleTree({
    canonicalLeafEntries: leaves.map(canonicalizeJsonToBytes),
    digestProvider,
  });
  const cohortValue = structuredClone(sources.cohort);
  cohortValue.archiveId = stateValue.archiveId;
  cohortValue.recoveryRouteRef = structuredClone(route.reference);
  cohortValue.rootDescriptor = structuredClone(merkle.descriptor);
  cohortValue.stateRef = structuredClone(state.reference);
  const cohortBytes = canonicalizeJsonToBytes(cohortValue);
  const cohort = readExploratoryV3CustodyCohort({ bytes: cohortBytes, digestProvider });
  const records = [
    { bytes: stateBytes, reference: state.reference },
    { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeBytes, reference: envelope.reference },
    { bytes: routeBytes, reference: route.reference },
  ].sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference: value }) => value);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: state.reference, role: 'state' },
  ];
  const closure = canonicalizeJsonToBytes({
    archiveId: stateValue.archiveId,
    closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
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
  const qvcl = encodeQvcl(closure, snapshot, records.map((record) => record.bytes));
  const parsed = readExploratoryV3Qvcl({ bytes: qvcl, digestProvider });
  const descriptorValue = {
    capsuleIndex: 0,
    closureRef: parsed.closure.reference,
    cohortRef: cohort.reference,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    merkleLeaf: leaves[0],
    merkleProofHex: Buffer.from(merkle.proofs[0]).toString('hex'),
    packageSnapshotRef: parsed.snapshot.reference,
    profileId: 'QV-INNER-CAPSULE-v1',
    recoveryRouteRef: route.reference,
    schema: 'quantum-vault-inner-capsule-descriptor/v3',
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    version: 3,
  };
  const fragmentBytes = concatBytes(fragments[0].frameChunks);
  const positive = encodeQvic(
    canonicalizeJsonToBytes(descriptorValue), shares[0].bytes, qvcl, fragmentBytes,
  );
  const wrongCohort = structuredClone(descriptorValue);
  wrongCohort.cohortRef.digestValue = 'cd'.repeat(64);
  const wrongShare = structuredClone(descriptorValue);
  wrongShare.merkleLeaf.shareDigest.digestValue = 'ef'.repeat(64);
  return [
    ['personal-three-leaf.qvic', positive, 'positive', null, 30],
    ['cohort-join.qvic', encodeQvic(canonicalizeJsonToBytes(wrongCohort),
      shares[0].bytes, qvcl, fragmentBytes), 'negative', 'context-mismatch', 5],
    ['share-commitment.qvic', encodeQvic(canonicalizeJsonToBytes(wrongShare),
      shares[0].bytes, qvcl, fragmentBytes), 'negative', 'fixity-failed', 28],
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

await mkdir(GRAPH_OUTPUT, { recursive: true });
const graphEntries = [];
for (const [file, bytes, outcome, publicErrorClass, expectedWorkCount] of await graphFixtures()) {
  await writeFile(`${GRAPH_OUTPUT}/${file}`, bytes);
  graphEntries.push({
    allocationCeilingBytes: 8_388_608,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount,
    file,
    firstFailingStage: outcome === 'positive' ? null : 9,
    outcome,
    plaintextCallbackCount: 0,
    publicErrorClass,
    sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  });
}
await writeFile(`${GRAPH_OUTPUT}/index.json`, `${JSON.stringify({
  corpus: 'quantum-vault-v3-m2-qvcl-graph/v1',
  implementationScope: 'inventory-identity-and-closed-reference-graph',
  networkResolutionCount: 0,
  status: 'exploratory-disabled',
  vectors: graphEntries,
}, null, 2)}\n`);

await mkdir(JOIN_OUTPUT, { recursive: true });
const joinEntries = [];
for (const [file, bytes, outcome, publicErrorClass, expectedWorkCount]
  of await joinedCapsuleFixture()) {
  await writeFile(`${JOIN_OUTPUT}/${file}`, bytes);
  joinEntries.push({
    allocationCeilingBytes: 17_825_792,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount,
    file,
    firstFailingStage: outcome === 'positive' ? null : 9,
    outcome,
    plaintextCallbackCount: 0,
    publicErrorClass,
    sha3_512: createHash('sha3-512').update(bytes).digest('hex'),
  });
}
await writeFile(`${JOIN_OUTPUT}/index.json`, `${JSON.stringify({
  corpus: 'quantum-vault-v3-m2-qvic-ordered-joins/v1',
  implementationScope: 'transparent-qvic-stage-9-ordered-joins',
  networkResolutionCount: 0,
  status: 'exploratory-disabled',
  vectors: joinEntries,
}, null, 2)}\n`);
