import * as nodeCrypto from 'node:crypto';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { concatBytes } from '../../src/core/crypto/bytes.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../../src/core/crypto/v3/digest-profile.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3CustodyCohort } from '../../src/core/crypto/v3/archive-objects/custody-cohort.js';
import { readExploratoryV3RecoveryRoute } from '../../src/core/crypto/v3/archive-objects/recovery-route.js';
import { buildExploratoryV3CohortMerkleTree } from '../../src/core/crypto/v3/qcont/cohort-merkle.js';
import { readExploratoryV3Qvcl } from '../../src/core/crypto/v3/m2/qvcl.js';
import { writeExploratoryV3QvfrSet } from '../../src/core/crypto/v3/m2/qvfr.js';
import { writeExploratoryV3QvshSet } from '../../src/core/crypto/v3/m2/qvsh.js';
import {
  readExploratoryV3RepresentationManifest,
  writeExploratoryV3Qvrp,
} from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  defineExploratoryV3PayloadOperations,
  encryptExploratoryV3Payload,
} from '../../src/core/crypto/v3/qenc/payload.js';
import {
  encodeExploratoryV3EnvelopeFrame,
  readExploratoryV3EnvelopeFrame,
  readExploratoryV3PayloadFrame,
} from '../../src/core/crypto/v3/qenc/framing.js';
import {
  buildExploratoryV3Envelope,
  defineExploratoryV3SlotOperations,
} from '../../src/core/crypto/v3/qenc/slots.js';

const text = new TextEncoder();

function integer(width, value) {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 2) view.setUint16(0, Number(value), false);
  else if (width === 4) view.setUint32(0, Number(value), false);
  else view.setBigUint64(0, BigInt(value), false);
  return bytes;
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

async function importAesKey(key, algorithm, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, algorithm, false, [usage]);
}

function cryptoOperations(workCounter) {
  const kmac = ({ customization, input, key, outputBytes }) => {
    workCounter.kmacCalls += 1;
    return Uint8Array.from(
      kmac256(key, input, { dkLen: outputBytes, personalization: text.encode(customization) }),
    );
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
      const wrappingKey = await importAesKey(kek, 'AES-KW', 'unwrapKey');
      const unwrapped = await nodeCrypto.webcrypto.subtle.unwrapKey(
        'raw', wrappedDek, wrappingKey, 'AES-KW', { name: 'AES-GCM' }, true, ['encrypt'],
      );
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.exportKey('raw', unwrapped));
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
  payloadTagTamper = false,
  qvrpEntryTamper = false,
  slotTagTamper = false,
} = {}) {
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
  const entry = text.encode('authenticated recovery output\n');
  const manifest = {
    entries: [{
      digest: entryReference(entry, digestProvider),
      length: entry.byteLength,
      logicalName: 'restored/output.txt',
      mediaType: 'text/plain',
    }],
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'a5'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
  const qvrp = writeExploratoryV3Qvrp({ digestProvider, entries: [entry], manifest });
  const qvrpPlaintext = qvrp.bytes;
  if (qvrpEntryTamper) qvrpPlaintext[qvrpPlaintext.byteLength - 1] ^= 1;
  const representationBytes = qvrp.manifestBytes;
  const representation = readExploratoryV3RepresentationManifest({
    bytes: representationBytes,
    digestProvider,
  });
  const payload = await encryptExploratoryV3Payload({
    archiveId,
    dek,
    digestProvider,
    operations: payloadOperations,
    payloadDomain: new Uint8Array(32).fill(0x44),
    plaintext: qvrpPlaintext,
    representationRootRef: representation.reference,
  });
  const payloadFrameBytes = payload.frameBytes;
  if (payloadTagTamper) payloadFrameBytes[payloadFrameBytes.byteLength - 1] ^= 1;
  const payloadForPackage = readExploratoryV3PayloadFrame({
    bytes: payloadFrameBytes,
    digestProvider,
  });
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
    }],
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
    archiveStateProfileId: 'QV-ARCHIVE-STATE-v1',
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
    representationManifestRef: representation.reference,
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
    shareCount: 3,
    threshold: 2,
  });
  const fragments = await writeExploratoryV3QvfrSet({
    digestProvider,
    fragmentCount: 3,
    recoveryCount: 2,
    source: payloadFrameBytes,
  });
  const distributionNonce = '66'.repeat(32);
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
    fragmentCount: 3,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount: 2,
    indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1',
    outputCardinality: 3,
    participantSetRef: null,
    recoveryRouteRef: route.reference,
    recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: merkle.descriptor,
    schema: 'quantum-vault-custody-cohort/v3',
    shareCount: 3,
    shareEpoch: 0,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    shareThreshold: 2,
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
    { bytes: representationBytes, reference: representation.reference },
  ].sort((left, right) => referenceKey(left.reference) < referenceKey(right.reference) ? -1 : 1);
  const inventory = records.map(({ reference }) => reference);
  const roots = [
    { reference: cohort.reference, role: 'cohort' },
    { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' },
    { reference: representation.reference, role: 'representation-manifest' },
    { reference: state.reference, role: 'state' },
  ];
  const closureBytes = canonicalizeJsonToBytes({
    archiveId,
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
  const qvcl = encodeQvcl(closureBytes, snapshotBytes, records.map(({ bytes }) => bytes));
  const parsedClosure = readExploratoryV3Qvcl({ bytes: qvcl, digestProvider });
  const capsules = leaves.map((leaf, index) => {
    const descriptor = canonicalizeJsonToBytes({
      capsuleIndex: index,
      closureRef: parsedClosure.closure.reference,
      cohortRef: cohort.reference,
      fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
      merkleLeaf: leaf,
      merkleProofHex: Buffer.from(merkle.proofs[index]).toString('hex'),
      packageSnapshotRef: parsedClosure.snapshot.reference,
      profileId: 'QV-INNER-CAPSULE-v1',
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
    expectedStateRef: state.reference,
    payloadOperations,
    slotOperations,
    workCounter,
  });
}
