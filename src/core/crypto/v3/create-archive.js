import { canonicalizeJsonToBytes as canonical } from '../manifest/jcs.js';
import { concatBytes, toHex } from '../bytes.js';
import { validateDeepArchiveCustodyPlan } from './deep-archive-custody.js';
import { snapshotExploratoryV3RecoveryIntent } from './m2/recovery-intent.js';
import { V3_ARCHIVE_STATE_PROFILE_ID, V3_DEEP_ARCHIVE_PROFILE_ID, V3_PERSONAL_MAXIMUM_CAPSULES, V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID, V3_INVENTORY_DESCRIPTOR_PROFILE_ID, readExploratoryV3ArchiveState } from './archive-objects/archive-state.js';
import { readExploratoryV3CustodyCohort } from './archive-objects/custody-cohort.js';
import { readExploratoryV3RecoveryRoute } from './archive-objects/recovery-route.js';
import { buildExploratoryV3CohortMerkleTree } from './qcont/cohort-merkle.js';
import { writeExploratoryV3Qvcl } from './m2/qvcl.js';
import { exploratoryV3QvicEncodedLength, writeExploratoryV3Qvic } from './m2/qvic.js';
import { withExploratoryV3QvctCreationSource, writeExploratoryV3Qvct } from './m2/qvct.js';
import { V3_DISCLOSURE_PROFILE_IDS } from './disclosure/profiles.js';
import { V3_QVCS_PADDING_CAPACITIES, createExploratoryV3Qvcs, createExploratoryV3QvcsCreationTransaction, withExploratoryV3QvcsCreationSource } from './m2/qvcs.js';
import { V3_QVSP_LOCAL_MAXIMUM_BYTES, exploratoryV3QvspPaddedSizeClassFor, exploratoryV3QvspCreatorSizeClassFor } from './m2/qvsp.js';
import { planExploratoryV3StreamedCreation, withExploratoryV3EncodedQvfrSet, writeExploratoryV3QvfrSet, disposeExploratoryV3Qvfr } from './m2/qvfr.js';
import { writeExploratoryV3QvshSet, disposeExploratoryV3Qvsh } from './m2/qvsh.js';
import { isExploratoryV3StableSnapshotByteSource } from './m2/byte-source.js';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from './m2/common.js';
import { assertExploratoryV3PrivateEntryMetadata, exploratoryV3EntryReference, validateV3MultiEntryNames,
  V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES, withExploratoryV3SingleEntryQvrpSource, writeExploratoryV3Qvrp } from './m2/qvrp.js';
import { encryptExploratoryV3Payload, stageExploratoryV3PayloadSource } from './qenc/payload.js';
import { readExploratoryV3EnvelopeFrame, readExploratoryV3PayloadFrame, readExploratoryV3PayloadFrameSource } from './qenc/framing.js';
import { buildExploratoryV3Envelope } from './qenc/slots.js';

// The in-memory creator keeps every QVFR fragment body in one allocation of at most 1 MiB (the profile's single
// allocation rule), which limits a 2-of-3 archive to a payload frame of 2,088,960 bytes: 2,087,618 bytes of entry
// with the default metadata. The lane's cap sits below that for any permitted name and media type. The advertised
// 8 MiB encoded maximum needs a chunked creator and is not what this lane creates.
export const V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES = 2_000_000;
const refKey = (r) => `${r.objectType}\0${r.digestAlgorithm}\0${r.digestValue}`;

// The default creator takes one private file with 2-of-3 geometry. `disclosure: 'sealed'` (default) seals capsule i to recipients[i] (the same key three times is the
// owner-key mode; distinctness is the caller's custody policy). `selfCheckRecipient`, when given, also seals every
// inner capsule to that throwaway key, for a recovery check that needs no custodian key; those carriers are never
// delivered. `disclosure: 'transparent'` is the explicit second choice: the state commits the transparent audit
// profile, each capsule is a public QVCT carrier of its inner capsule, and no recipient opening key exists.
export const V3_INITIAL_CREATION_GEOMETRY = Object.freeze({ capsules: 3, threshold: 2, recoveryCount: 2 });

// The private entry name and media type live only inside the encrypted payload. The default reveals nothing; any
// other value is the operator's explicit choice and is validated against the representation path profile.
export const V3_DEFAULT_PRIVATE_METADATA = Object.freeze({ logicalName: 'recovered.bin', mediaType: 'application/octet-stream' });

// Any personal threshold: t of n capsules recover, with 2 <= t < n <= 16, and the erasure code needs the same t.
export function exploratoryV3PersonalGeometry({ threshold, capsules }) {
  if (!Number.isSafeInteger(threshold) || !Number.isSafeInteger(capsules) || threshold < 2 || threshold >= capsules
    || capsules > V3_PERSONAL_MAXIMUM_CAPSULES) throw new TypeError('unsupported personal geometry');
  return Object.freeze({ capsules, threshold, recoveryCount: threshold });
}

// `geometry` ({ threshold, capsules }) is optional; without it the archive is 2-of-3.
export function prepareExploratoryV3Archive(options) {
  const geometry = options.geometry === undefined ? V3_INITIAL_CREATION_GEOMETRY : exploratoryV3PersonalGeometry(options.geometry);
  if (options.entryLayout !== undefined || options.profileId !== undefined) {
    if (options.profileId !== V3_PERSONAL_MULTI_ENTRY_PROFILE_ID || options.entryLayout === undefined
      || options.privateMetadata !== undefined) throw new Error('multi-entry profile and private entry layout required');
    return prepareArchive(options, geometry, options.profileId);
  }
  return prepareArchive(options, geometry, V3_ARCHIVE_STATE_PROFILE_ID);
}

// The personal transparent threshold, and its auditable inventory variant.
export function personalThresholdGeometry({ profileId, threshold, capsules }) {
  if (![V3_PERSONAL_THRESHOLD_PROFILE_ID, V3_PERSONAL_INVENTORY_PROFILE_ID].includes(profileId)) {
    throw new TypeError('unsupported personal threshold geometry');
  }
  return exploratoryV3PersonalGeometry({ threshold, capsules });
}

export function prepareExploratoryV3PersonalThresholdArchive({ sourceBytes, provider, privateMetadata, signal, profileId, threshold, capsules }) {
  const geometry = personalThresholdGeometry({ profileId, threshold, capsules });
  if (provider?.profile !== 'transparent') throw new TypeError('personal threshold requires transparent provider');
  return prepareArchive({ sourceBytes, privateMetadata, provider, disclosure: 'transparent', signal }, geometry, profileId);
}

// Volatile candidate only. The ordinary single-directory publisher cannot deliver a Deep Archive.
export async function prepareExploratoryV3DeepArchive(options) {
  const { profileId, custodyPlan, sourceBytes, privateMetadata, provider, signal } = options;
  if (Object.keys(options).some((key) => !['profileId', 'custodyPlan', 'sourceBytes', 'privateMetadata', 'provider', 'signal'].includes(key))
    || profileId !== V3_DEEP_ARCHIVE_PROFILE_ID || provider?.profile !== 'transparent') {
    throw new TypeError('Deep Archive requires its exact profile and a symmetric-only provider');
  }
  const geometry = validateDeepArchiveCustodyPlan(custodyPlan);
  return prepareArchive({ sourceBytes, privateMetadata, provider, disclosure: 'transparent', signal }, geometry, profileId);
}

export function snapshotV3CreationLayout(entries, total) {
  validateV3MultiEntryNames(entries);
  const layout = [];
  let offset = 0;
  for (const { logicalName, mediaType, length } of entries) {
    if (!Number.isSafeInteger(length) || length < 0 || length > total - offset
      || (layout.length && logicalName <= layout.at(-1).logicalName)) throw new Error('invalid entry boundaries or order');
    layout.push(Object.freeze({ logicalName, mediaType, length }));
    offset += length;
  }
  if (offset !== total) throw new Error('entry lengths differ from source');
  return Object.freeze(layout);
}

// A padding floor must name a class that the in-memory sealed carrier can hold (classes 1-5, up to 16 MiB).
export function assertV3PaddingFloorClass(classId) {
  if (!Number.isSafeInteger(classId) || classId < 1
    || !(V3_QVCS_PADDING_CAPACITIES[classId - 1] <= BigInt(V3_QVSP_LOCAL_MAXIMUM_BYTES))) {
    throw new Error('unsupported padding floor class');
  }
}

// `paddingFloorClassId` (sealed only) raises every carrier to at least that padding class, so that archives of
// different sizes can share one visible class; without it the cohort takes the smallest class its largest sibling fits.
async function prepareArchive({ sourceBytes, provider, recipients, selfCheckRecipient, paddingFloorClassId,
  disclosure = 'sealed', privateMetadata = V3_DEFAULT_PRIVATE_METADATA, entryLayout, signal }, geometry, archiveStateProfileId) {
  requireUnsharedBytes(sourceBytes);
  const transparent = disclosure === 'transparent';
  if (!transparent && disclosure !== 'sealed') throw new Error('disclosure must be sealed or transparent');
  if (transparent && (recipients !== undefined || selfCheckRecipient !== undefined || paddingFloorClassId !== undefined)) {
    throw new Error('a transparent archive has no recipient or padding');
  }
  if (paddingFloorClassId !== undefined) assertV3PaddingFloorClass(paddingFloorClassId);
  const layout = entryLayout === undefined ? [{ ...assertExploratoryV3PrivateEntryMetadata(privateMetadata), length: sourceBytes.length }]
    : snapshotV3CreationLayout(entryLayout, sourceBytes.length);
  if (!transparent && (!Array.isArray(recipients) || recipients.length !== geometry.capsules)) throw new Error('one recipient per capsule required');
  if (sourceBytes.length > V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('creation entry cap exceeded');
  const entry = Uint8Array.from(sourceBytes);
  const { digestProvider, payloadOperations, slotOperations, carrierOperations } = provider;
  const random = (bytes) => carrierOperations.randomBytes({ bytes, signal });
  const hexRandom = async () => {
    const bytes = await random(32);
    try { return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''); }
    finally { bytes.fill(0); }
  };
  const transient = [entry];
  try {
    check(signal);
    const archiveId = await hexRandom();
    const distributionNonce = await hexRandom();
    const recoverySecret = await random(32); transient.push(recoverySecret);
    const dek = await random(32); transient.push(dek);
    const payloadDomain = await random(32); transient.push(payloadDomain);
    let start = 0;
    const contents = layout.map(({ length }) => {
      const part = entry.subarray(start, start + length);
      start += length;
      return part;
    });
    const manifest = { entries: layout.map((metadata, index) => ({ ...metadata,
      digest: exploratoryV3EntryReference(contents[index], digestProvider, signal) })),
      profile: 'QV-PRIVATE-REPRESENTATION-v1', salt: await hexRandom(),
      schema: 'quantum-vault-private-representation-manifest/v3', version: 3 };
    const qvrp = writeExploratoryV3Qvrp({ digestProvider, entries: contents, manifest, signal });
    const representationRootRef = qvrp.representationReference;
    let plaintext;
    try { plaintext = qvrp.bytes; } finally { qvrp.dispose(); }
    let payload;
    try {
      payload = await encryptExploratoryV3Payload({ archiveId, dek, digestProvider, operations: payloadOperations,
        payloadDomain, plaintext, representationRootRef, signal });
    } finally { plaintext.fill(0); }
    const payloadFrameBytes = payload.frameBytes; transient.push(payloadFrameBytes);
    const payloadFrame = readExploratoryV3PayloadFrame({ bytes: payloadFrameBytes, digestProvider, signal });
    const state = await prepareInitialArchiveState({ archiveId, archiveStateProfileId, dek, digestProvider, hexRandom, payloadFrame,
      recoverySecret, representationRootRef, signal, slotOperations, transparent });
    return await emitPersonalCohort({ archiveStateProfileId, archiveId, carrierOperations, digestProvider, distributionNonce,
      ...state, geometry, paddingFloorClassId, payloadFrameBytes, recipients, recoverySecret, selfCheckRecipient, transparent, shareEpoch: 0, signal });
  } finally {
    for (const bytes of transient) bytes.fill(0);
  }
}

async function prepareInitialArchiveState({ archiveId, archiveStateProfileId, dek, digestProvider, hexRandom, payloadFrame,
  recoverySecret, representationRootRef, signal, slotOperations, transparent }) {
  const routeBytes = canonical({ archiveId, recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    routeNonce: await hexRandom(), schema: 'quantum-vault-recovery-route/v3',
    thresholdSlotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1', version: 3 });
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider, signal });
  const envelopeBuilt = await buildExploratoryV3Envelope({ archiveId, dek, digestProvider,
    operations: slotOperations, payloadRef: payloadFrame.reference, signal,
    slots: [{ recoveryRouteRef: route.reference, slotId: await hexRandom(), slotKind: 'threshold-recovery',
      slotSecret: recoverySecret }] });
  const envelopeBytes = envelopeBuilt.frameBytes;
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider, signal });
  const stateBytes = canonical({ archiveApprovalPolicyRef: null, archiveId,
    archiveStateProfileId, canonicalizationProfileId: 'QV-JSON-RFC8785-v1',
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    disclosurePolicyId: 'QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1',
    envelopeRef: envelope.reference, formatGeneration: 3, governanceRootRef: null,
    minimumDisclosureProfileId: transparent ? V3_DISCLOSURE_PROFILE_IDS.transparentAudit
      : V3_DISCLOSURE_PROFILE_IDS.sealedMetadataMinimized,
    operatingProfileId: 'QV-OPERATING-PERSONAL-BACKUP-v1', payloadRef: payloadFrame.reference,
    publicDescriptionRef: null, representationManifestRef: representationRootRef,
    representationProfileId: 'QV-PRIVATE-REPRESENTATION-v1', schema: 'quantum-vault-archive-state/v3', version: 3 });
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider, signal });
  return { envelope, envelopeBytes, route, routeBytes, state, stateBytes };
}

function buildCohortControls({ archiveStateProfileId, archiveId, digestProvider, distributionNonce, envelope, envelopeBytes,
  fragments, geometry, route, routeBytes, shareEpoch, shares, state, stateBytes, signal }) {
  const leaves = shares.map((share, index) => ({ capsuleIndex: index, distributionNonce,
    fragmentDigest: fragments[index].fragmentReference, fragmentIndex: index,
    fragmentLength: fragments[index].totalBytes, holderKind: 'personal',
    leafProfileId: 'QV-STATIC-BINARY-MERKLE-SHA3-512-v1', participantAuthenticationKeyRef: null,
    participantId: null, participantSetRef: null, shareCoordinate: index + 1,
    shareDigest: share.shareCommitment, shareLength: share.bytes.length, stateRef: state.reference }));
  const merkle = buildExploratoryV3CohortMerkleTree({ canonicalLeafEntries: leaves.map(canonical), digestProvider, signal });
  const cohortBytes = canonical({ archiveId, ceremonyResultRef: null, custodySchemeId: 'dealer-shamir',
    distributionNonce, fragmentCount: geometry.capsules, fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    fragmentRecoveryCount: geometry.recoveryCount, indexProfileId: 'QV-CONTIGUOUS-CAPSULE-INDEX-v1', outputCardinality: geometry.capsules,
    participantSetRef: null, recoveryRouteRef: route.reference, recoverySecretProfileId: 'QV-RECOVERY-SECRET-32-v1',
    rootDescriptor: merkle.descriptor, schema: 'quantum-vault-custody-cohort/v3', shareCount: geometry.capsules, shareEpoch,
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1', shareThreshold: geometry.threshold, stateRef: state.reference, version: 3 });
  const cohort = readExploratoryV3CustodyCohort({ bytes: cohortBytes, digestProvider, signal });
  const records = [{ bytes: stateBytes, reference: state.reference }, { bytes: cohortBytes, reference: cohort.reference },
    { bytes: envelopeBytes, reference: envelope.reference }, { bytes: routeBytes, reference: route.reference }];
  // Reference order is bytewise ASCII, independent of locale.
  records.sort((a, b) => refKey(a.reference) < refKey(b.reference) ? -1 : 1);
  const inventory = records.map(({ reference }) => reference);
  const roots = [{ reference: cohort.reference, role: 'cohort' }, { reference: envelope.reference, role: 'envelope' },
    { reference: route.reference, role: 'recovery-route' }, { reference: state.reference, role: 'state' }];
  const closure = writeExploratoryV3Qvcl({ digestProvider, signal, records: records.map(({ bytes }) => bytes),
    closureBytes: canonical({ archiveId, closureProfileId: 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2',
      dependencies: inventory, requiredRoots: roots, schema: 'quantum-vault-recovery-closure/v3', version: 3 }),
    snapshotBytes: canonical({ criticalRoots: roots, inventory, predecessorSnapshotRef: null,
      schema: 'quantum-vault-archive-package-snapshot-manifest/v3',
      snapshotProfileId: 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1', snapshotStage: 'pre-acceptance', version: 3 }) });
  const closureBytes = closure.bytes;
  // An inventory capsule lists every leaf hash of the cohort, so any one capsule can account for the others.
  const listed = archiveStateProfileId === V3_PERSONAL_INVENTORY_PROFILE_ID
    ? { cohortLeafHashesHex: merkle.leafHashes.map((hash) => Array.from(hash, (b) => b.toString(16).padStart(2, '0')).join('')) } : {};
  const descriptors = leaves.map((leaf, index) => canonical({ ...listed, capsuleIndex: index,
    closureRef: closure.verified.qvcl.closure.reference, cohortRef: cohort.reference,
    fragmentProfileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1', merkleLeaf: leaf,
    merkleProofHex: Array.from(merkle.proofs[index], (b) => b.toString(16).padStart(2, '0')).join(''),
    packageSnapshotRef: closure.verified.qvcl.snapshot.reference, profileId: shareEpoch !== 0 ? V3_RESHARED_CAPSULE_PROFILE
      : listed.cohortLeafHashesHex ? V3_INVENTORY_DESCRIPTOR_PROFILE_ID : 'QV-INNER-CAPSULE-v1',
    recoveryRouteRef: route.reference, schema: 'quantum-vault-inner-capsule-descriptor/v3',
    shareProfileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1', version: 3 }));
  return { cohort, closureBytes, descriptors };
}

export const V3_RESHARED_CAPSULE_PROFILE = 'QV-PERSONAL-RESHARED-CAPSULE-v1';

export function reshareGeometry(threshold, capsules) {
  try { return exploratoryV3PersonalGeometry({ threshold, capsules }); } catch { throw new Error('unsupported successor geometry'); }
}

// The authenticated input callback owns the borrowed frames and secret until this returns.
export async function emitResharedPersonalCohort({ stateBytes, routeBytes, envelopeBytes, payloadFrameBytes,
  recoverySecret, provider, threshold, capsules, signal }) {
  const geometry = reshareGeometry(threshold, capsules);
  const { digestProvider, carrierOperations } = provider;
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider, signal });
  if (state.value.archiveStateProfileId !== V3_PERSONAL_THRESHOLD_PROFILE_ID || provider.profile !== 'transparent') {
    throw new Error('unsupported source archive state');
  }
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider, signal });
  const route = readExploratoryV3RecoveryRoute({ bytes: routeBytes, digestProvider, signal });
  const nonce = await carrierOperations.randomBytes({ bytes: 32, signal });
  try {
    return await emitPersonalCohort({ archiveStateProfileId: state.value.archiveStateProfileId, archiveId: state.value.archiveId,
      carrierOperations, digestProvider, distributionNonce: Array.from(nonce, (b) => b.toString(16).padStart(2, '0')).join(''),
      envelope, envelopeBytes, geometry, payloadFrameBytes, recoverySecret, route, routeBytes, state, stateBytes,
      transparent: true, shareEpoch: 1, signal });
  } finally { nonce.fill(0); }
}

async function emitPersonalCohort({ archiveStateProfileId, archiveId, carrierOperations, digestProvider, distributionNonce,
  envelope, envelopeBytes, geometry, paddingFloorClassId = 1, payloadFrameBytes, recipients, recoverySecret, route, routeBytes,
  selfCheckRecipient, state, stateBytes, transparent, shareEpoch, signal }) {
  const transient = [];
  const capsules = [], selfCheckCapsules = [];
  let shares = [], fragments = [], complete = false;
  try {
    shares = await writeExploratoryV3QvshSet({ digestProvider, randomBytes: carrierOperations.randomBytes,
      secret: recoverySecret, shareCount: geometry.capsules, threshold: geometry.threshold, signal });
    fragments = await writeExploratoryV3QvfrSet({ digestProvider, fragmentCount: geometry.capsules, recoveryCount: geometry.recoveryCount,
      source: payloadFrameBytes, signal });
    const { cohort, closureBytes, descriptors } = buildCohortControls({ archiveStateProfileId, archiveId, digestProvider,
      distributionNonce, envelope, envelopeBytes, fragments, geometry, route, routeBytes, shareEpoch, shares, state, stateBytes, signal });
    transient.push(closureBytes);
    // Descriptors and Merkle proofs differ in length between siblings; one class for all keeps their carriers the same size.
    const paddedSizeClassId = transparent ? undefined : Math.max(paddingFloorClassId, ...descriptors.map((descriptor, index) =>
      exploratoryV3QvspPaddedSizeClassFor(exploratoryV3QvicEncodedLength({ closureLength: closureBytes.length,
        descriptorLength: descriptor.length, fragmentLength: fragments[index].totalBytes }))));
    const creationTransaction = createExploratoryV3QvcsCreationTransaction();
    for (let index = 0; index < geometry.capsules; index++) {
      check(signal);
      const fragmentBytes = concatBytes(fragments[index].frameChunks);
      const shareBytes = shares[index].bytes;
      let inner, innerBytes;
      try {
        inner = await writeExploratoryV3Qvic({ carrierKind: transparent ? 'qvct' : 'qvcs', closureCarrierBytes: closureBytes,
          participantBinding: transparent ? null
            : { participantBindingKind: 0, participantId: new Uint8Array(32), participantSetReferenceDigest: new Uint8Array(64) },
          descriptorBytes: descriptors[index], digestProvider, fragmentBytes, shareBytes, signal });
        innerBytes = inner.bytes;
        const seal = async ({ publicKey, publicKeyRef }) => (await createExploratoryV3Qvcs({
          authorizeCreation: async () => true, creationTransaction, digestProvider, innerCapsuleBytes: innerBytes,
          operations: carrierOperations, paddedSizeClassId, participantBindingKind: 0, participantId: new Uint8Array(32),
          participantSetReferenceDigest: new Uint8Array(64), recipientPublicKey: publicKey,
          recipientPublicKeyRef: publicKeyRef, signal })).bytes;
        if (transparent) {
          capsules.push((await writeExploratoryV3Qvct({ innerCapsuleBytes: innerBytes, digestProvider, signal })).bytes);
        } else {
          capsules.push(await seal(recipients[index]));
          if (selfCheckRecipient) selfCheckCapsules.push(await seal(selfCheckRecipient));
        }
      } finally {
        fragmentBytes.fill(0); shareBytes.fill(0); innerBytes?.fill(0);
        inner?.dispose();
      }
    }
    const recoveryIntent = snapshotExploratoryV3RecoveryIntent({ expectedCohortRef: cohort.reference,
      ...(archiveStateProfileId !== V3_ARCHIVE_STATE_PROFILE_ID ? { expectedArchiveStateProfileId: archiveStateProfileId } : {}) });
    complete = true;
    return Object.freeze({ capsules: Object.freeze(capsules), selfCheckCapsules: Object.freeze(selfCheckCapsules),
      expectedCohortRef: cohort.reference, recoveryIntent });
  } finally {
    for (const bytes of transient) bytes.fill(0);
    for (const share of shares) disposeExploratoryV3Qvsh({ share });
    for (const fragment of fragments) disposeExploratoryV3Qvfr({ fragment });
    if (!complete) for (const bytes of [...capsules, ...selfCheckCapsules]) bytes.fill(0);
  }
}

// Scoped engineering entry point. Store callbacks own private ciphertext only.
// The consumer must finish its checks before these capsule views expire.
export function withExploratoryV3StreamedTransparentArchive(options, consume) {
  return withExploratoryV3StreamedArchive({ ...options, custody: 'transparent' }, consume);
}

export async function withExploratoryV3StreamedArchive({ source, privateMetadata = V3_DEFAULT_PRIVATE_METADATA,
  provider, profileId = V3_ARCHIVE_STATE_PROFILE_ID, geometry = V3_INITIAL_CREATION_GEOMETRY, custody,
  recipients, selfCheckRecipient, paddingFloorClassId, openCarrierStore, openPayloadStore, openTemporaryFragment, signal }, consume) {
  check(signal);
  const transparent = custody === 'transparent';
  if (provider?.profile !== (transparent ? 'transparent' : 'sealed') || typeof consume !== 'function' || typeof openPayloadStore !== 'function'
    || typeof openTemporaryFragment !== 'function' || !isExploratoryV3StableSnapshotByteSource(source, provider.digestProvider)) {
    throw new Error('verified source, transparent provider and tentative stores required');
  }
  if (source.byteLength > BigInt(V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES)) throw new Error('creation entry cap exceeded');
  privateMetadata = assertExploratoryV3PrivateEntryMetadata(privateMetadata);
  geometry = profileId === V3_ARCHIVE_STATE_PROFILE_ID ? exploratoryV3PersonalGeometry(geometry)
    : personalThresholdGeometry({ ...geometry, profileId });
  if (transparent ? (recipients !== undefined || selfCheckRecipient !== undefined) :
    (!['owner-key', 'distinct-custodian'].includes(custody) || profileId !== V3_ARCHIVE_STATE_PROFILE_ID
      || !Array.isArray(recipients) || recipients.length !== geometry.capsules || typeof openCarrierStore !== 'function'
      || (custody === 'distinct-custodian') !== Boolean(selfCheckRecipient))) throw new Error('unsupported streamed custody options');
  const creationBudget = planExploratoryV3StreamedCreation({ entryBytes: Number(source.byteLength), custody, paddingFloorClassId,
    fragmentCount: geometry.capsules, recoveryCount: geometry.recoveryCount });
  const { digestProvider, carrierOperations, payloadOperations, slotOperations } = provider;
  const secrets = [];
  const random32 = async () => {
    const bytes = requireUnsharedBytes(await carrierOperations.randomBytes({ bytes: 32, signal }), 32);
    secrets.push(bytes);
    return bytes;
  };
  const hexRandom = async () => toHex(await random32());
  let store;
  async function retirePayload() {
    if (!store) return;
    const completed = store;
    store = undefined;
    if (await completed.remove() !== true) throw new Error('payload store cleanup failed');
  }
  try {
    const archiveId = await hexRandom(), distributionNonce = await hexRandom();
    const recoverySecret = await random32(), dek = await random32(), payloadDomain = await random32();
    const payload = await withExploratoryV3SingleEntryQvrpSource({ source, privateMetadata, digestProvider, salt: await hexRandom(), signal },
      async ({ source: representation, expectedPlaintextSha3_512, representationRootRef }) => {
        store = await openPayloadStore({ signal });
        const written = await stageExploratoryV3PayloadSource({ archiveId, dek, digestProvider, operations: payloadOperations,
          payloadDomain, source: representation, expectedPlaintextSha3_512, representationRootRef, signal, write: bytes => store.write(bytes) });
        const stored = await store.finish();
        if (stored.byteLength !== BigInt(written.frameBytes)) throw new Error('payload store length mismatch');
        const frame = await readExploratoryV3PayloadFrameSource({ source: stored, digestProvider, signal });
        if (frame.reference.digestValue !== written.reference.digestValue) throw new Error('payload store commitment mismatch');
        return { frame, representationRootRef };
      });
    const state = await prepareInitialArchiveState({ archiveId, archiveStateProfileId: profileId, dek, digestProvider, hexRandom,
      payloadFrame: payload.frame, recoverySecret, representationRootRef: payload.representationRootRef, signal, slotOperations, transparent });
    return await withExploratoryV3EncodedQvfrSet({ source: payload.frame.source, expectedPayloadRef: payload.frame.reference,
      creationBudget, digestProvider, fragmentCount: geometry.capsules, recoveryCount: geometry.recoveryCount, openTemporaryFragment, signal,
      async consume(fragments, retireFragment) {
        // Each checked fragment now has its own disk store and commitment.
        await retirePayload();
        const shares = await writeExploratoryV3QvshSet({ digestProvider, randomBytes: carrierOperations.randomBytes,
          secret: recoverySecret, shareCount: geometry.capsules, threshold: geometry.threshold, signal });
        let closureBytes;
        try {
          const controls = buildCohortControls({ ...state, archiveId, archiveStateProfileId: profileId, digestProvider,
            distributionNonce, fragments, geometry, shareEpoch: 0, shares, signal });
          closureBytes = controls.closureBytes;
          const expectedCohortRef = controls.cohort.reference;
          const recoveryIntent = snapshotExploratoryV3RecoveryIntent({ expectedCohortRef,
            ...(profileId === V3_ARCHIVE_STATE_PROFILE_ID ? {} : { expectedArchiveStateProfileId: profileId }) });
          const capsules = [], selfCheckCapsules = [];
          const paddedSizeClassId = transparent ? undefined : Math.max(paddingFloorClassId ?? 1, ...controls.descriptors.map((descriptor, i) =>
            exploratoryV3QvspCreatorSizeClassFor(exploratoryV3QvicEncodedLength({ closureLength: closureBytes.length,
              descriptorLength: descriptor.length, fragmentLength: fragments[i].totalBytes }))));
          const creationTransaction = createExploratoryV3QvcsCreationTransaction();
          async function openNext(index) {
            check(signal);
            if (index === fragments.length) return consume(Object.freeze({ capsules: Object.freeze([...capsules]),
              selfCheckCapsules: Object.freeze([...selfCheckCapsules]), recoveryIntent, expectedCohortRef }));
            const shareBytes = shares[index].bytes;
            const options = { fragmentSource: fragments[index].source, shareBytes, closureCarrierBytes: closureBytes,
              descriptorBytes: controls.descriptors[index], digestProvider, signal };
            try {
              if (transparent) return await withExploratoryV3QvctCreationSource(options, capsule => {
                capsules.push(capsule);
                return openNext(index + 1);
              });
              const seal = (recipient, accept) => withExploratoryV3QvcsCreationSource({ ...options, creationTransaction,
                authorizeCreation: () => true, operations: carrierOperations, paddedSizeClassId, openCarrierStore, participantBindingKind: 0,
                participantId: new Uint8Array(32), participantSetReferenceDigest: new Uint8Array(64),
                recipientPublicKey: recipient.publicKey, recipientPublicKeyRef: recipient.publicKeyRef }, accept);
              const advance = async () => {
                // Both sealed copies are complete ciphertext with checked
                // readback. Transparent views still borrow their raw fragment.
                await retireFragment(index);
                shareBytes.fill(0);
                return openNext(index + 1);
              };
              return await seal(recipients[index], ({ source }) => {
                capsules.push(source);
                if (!selfCheckRecipient) return advance();
                return seal(selfCheckRecipient, ({ source: checked }) => { selfCheckCapsules.push(checked); return advance(); });
              });
            } finally { shareBytes.fill(0); }
          }
          return await openNext(0);
        } finally {
          closureBytes?.fill(0);
          for (const share of shares) disposeExploratoryV3Qvsh({ share });
        }
      } });
  } finally {
    for (const secret of secrets) secret.fill(0);
    await retirePayload();
  }
}
